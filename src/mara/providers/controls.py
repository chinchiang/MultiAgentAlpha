"""Reserve exchange usage before dispatch. A private journal commits replies and settlement together."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from collections import Counter
from contextlib import closing, nullcontext
from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING

from .. import deadline, journal
from ..config import LimitsConfig
from .base import Provider, RawReply

if TYPE_CHECKING:

    from .budget import ExchangeBudget


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, allow_nan=False).encode()).hexdigest()


class Controls:
    def __init__(self, budget: ExchangeBudget, limits: LimitsConfig, directory: Path | None, identity: list):
        self.budget = budget
        self.limits = limits
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(limits.max_parallel) if limits.max_parallel else None
        self.start = time.monotonic()
        self.models: Counter[str] = Counter()
        self.errors: Counter[str] = Counter()
        self.reasons: Counter[str] = Counter()
        self.sequence: Counter[str] = Counter()
        self.tokens = self.cost = self.replayed = 0
        self.failed = self.resuming = False
        self.db = directory / "review.sqlite" if directory else None
        self.seed = secrets.token_hex(32)
        self.head: Path | None = None
        self.key = b""
        self.attempts: Counter[str] = Counter()
        self.created = time.time()
        self.daily = Path(os.environ.get("MARA_DAILY_LEDGER", ""))
        if limits.daily_cost_microusd is not None and not self.daily.is_absolute():
            raise ValueError("daily budget requires an absolute MARA_DAILY_LEDGER")
        self.identity = digest([2, identity, limits.model_dump(), budget.limit, str(self.daily)])
        if self.db:
            if self.db.is_symlink():
                raise ValueError("unsafe recovery database")
            self.db = self.db.absolute()
            existing = self.db.exists()
            self.head = journal.anchor(self.db)
            if self.head:
                if not os.environ.get("MARA_RECOVERY_KEY_FILE") or self.head.is_relative_to(self.db.parent):
                    raise ValueError("protected recovery requires a separate key and state directory")
                if not existing and self.head.exists():
                    raise ValueError("recovery database removed")
            self.key = journal.key_for(self.db, existing)
            if self.head:
                journal.cipher(self.key)
            markers = []
            for name in ("publication", "deadline", "started"):
                marker = self.db.with_name(name)
                if marker.exists():
                    journal.private_file(marker)
                    if marker.stat().st_size > 8192:
                        raise ValueError("invalid recovery marker")
                    markers.append((name, marker.read_text(encoding="utf-8")))
            self.identity = digest([self.identity, markers, bool(self.head)])
            with closing(journal.connect(self.db)) as db:
                if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                    raise ValueError("recovery database damaged")
                db.execute("CREATE TABLE IF NOT EXISTS journal (key TEXT PRIMARY KEY, data TEXT, checksum TEXT)")
                state = self.read(db, "usage")
                if state is not None:
                    if state["version"] != 2 or state["inventory"] != journal.inventory(db):
                        raise ValueError("recovery inventory mismatch")
                    if self.head:
                        journal.require_head(self.head, digest(state))
                    self.created = state["created"]
                    age = time.time() - self.created
                    if not 0 <= age < 7 * journal.DAY:
                        raise ValueError("expired recovery journal or clock rollback")
                    self.start -= age
                    self.attempts.update(state["attempts"])
                    self.seed = state["seed"]
                    self.models.update(state["models"])
                    self.errors.update(state["errors"])
                    self.tokens, self.cost = state["tokens"], state["cost_microusd"]
                    budget.used = sum(self.models.values())
                    self.resuming = budget.used > 0
                elif existing:
                    raise ValueError("missing recovery usage")
            self.save()

    def canary(self, request: list) -> str:
        """Rebuild this exchange's planted token only inside this review."""
        key = digest(request)
        with self.lock:
            self.sequence[key] += 1
            message = f"{key}:{self.sequence[key]}".encode()
        return "MARA-CANARY-" + hmac.digest(bytes.fromhex(self.seed), message, "sha256").hex()[:8]

    def read(self, db: sqlite3.Connection, key: str) -> dict | None:
        row = db.execute("SELECT data, checksum FROM journal WHERE key=?", (key,)).fetchone()
        if row is None:
            return None
        if not hmac.compare_digest(journal.tag(self.key, digest([self.identity, key, row[0]])), row[1]):
            raise ValueError("recovery identity or checksum mismatch")
        data = journal.unseal(self.key, self.identity + key, row[0]) if self.head else row[0]
        return json.loads(data)

    def summary(self) -> dict:
        priced = bool(self.limits.input_microusd_per_token and self.limits.output_microusd_per_token)
        return dict(priced=priced, attempts=dict(self.attempts), models=dict(self.models), errors=dict(self.errors),
                    refused=dict(self.reasons), tokens=self.tokens,
                    cost_microusd=self.cost, replayed=self.replayed, elapsed_ms=int(1000 * (time.monotonic() - self.start)))

    def save(self, key: str = "", reply: RawReply | None = None) -> None:
        if not self.db:
            return
        self.failed = True
        with closing(journal.connect(self.db)) as db, db:
            rows: dict[str, dict] = {}
            if reply is not None:
                rows[key] = asdict(reply)
            rows["usage"] = dict(self.summary(), seed=self.seed, version=2, created=self.created)
            for name, value in rows.items():
                if name == "usage":
                    value["inventory"] = journal.inventory(db)
                data = json.dumps(value, allow_nan=False)
                if self.head:
                    data = journal.seal(self.key, self.identity + name, data)
                db.execute("INSERT OR REPLACE INTO journal VALUES (?,?,?)", (name, data, journal.tag(self.key, digest([self.identity, name, data]))))
        if self.head:
            journal.checkpoint(self.head, digest(rows["usage"]))
        self.failed = False

    def check(self) -> None:
        if self.failed:
            raise ValueError("recovery journal failed")

    def refuse(self, reason: str) -> None:
        self.reasons[reason] += 1
        self.budget.refused += 1
        raise RuntimeError("provider_exchange_limit_reached")

    def cost_of(self, inputs: int, outputs: int) -> int:
        return inputs * (self.limits.input_microusd_per_token or 0) + outputs * (self.limits.output_microusd_per_token or 0)

    def call(self, provider: Provider, system: str, user: str, schema: dict, role: str, maximum: int | None) -> RawReply:
        limits, model = self.limits, provider.model
        bounded = any(x is not None for x in (limits.max_total_tokens, limits.max_cost_microusd, limits.daily_cost_microusd))
        cap = limits.output_tokens or (16000 if bounded else None)
        if cap:
            maximum = min(maximum or cap, cap)
        inputs = len(system.encode()) + len(user.encode()) + len(json.dumps(schema).encode()) + 256
        outputs = maximum or 16000
        rates = (limits.model_rates or {}).get(model)

        def charge(i: int, o: int) -> int:
            return i * rates.input + o * rates.output if rates else self.cost_of(i, o)

        cost = charge(inputs, outputs)
        from .attempt import current

        day = 0

        def reserve(*, first: bool) -> None:
            nonlocal day
            deadline.remaining()
            if limits.max_total_tokens is not None and self.tokens + inputs + outputs > limits.max_total_tokens:
                self.refuse("tokens")
            if limits.max_cost_microusd is not None and self.cost + cost > limits.max_cost_microusd:
                self.refuse("cost")
            if first and not self.budget.covers(1):
                self.refuse("exchanges")
            if limits.daily_cost_microusd is not None:
                day = int(time.time() // journal.DAY)
                if not journal.account(self.daily, limits.daily_cost_microusd, cost, 0, day=day):
                    self.refuse("daily")
            self.attempts[model] += 1
            if first:
                if not self.budget.take():
                    self.reasons["exchanges"] += 1
                    raise RuntimeError("provider_exchange_limit_reached")
                self.models[model] += 1
            self.tokens += inputs + outputs
            self.cost += cost
            self.save()

        def retry() -> None:
            with self.lock:
                self.check()
                if limits.max_seconds is not None and time.monotonic() - self.start >= limits.max_seconds:
                    self.refuse("deadline")
                reserve(first=False)

        with self.slots or nullcontext():
            with self.lock:
                self.check()
                if limits.max_seconds is not None and time.monotonic() - self.start >= limits.max_seconds:
                    self.refuse("deadline")
                key = ""
                if ((limits.max_total_tokens is not None and self.tokens > limits.max_total_tokens)
                        or (limits.max_cost_microusd is not None and self.cost > limits.max_cost_microusd)):
                    self.refuse("overrun")
                if self.db:
                    prompt = digest([provider.spec.name, model, system, user, schema, role, maximum])
                    self.sequence[prompt] += 1
                    key = f"{prompt}-{self.sequence[prompt]}"
                    self.failed = True
                    with closing(journal.connect(self.db)) as db:
                        cached = self.read(db, key)
                    restored = RawReply(**cached) if cached is not None else None
                    self.failed = False
                    if restored:
                        self.replayed += 1
                        return restored
                if limits.max_consecutive_errors and self.errors[model] >= limits.max_consecutive_errors:
                    self.refuse("circuit")
                if limits.max_exchanges_per_model is not None and self.models[model] >= limits.max_exchanges_per_model:
                    self.refuse("model")
                reserve(first=True)
            token = current.set(retry)
            try:
                if maximum is None:
                    reply = provider.complete(system=system, user=user, schema=schema, role=role)
                else:
                    reply = provider.complete(system=system, user=user, schema=schema, role=role, max_tokens=maximum)
            except Exception:
                with self.lock:
                    self.check()
                    self.errors[model] += 1
                    self.save()
                raise
            finally:
                current.reset(token)
            with self.lock:
                self.check()
                self.errors[model] = 0
                actual_in = reply.input_tokens if reply.input_tokens > 0 else inputs
                actual_out = reply.output_tokens if reply.output_tokens > 0 else outputs
                self.tokens += actual_in + actual_out - inputs - outputs
                paid = charge(actual_in, actual_out)
                self.cost += paid - cost
                if limits.daily_cost_microusd is not None:
                    self.failed = True
                    allowed = journal.account(self.daily, limits.daily_cost_microusd, paid, cost, day=day)
                    self.failed = False
                    if not allowed:
                        self.save()
                        self.refuse("daily_overrun")
                if ((limits.max_total_tokens is not None and self.tokens > limits.max_total_tokens)
                        or (limits.max_cost_microusd is not None and self.cost > limits.max_cost_microusd)):
                    self.save()
                    self.refuse("overrun")
                self.save(key, reply)
                return reply
