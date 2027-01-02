"""The exchange limit (GLOSSARY.md: exchange limit): how many exchanges one review may make, counted where no caller
gets round it. Each provider of a review is wrapped (Limited), and the wrappers share the review's ExchangeBudget:
once it is spent, a call raises the provider error `provider_exchange_limit_reached` without asking the model, which
the exchange records as an error reply as it does a provider's own failure (mara.exchange.call), never asked again
(mara.audit.worth_retrying). An exchange is one prompt MARA sends, not one HTTP request: a provider's own retries of
a transient failure are inside it.

The context agent's calls and the reviewer round (one exchange for each batch for the context agent, and one for each
batch, dimension and reviewer) are counted before any is made, and when they would pass the limit none of them is made
(`Pipeline.run`); the ballot round is held call by call, each call past the limit refused as above. A refused ballot
call is a provider error like any other: a finding left short of votes needs a human, and on a panel with judges to
spare a finding can keep its quorum on the votes that were cast.

Not pure: a budget counts."""

from __future__ import annotations

import threading

from .base import Provider, RawReply
from .controls import Controls

LIMIT_REACHED = "provider_exchange_limit_reached"  # a code of the shape mara.exchange.PROVIDER_ERROR_RE lets through


class ExchangeBudget:
    """The exchanges a review may still make: `limit` in all (None for no limit), `used` so far, and `refused`, the
    calls turned away after the limit was reached."""

    def __init__(self, limit: int | None) -> None:
        self.controls: Controls | None = None
        self.limit = limit
        self.used = 0
        self.refused = 0
        self._lock = threading.Lock()

    @property
    def left(self) -> int | None:
        """The exchanges left, or None when there is no limit."""
        return None if self.limit is None else max(0, self.limit - self.used)

    def covers(self, exchanges: int) -> bool:
        """Whether `exchanges` more can still be made."""
        return self.limit is None or self.used + exchanges <= self.limit

    def take(self) -> bool:
        """Count one exchange and say whether it may be made; one over the limit is counted as refused instead."""
        with self._lock:
            if self.limit is not None and self.used >= self.limit:
                self.refused += 1
                return False
            self.used += 1
            return True


class Limited(Provider):
    """`inner` under `budget`: every call takes one exchange of it, and is refused with LIMIT_REACHED once none is
    left. Everything else is the inner provider's: its spec, its context window, its output limit (a `max_tokens` the caller gives is passed
    on, and none is passed when it gives none), the models it served, the target it is bound to."""

    def __init__(self, inner: Provider, budget: ExchangeBudget) -> None:
        super().__init__(inner.spec)
        self.inner = inner
        self.budget = budget
        self.served_models = inner.served_models  # one set: the provider manifest reads the wrapper
        self.error_codes = inner.error_codes  # one count, as served_models; a refusal at the limit is counted in it

    def bind_target(self, root) -> None:
        self.inner.bind_target(root)

    @property
    def asks_context_window(self) -> bool:  # type: ignore[override]
        return self.inner.asks_context_window

    def context_window(self) -> int | None:  # no exchange: nothing is taken from the budget
        return self.inner.context_window()

    def complete(self, *, system: str, user: str, schema: dict, role: str, max_tokens: int | None = None) -> RawReply:
        if self.budget.controls:
            return self.budget.controls.call(self.inner, system, user, schema, role, max_tokens)
        if not self.budget.take():
            raise RuntimeError(LIMIT_REACHED)
        if max_tokens is None:
            return self.inner.complete(system=system, user=user, schema=schema, role=role)
        return self.inner.complete(system=system, user=user, schema=schema, role=role, max_tokens=max_tokens)
