"""Exchange reservation callback scoped to one provider call. Not pure."""

from collections.abc import Callable
from contextvars import ContextVar

current: ContextVar[Callable[[], None] | None] = ContextVar("exchange_retry", default=None)


def post(client, path: str, body: dict):
    """Bound decoded HTTP response bytes before parsing model data."""
    import httpx

    from ..deadline import remaining
    from ..safe_input import loads

    if not isinstance(client, httpx.Client):
        return client.post(path, json=body)
    left = remaining()
    limits = client.timeout.as_dict()
    timeout = httpx.Timeout(**{k: min(v or left, left) for k, v in limits.items()}) if left is not None else client.timeout
    with client.stream("POST", path, json=body, timeout=timeout, headers={"Accept-Encoding": "identity"}) as response:
        payload = bytearray()
        for chunk in response.iter_bytes(chunk_size=65536):
            remaining()
            if len(payload) + len(chunk) > 8 << 20:
                raise RuntimeError("provider_output_too_large")
            payload.extend(chunk)
        data = bytes(payload)
        if response.status_code < 400:
            try:
                loads(data)
            except ValueError:
                raise RuntimeError("provider_malformed_payload") from None
        headers = dict(response.headers)
        headers.pop("content-encoding", None)
        return httpx.Response(response.status_code, headers=headers, content=data, request=response.request)
