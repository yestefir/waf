"""Verify the X-WAF-Client header sent by Webxtra WAF (standard library only)."""
import base64
import hashlib
import hmac
import json
import time


def _decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def verify(token: str, secret: str, max_age: int = 60) -> dict:
    """Return the claims of a valid assertion, otherwise raise ValueError.

    `secret` is the WAF_ASSERTION_SECRET configured on the WAF. `max_age` is the
    accepted difference, in seconds, between the issue time and this clock.
    """
    prefix, _, signature = token.rpartition(".")
    version, _, payload = prefix.partition(".")
    if version != "v1" or not payload or "." in payload or not signature:
        raise ValueError("malformed assertion")
    expected = hmac.new(secret.encode(), prefix.encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(expected, _decode(signature)):
        raise ValueError("bad signature")
    claims = json.loads(_decode(payload))
    if not claims.get("ip"):
        raise ValueError("malformed assertion")
    if abs(time.time() - claims.get("ts", 0)) > max_age:
        raise ValueError("assertion outside the allowed clock skew")
    return claims
