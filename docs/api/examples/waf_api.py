#!/usr/bin/env python3
"""Signed client for the Webxtra management API (standard library only).

usage: waf_api.py METHOD PATH [JSON_BODY]

Environment: WAF_ACCESS_KEY, WAF_SECRET_KEY, WAF_API_URL (default
http://127.0.0.1:9090).
"""
import hashlib
import hmac
import os
import secrets
import sys
import time
import urllib.error
import urllib.request


def call(method, path, body=b"", *, base_url, access_key, secret_key, timeout=10):
    """Send one signed request and return (status, response text).

    `path` includes the query string, already percent-encoded.
    """
    method = method.upper()
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = "\n".join((method, path, timestamp, nonce, body_hash))
    signature = hmac.new(secret_key.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    headers = {
        "Authorization": f"WAF-HMAC-SHA256 Credential={access_key}, Signature={signature}",
        "X-WAF-Date": timestamp,
        "X-WAF-Nonce": nonce,
        "X-WAF-Content-SHA256": body_hash,
    }
    if body:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(base_url.rstrip("/") + path, data=body or None, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def main(argv):
    if len(argv) not in (3, 4) or not argv[2].startswith("/"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    try:
        access_key, secret_key = os.environ["WAF_ACCESS_KEY"], os.environ["WAF_SECRET_KEY"]
    except KeyError as missing:
        print(f"set {missing.args[0]}", file=sys.stderr)
        return 2
    status, text = call(
        argv[1],
        argv[2],
        argv[3].encode() if len(argv) == 4 else b"",
        base_url=os.environ.get("WAF_API_URL", "http://127.0.0.1:9090"),
        access_key=access_key,
        secret_key=secret_key,
    )
    print(f"HTTP {status}", file=sys.stderr)
    print(text)
    return 0 if status < 400 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
