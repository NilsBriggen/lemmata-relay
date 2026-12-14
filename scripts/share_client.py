#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["cryptography>=42"]
# ///
"""Reference client for the zero-knowledge share protocol (see docs/CRYPTO.md).

Doubles as a smoke test against a running relay and as an interoperability check for the
browser viewer: everything the viewer decrypts here was encrypted by independent code.

  share_client.py create  review.pdf [--password PW] [--ttl 14]   -> prints the review URL
  share_client.py refresh STATE.json review.pdf                    -> same link, new revision
  share_client.py comments STATE.json                              -> decrypts reviewer comments
  share_client.py revoke  STATE.json

`create` writes STATE.json (share id, owner token, key, salt). Treat it like a password.
"""
import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.request

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PBKDF2_ROUNDS = 600_000
KDF_INFO = b"lemmata-relay/v1/share-key"


def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def effective_key(k: bytes, password: str | None, salt: bytes | None) -> bytes:
    """K_eff = K when no password, else HKDF-SHA256(ikm=K, salt=PBKDF2(password, salt), info)."""
    if not password:
        return k
    assert salt is not None, "a password needs a salt"
    stretched = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ROUNDS).derive(
        password.encode()  # callers pass NFC-normalised text
    )
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=stretched, info=KDF_INFO).derive(k)


def call(method, url, body=None, headers=None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--relay", default=os.environ.get("RELAY_URL", "http://127.0.0.1:8080"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("pdf")
    c.add_argument("--password")
    c.add_argument("--ttl", type=int, default=14, choices=[1, 7, 14, 30])
    c.add_argument("--state", default="share-state.json")
    r = sub.add_parser("refresh")
    r.add_argument("state")
    r.add_argument("pdf")
    r.add_argument("--ttl", type=int)
    m = sub.add_parser("comments")
    m.add_argument("state")
    d = sub.add_parser("revoke")
    d.add_argument("state")
    args = ap.parse_args()
    relay = args.relay.rstrip("/")

    if args.cmd == "create":
        k = os.urandom(32)
        salt = os.urandom(16) if args.password else None
        key = effective_key(k, args.password, salt)
        nonce = os.urandom(12)
        blob = AESGCM(key).encrypt(nonce, open(args.pdf, "rb").read(), None)
        headers = {"X-Nonce": b64e(nonce), "X-Ttl-Days": str(args.ttl), "Content-Type": "application/octet-stream"}
        if salt:
            headers["X-Password-Salt"] = b64e(salt)
        status, _, body = call("POST", f"{relay}/api/v1/shares", blob, headers)
        if status != 201:
            print(f"create failed: {status} {body.decode()}", file=sys.stderr)
            return 1
        res = json.loads(body)
        state = {"relay": relay, "share_id": res["share_id"], "owner_token": res["owner_token"], "k": b64e(k),
                 "salt": b64e(salt) if salt else None, "password": args.password}
        with open(args.state, "w") as f:
            json.dump(state, f)
        os.chmod(args.state, 0o600)
        print(f"{relay}/s/{res['share_id']}#k={b64e(k)}")
        return 0

    state = json.load(open(args.state))
    relay = state["relay"]
    k = b64d(state["k"])
    salt = b64d(state["salt"]) if state["salt"] else None
    key = effective_key(k, state.get("password"), salt)
    base = f"{relay}/api/v1/shares/{state['share_id']}"

    if args.cmd == "refresh":
        nonce = os.urandom(12)
        blob = AESGCM(key).encrypt(nonce, open(args.pdf, "rb").read(), None)
        headers = {"X-Nonce": b64e(nonce), "Authorization": f"Bearer {state['owner_token']}"}
        if args.ttl:
            headers["X-Ttl-Days"] = str(args.ttl)
        status, _, body = call("PUT", base, blob, headers)
        print(status, body.decode())
        return 0 if status == 200 else 1

    if args.cmd == "comments":
        status, _, body = call("GET", f"{base}/comments?since=0")
        if status != 200:
            print(status, body.decode(), file=sys.stderr)
            return 1
        res = json.loads(body)
        for c in res["comments"]:
            plain = AESGCM(key).decrypt(b64d(c["nonce"]), b64d(c["ciphertext"]), None)
            print(json.dumps({"seq": c["seq"], "revision": c["revision"], **json.loads(plain)}))
        return 0

    if args.cmd == "revoke":
        status, _, body = call("DELETE", base, None, {"Authorization": f"Bearer {state['owner_token']}"})
        print(status)
        return 0 if status == 204 else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
