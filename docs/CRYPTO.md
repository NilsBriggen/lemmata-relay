# Share protocol and cryptography (v1)

The relay is a dumb, zero-knowledge store. Everything below happens in Lemmata (author) and in the
browser viewer (reviewers); the server only ever handles ciphertext and random identifiers.
`scripts/share_client.py` is an independent reference implementation and the browser viewer
(`assets/share.js`) is verified against it.

## Keys

| Name | What | Where it lives |
| --- | --- | --- |
| `K` | 32 random bytes per share | **Only** in the URL fragment `#k=base64url(K)`. Never sent to the server. |
| `password` | optional, reviewer password | author's head; typed into the viewer |
| `salt` | 16 random bytes (8-64 accepted), only with a password | stored by the relay, returned as `password_salt` |
| `K_eff` | the AES-256-GCM key actually used | derived locally, never stored |
| `owner_token` | 32 random bytes, base64url | returned once by `POST /shares`; the relay keeps `SHA-256(owner_token)` |

```
K_eff = K                                                         # no password
K_eff = HKDF-SHA256(ikm  = K,
                    salt = PBKDF2-HMAC-SHA256(NFC(password), salt, 600_000 iterations, 32 bytes),
                    info = "lemmata-relay/v1/share-key", 32 bytes)  # with password
```

All binary values on the wire are **base64url without padding** (padding is tolerated on input).

## Encryption

* Cipher: AES-256-GCM, 96-bit random nonce, 128-bit tag appended to the ciphertext (WebCrypto's layout).
* Share blob: `AES-GCM(K_eff, nonce, pdf_bytes)`, no associated data. The nonce travels in the `X-Nonce` header
  and is stored by the relay next to the blob. **Every revision uses a fresh nonce** (`PUT` requires a new `X-Nonce`).
* Comment: `AES-GCM(K_eff, nonce, utf8(json))` with a fresh nonce per comment, where the plaintext JSON is

  ```json
  { "author": "Rita", "page": 3, "x": 0.25, "y": 0.5, "quote": "optional selected text",
    "body": "Please clarify.", "created_at": 1800000000000 }
  ```

  `page` is 1-based; `x`/`y` are fractions (0-1) of the page width/height measured from the top-left;
  `created_at` is unix milliseconds. Plaintext is limited so that the ciphertext stays under 8 KB.

The server cannot tell a valid ciphertext from random bytes; a wrong key makes GCM authentication fail
on the client, which the viewer reports as "wrong password / damaged link".

## HTTP API

| Call | Auth | Notes |
| --- | --- | --- |
| `POST /api/v1/shares` | none, rate limited | body = ciphertext (`application/octet-stream`, 16 B - 25 MB). Headers: `X-Nonce` (required), `X-Ttl-Days` (1/7/14/30, default 14), `X-Password-Salt` (optional). → `201 {share_id, owner_token, revision: 1, expires_at, ttl_days}` |
| `GET /api/v1/shares/{id}` | none | public metadata: `revision, expires_at, updated_at, size, nonce, password_salt, comment_count` |
| `GET /api/v1/shares/{id}/blob` | none | ciphertext; headers `X-Revision, X-Expires-At, X-Nonce, X-Password-Salt?` |
| `PUT /api/v1/shares/{id}` | `Bearer owner_token` | in-place refresh: replaces the blob, `revision += 1`, expiry reset to now + `X-Ttl-Days` (default: the share's previous TTL). `X-Nonce` required; `X-Password-Salt`, if sent, must equal the stored one. Comments are kept. → `200 {share_id, revision, expires_at, ttl_days}` |
| `DELETE /api/v1/shares/{id}` | `Bearer owner_token` | immediate hard delete of blob, comments and row → `204` |
| `POST /api/v1/shares/{id}/comments` | none, rate limited | `{comment_id, revision, nonce, ciphertext}`; `comment_id` is client-chosen (`[A-Za-z0-9_-]{1,64}`), a retry with the same id is idempotent (`200`, original `seq`). `revision` must be 1..current. Max 8 KB ciphertext, 500 comments per share (`409` beyond). → `201 {seq, comment_id}` |
| `GET /api/v1/shares/{id}/comments?since=N` | none | comments with `seq > N`, oldest first, `{comments: [{seq, comment_id, revision, nonce, ciphertext, created_at}], next_cursor, revision, expires_at}` |

Error responses are `{"error": "..."}` with the usual status codes (`400, 401, 403, 404, 409, 413, 429` with
`Retry-After`, `507` when the 5 GB disk cap would be exceeded). Expired shares answer `404` immediately, even
before the hourly janitor has physically deleted them.

## Revision semantics

`revision` starts at 1 and increases by one on each `PUT`. Reviewers' pages poll the comments endpoint (it carries the
current `revision`); when it is higher than the revision they loaded, the viewer shows *"New draft available — reload"*.
Because the link, and therefore `K`, never changes, reload simply fetches the new blob. Comments remember the revision
they were written against, so the viewer and Lemmata can mark them as belonging to an earlier draft.

## What the relay can and cannot learn

Can: that a share exists, its approximate size, creation/update/expiry times, revision count, number and size of
comments, whether a password is set, and the connecting IP while a request is in flight (rate limiting keeps it in memory only).

Cannot: the PDF, the key, the password, author names, comment text or positions, or which page a comment is on.

Not protected: whoever holds the complete link can read and comment; the author can rotate access only by revoking the share.
