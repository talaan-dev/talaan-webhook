# talaan-webhook

CloudEvents 1.0 webhooks for Talaan, HMAC-SHA256 signed.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. Outbound webhooks for every directory change, as CloudEvents 1.0 signed with HMAC-SHA256.

Signed CloudEvents webhooks, one queue per receiver; the event `id` is stable, so receivers can drop duplicates.

Docs: https://talaan-dev.github.io/docs/

## Verifying deliveries

Every delivery has these headers (names are case-insensitive):

- `x-talaan-timestamp: <t>`, unix seconds of this attempt. Sent even without a secret.
- `x-talaan-signature-256: t=<t>,v1=<hex>`, only when a secret is set. `<hex>` is the lowercase
  HMAC-SHA256, keyed with the secret, of the ASCII bytes `<t>` + `.` + the raw request body, exactly as
  received (before any JSON parsing). `t` must equal `x-talaan-timestamp`.
- `x-talaan-signature: sha256=<hex>` is **deprecated**: HMAC-SHA256 of the body alone. It is kept unchanged
  for existing receivers; move to `x-talaan-signature-256`.

To verify: check that `x-talaan-timestamp` equals `t`, that `|now - t| <= 300` seconds (recommended
tolerance), then compare `v1` with the recomputed HMAC in constant time. Reject the delivery if any step fails.
Retries are signed afresh, so a receiver can reject a captured delivery once its timestamp is old.

Python (standard library only):

```python
import hmac, hashlib, time

def verify(secret: bytes, timestamp: str, signature: str, body: bytes, tolerance: int = 300) -> bool:
    if not timestamp.isdigit():
        return False
    parts = dict(p.split("=", 1) for p in signature.split(",") if "=" in p)
    if parts.get("t") != timestamp or abs(time.time() - int(timestamp)) > tolerance:
        return False
    expected = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts.get("v1", ""))
```

Rust receivers can call `talaan_webhook::verify(secret, timestamp_header, signature_256_header, body, now, Duration::from_secs(300))`,
which returns `Result<(), VerifyError>`.

```toml
[dependencies]
talaan-webhook = "0.4"
```

License: Apache-2.0
