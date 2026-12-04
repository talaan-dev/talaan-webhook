# talaan-webhook

CloudEvents 1.0 webhooks for Talaan, HMAC-SHA256 signed.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. Outbound webhooks for every directory change, as CloudEvents 1.0 signed with HMAC-SHA256.

Signed CloudEvents webhooks, one queue per receiver; the event `id` is stable, so receivers can drop duplicates.

Docs: https://talaan-dev.github.io/docs/

## Verifying deliveries

Receivers MUST require `x-talaan-signature-256` and MUST reject a delivery that lacks it. Do not fall back to
the deprecated `x-talaan-signature`: it covers the body only, so a captured body-only signature stays valid
forever. An attacker who strips the new headers could replay it. That is why you should switch.

Headers (names are case-insensitive):

- `x-talaan-timestamp: <t>`: unix seconds of this attempt. Sent even without a secret.
- `x-talaan-signature-256: t=<t>,v1=<hex>`: sent when a secret is set. `<hex>` is the lowercase HMAC-SHA256,
  keyed with the secret, of the ASCII bytes `<t>` + `.` + the raw request body, exactly as received (before any
  JSON parsing).
- `x-talaan-signature: sha256=<hex>`: **deprecated**, HMAC-SHA256 of the body alone. Kept unchanged for existing
  receivers in this release. Planned for removal in a later release.

To verify a delivery:

1. Both `x-talaan-timestamp` and `x-talaan-signature-256` must be present.
2. `signature-256` must contain exactly one `t=` and one `v1=`. `t` must be ASCII digits and equal
   `x-talaan-timestamp`.
3. `|now - t| <= 300` seconds (the recommended tolerance).
4. Recompute the HMAC over `<t>.` + body and compare it with `v1` in constant time.
5. Dedupe on the CloudEvents `id`. This step is required for replay protection within the window: a captured
   delivery still verifies until its timestamp falls outside the tolerance, so a second copy of an event
   with an `id` you already processed must be dropped.

Caveats:

- Receiver clocks must be synced (for example with NTP). A skew larger than the tolerance rejects valid deliveries.
- Without a secret, the timestamp is not signed and gives no integrity. Do not rely on it.
- Each retry has a new timestamp and signature, so a retry verifies on its own. A cluster can also resend the
  same event with the same `id`, which is why step 5 matters.

Python (standard library only; `timestamp` and `signature` are the header values, or `None` if absent):

```python
import hmac, hashlib, time

def verify(secret: bytes, timestamp, signature, body: bytes, tolerance: int = 300) -> bool:
    if timestamp is None or signature is None:
        return False
    if not (timestamp.isascii() and timestamp.isdigit() and len(timestamp) <= 19):
        return False
    pairs = [p.partition("=") for p in signature.split(",")]
    t = [v for k, sep, v in pairs if sep and k == "t"]
    v1 = [v for k, sep, v in pairs if sep and k == "v1"]
    if len(t) != 1 or len(v1) != 1 or t[0] != timestamp or not v1[0].isascii():
        return False
    if abs(int(time.time()) - int(timestamp)) > tolerance:
        return False
    expected = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), v1[0].encode())
```

Rust receivers can call `talaan_webhook::verify(secret, timestamp_header, signature_256_header, body, now, Duration::from_secs(300))`,
which returns `Result<(), VerifyError>`.

```toml
[dependencies]
talaan-webhook = "0.4"
```

License: Apache-2.0
