# talaan-webhook

CloudEvents 1.0 webhooks for Talaan, HMAC-SHA256 signed.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. Outbound webhooks for every directory change, as CloudEvents 1.0 signed with HMAC-SHA256.

Signed CloudEvents webhooks, one queue per receiver; the event `id` is stable, so receivers can drop duplicates.

Docs: https://talaan-dev.github.io/docs/

```toml
[dependencies]
talaan-webhook = "0.4"
```

License: Apache-2.0
