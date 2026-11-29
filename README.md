# talaan-webhook

CloudEvents 1.0 webhooks for Talaan, HMAC-SHA256 signed.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. Outbound webhooks for every directory change, as CloudEvents 1.0 signed with HMAC-SHA256.

```toml
[dependencies]
talaan-webhook = { git = "https://github.com/talaan-dev/talaan-webhook", tag = "v0.2.0" }
```

License: Apache-2.0
