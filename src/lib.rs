//! Outbound webhooks as CloudEvents 1.0 (structured JSON mode), HMAC-SHA256 signed.
//! Best effort: a bounded queue per receiver and a few retries. Consumers that must not miss a change
//! read the durable feed at `/api/v1/events?after=<seq>` instead.
//! Receivers verify deliveries with [`verify`]; see the README for the header format.

use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use serde_json::json;
use sha2::Sha256;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use talaan_core::{DirectoryEvent, EventSink, Observer, application::directory::redact_event};
use tokio::sync::mpsc;

const QUEUE: usize = 1024;
const ATTEMPTS: u32 = 4;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookTarget {
    pub url: String,
    /// HMAC-SHA256 key. When set, every delivery also carries `x-talaan-signature-256` and the
    /// deprecated `x-talaan-signature`. Every delivery carries `x-talaan-timestamp`.
    pub secret: Option<String>,
}

pub struct Webhooks {
    /// One queue per target, so a slow or failing receiver never delays the others.
    queues: Vec<mpsc::Sender<DirectoryEvent>>,
    observer: Arc<dyn Observer>,
}

/// UTC `YYYY-MM-DDTHH:MM:SS.mmmZ` for unix milliseconds (CloudEvents `time`).
fn rfc3339_millis(at_ms: u64) -> String {
    let (secs, ms) = (at_ms / 1000, at_ms % 1000);
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Howard Hinnant's civil_from_days, counting from 0000-03-01 so leap days end the year.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

pub fn cloud_event(ev: &DirectoryEvent, source: &str) -> serde_json::Value {
    let ev = redact_event(ev.clone());
    let time = rfc3339_millis(ev.at_ms);
    json!({
        "specversion": "1.0",
        // Stable, so a receiver can drop an event sent twice (a cluster resends after a leader
        // change). The time keeps it unique if a log is ever rebuilt from seq 1.
        "id": format!("{}-{}", ev.seq, ev.at_ms),
        "source": source,
        "type": format!("talaan.entry.{}", ev.kind.as_str()),
        "subject": ev.dn,
        "time": time,
        "datacontenttype": "application/json",
        "talaanseq": ev.seq,
        "data": { "seq": ev.seq, "actor": ev.actor, "dn": ev.dn, "entry": ev.entry },
    })
}

/// Deprecated body-only signature, kept unchanged for existing receivers.
pub fn sign(secret: &str, body: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC takes any key length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// HMAC-SHA256 over `<ts>.` followed by the raw body bytes.
fn signed_mac(secret: &str, ts: &str, body: &[u8]) -> Hmac<Sha256> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC takes any key length");
    mac.update(ts.as_bytes());
    mac.update(b".");
    mac.update(body);
    mac
}

/// The headers of one delivery attempt. `ts` is unix seconds of this attempt.
fn delivery_headers(secret: Option<&str>, body: &[u8], ts: u64) -> Vec<(&'static str, String)> {
    let ts = ts.to_string();
    let mut headers = vec![("x-talaan-timestamp", ts.clone())];
    if let Some(s) = secret {
        let v1 = hex::encode(signed_mac(s, &ts, body).finalize().into_bytes());
        headers.push(("x-talaan-signature", sign(s, body)));
        headers.push(("x-talaan-signature-256", format!("t={ts},v1={v1}")));
    }
    headers
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// A header is missing, repeated, not digits or not hex.
    Malformed,
    /// The signature does not match the secret, body and timestamp, or the two timestamps differ.
    BadSignature,
    /// The timestamp is more than the tolerance before `now`.
    TooOld,
    /// The timestamp is more than the tolerance after `now`.
    TooNew,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed webhook signature headers",
            Self::BadSignature => "webhook signature does not match",
            Self::TooOld => "webhook timestamp is too old",
            Self::TooNew => "webhook timestamp is too far in the future",
        })
    }
}

impl std::error::Error for VerifyError {}

/// Verifies a delivery. `timestamp_header` is `x-talaan-timestamp`, `signature_header` is
/// `x-talaan-signature-256`, `now` is unix seconds, and `tolerance` is compared in whole seconds.
pub fn verify(
    secret: &str,
    timestamp_header: &str,
    signature_header: &str,
    body: &[u8],
    now: u64,
    tolerance: Duration,
) -> Result<(), VerifyError> {
    let (mut t, mut v1) = (None, None);
    for part in signature_header.split(',') {
        let Some((key, v)) = part.split_once('=') else {
            continue;
        };
        let slot = match key {
            "t" => &mut t,
            "v1" => &mut v1,
            _ => continue,
        };
        if slot.replace(v).is_some() {
            return Err(VerifyError::Malformed);
        }
    }
    let (t, v1) = (
        t.ok_or(VerifyError::Malformed)?,
        v1.ok_or(VerifyError::Malformed)?,
    );
    // `parse` alone accepts a leading `+`, which would make the signed bytes ambiguous.
    if !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VerifyError::Malformed);
    }
    let ts: u64 = t.parse().map_err(|_| VerifyError::Malformed)?;
    let tag = match hex::decode(v1) {
        Ok(tag) if !tag.is_empty() => tag,
        _ => return Err(VerifyError::Malformed),
    };
    // The signed timestamp is the only one used below; the header must agree with it.
    if timestamp_header != t {
        return Err(VerifyError::BadSignature);
    }
    signed_mac(secret, t, body)
        .verify_slice(&tag)
        .map_err(|_| VerifyError::BadSignature)?;
    let tolerance = tolerance.as_secs();
    if ts.abs_diff(now) <= tolerance {
        Ok(())
    } else if ts < now {
        Err(VerifyError::TooOld)
    } else {
        Err(VerifyError::TooNew)
    }
}

impl Webhooks {
    /// Must be called inside a Tokio runtime.
    pub fn start(
        targets: Vec<WebhookTarget>,
        source: String,
        observer: Arc<dyn Observer>,
    ) -> Arc<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("reqwest client");
        let mut queues = Vec::with_capacity(targets.len());
        for t in targets {
            let (tx, mut rx) = mpsc::channel::<DirectoryEvent>(QUEUE);
            let (client, source, obs) = (client.clone(), source.clone(), observer.clone());
            // Each target receives events in log order.
            tokio::spawn(async move {
                while let Some(ev) = rx.recv().await {
                    let body = serde_json::to_vec(&cloud_event(&ev, &source)).expect("json");
                    let ok = deliver(&client, &t, &body).await;
                    obs.webhook(if ok { "delivered" } else { "failed" });
                    if !ok {
                        tracing::warn!(url = %t.url, seq = ev.seq, "webhook delivery failed");
                    }
                }
            });
            queues.push(tx);
        }
        Arc::new(Self { queues, observer })
    }
}

async fn deliver(client: &reqwest::Client, t: &WebhookTarget, body: &[u8]) -> bool {
    for attempt in 0..ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
        }
        // A fresh timestamp and signature for every attempt. A broken clock fails this attempt
        // only; panicking here would end the target's delivery loop.
        let Ok(ts) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            tracing::warn!(url = %t.url, "system clock is before 1970; skipping this attempt");
            continue;
        };
        let ts = ts.as_secs();
        let mut req = client
            .post(&t.url)
            .header("content-type", "application/cloudevents+json")
            .body(body.to_vec());
        for (name, value) in delivery_headers(t.secret.as_deref(), body, ts) {
            req = req.header(name, value);
        }
        match req.send().await {
            Ok(r) if r.status().is_success() => return true,
            // 4xx other than 429 will not get better by retrying.
            Ok(r) if r.status().is_client_error() && r.status().as_u16() != 429 => return false,
            _ => {}
        }
    }
    false
}

impl EventSink for Webhooks {
    fn publish(&self, ev: &DirectoryEvent) {
        for q in &self.queues {
            if q.try_send(ev.clone()).is_err() {
                self.observer.webhook("dropped");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use talaan_core::{Entry, EventKind};

    #[test]
    fn cloud_event_time_is_rfc3339_millis() {
        // Known answers: the epoch, a leap day, 2100 (not a leap year), and the docs example.
        for (ms, want) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (5, "1970-01-01T00:00:00.005Z"),
            (951_782_400_000, "2000-02-29T00:00:00.000Z"),
            (4_107_542_400_000, "2100-03-01T00:00:00.000Z"),
            (253_402_300_799_999, "9999-12-31T23:59:59.999Z"),
            (1_795_947_302_114, "2026-11-29T10:15:02.114Z"),
        ] {
            assert_eq!(rfc3339_millis(ms), want, "at_ms={ms}");
        }
    }

    #[test]
    fn event_shape_and_signature() {
        let ev = DirectoryEvent {
            seq: 7,
            at_ms: 0,
            actor: "cn=admin".into(),
            dn: "uid=a,dc=x".into(),
            kind: EventKind::Added,
            entry: Some(
                Entry::new("uid=a,dc=x")
                    .with("userPassword", &["h"])
                    .with("uid", &["a"]),
            ),
            from: None,
        };
        let ce = cloud_event(&ev, "talaan://test");
        assert_eq!(ce["specversion"], "1.0");
        assert_eq!(ce["type"], "talaan.entry.added");
        assert_eq!(ce["id"], "7-0", "the same event always gets the same id");
        assert_eq!(cloud_event(&ev, "talaan://x")["id"], ce["id"]);
        assert_eq!(ce["time"], "1970-01-01T00:00:00.000Z");
        assert!(!ce.to_string().to_lowercase().contains("userpassword"));
        // RFC 4231 test case 2.
        assert_eq!(
            sign("Jefe", b"what do ya want for nothing?"),
            "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    const BODY: &[u8] = b"what do ya want for nothing?";
    const TS: u64 = 1_700_000_000;
    const FIVE_MIN: Duration = Duration::from_secs(300);

    /// Headers of one delivery signed with the key "Jefe" at `TS`.
    fn signed(ts: u64) -> (String, String) {
        let h = delivery_headers(Some("Jefe"), BODY, ts);
        let get = |name| h.iter().find(|(n, _)| *n == name).unwrap().1.clone();
        (get("x-talaan-timestamp"), get("x-talaan-signature-256"))
    }

    #[test]
    fn signature_256_known_answer() {
        // Derived outside this code: `printf '1700000000.' ; printf '%s' 'what do ya want for
        // nothing?' | openssl dgst -sha256 -hmac Jefe`, cross-checked with Python's hmac module.
        let (ts, sig) = signed(TS);
        assert_eq!(ts, "1700000000");
        assert_eq!(
            sig,
            "t=1700000000,v1=1cdd0650c8be1cb0974b1788d458b1e781206cfef59b85faafc582d2e182c57e"
        );
    }

    #[test]
    fn delivery_headers_keep_the_old_signature() {
        let h = delivery_headers(Some("Jefe"), BODY, TS);
        let old = h.iter().find(|(n, _)| *n == "x-talaan-signature").unwrap();
        assert_eq!(old.1, sign("Jefe", BODY));
        assert_eq!(
            old.1,
            "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // No secret, no signatures; the timestamp is still sent.
        let plain = delivery_headers(None, BODY, TS);
        assert_eq!(
            plain,
            vec![("x-talaan-timestamp", "1700000000".to_string())]
        );
    }

    #[test]
    fn verify_accepts_a_good_delivery() {
        let (ts, sig) = signed(TS);
        assert_eq!(verify("Jefe", &ts, &sig, BODY, TS + 10, FIVE_MIN), Ok(()));
    }

    #[test]
    fn verify_rejects_tampering() {
        let (ts, sig) = signed(TS);
        let now = TS;
        assert_eq!(
            verify("Jefe", &ts, &sig, b"tampered", now, FIVE_MIN),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            verify("other", &ts, &sig, BODY, now, FIVE_MIN),
            Err(VerifyError::BadSignature)
        );
        // Replay: a fresh timestamp header with an old, valid signature header.
        assert_eq!(
            verify("Jefe", "1700000600", &sig, BODY, 1_700_000_600, FIVE_MIN),
            Err(VerifyError::BadSignature)
        );
        // The signed timestamp changed, the signature did not.
        let forged = sig.replace("t=1700000000", "t=1700000600");
        assert_eq!(
            verify("Jefe", "1700000600", &forged, BODY, 1_700_000_600, FIVE_MIN),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn verify_enforces_the_tolerance_inclusively() {
        let (ts, sig) = signed(TS);
        assert_eq!(verify("Jefe", &ts, &sig, BODY, TS + 300, FIVE_MIN), Ok(()));
        assert_eq!(
            verify("Jefe", &ts, &sig, BODY, TS + 301, FIVE_MIN),
            Err(VerifyError::TooOld)
        );
        assert_eq!(verify("Jefe", &ts, &sig, BODY, TS - 300, FIVE_MIN), Ok(()));
        assert_eq!(
            verify("Jefe", &ts, &sig, BODY, TS - 301, FIVE_MIN),
            Err(VerifyError::TooNew)
        );
    }

    #[test]
    fn verify_rejects_malformed_headers() {
        let (ts, sig) = signed(TS);
        let v1 = sig.split_once(",v1=").unwrap().1.to_string();
        let cases = [
            "".to_string(),
            format!("v1={v1}"),                           // no t
            format!("t={TS}"),                            // no v1
            format!("t={TS},t={TS},v1={v1}"),             // repeated t
            format!("t={TS},v1={v1},v1={v1}"),            // repeated v1
            format!("t=+{TS},v1={v1}"),                   // sign is not a digit
            format!("t=,v1={v1}"),                        // empty t
            format!("t=99999999999999999999999,v1={v1}"), // does not fit in u64
            format!("t={TS},v1=zz"),                      // not hex
            format!("t={TS},v1="),                        // empty tag
        ];
        for header in cases {
            assert_eq!(
                verify("Jefe", &ts, &header, BODY, TS, FIVE_MIN),
                Err(VerifyError::Malformed),
                "{header}"
            );
        }
    }
}
