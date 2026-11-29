//! Outbound webhooks as CloudEvents 1.0 (structured JSON mode), HMAC-SHA256 signed.
//! Best effort: a bounded queue per receiver and a few retries. Consumers that must not miss a change
//! read the durable feed at `/api/v1/events?after=<seq>` instead.

use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use serde_json::json;
use sha2::Sha256;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
use talaan_core::{DirectoryEvent, EventSink, Observer, application::directory::redact_event};
use tokio::sync::mpsc;

const QUEUE: usize = 1024;
const ATTEMPTS: u32 = 4;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookTarget {
    pub url: String,
    /// HMAC-SHA256 key; when set every delivery carries `X-Talaan-Signature: sha256=<hex>`.
    pub secret: Option<String>,
}

pub struct Webhooks {
    /// One queue per target, so a slow or failing receiver never delays the others.
    queues: Vec<mpsc::Sender<DirectoryEvent>>,
    observer: Arc<dyn Observer>,
}

pub fn cloud_event(ev: &DirectoryEvent, source: &str) -> serde_json::Value {
    let ev = redact_event(ev.clone());
    let time =
        humantime::format_rfc3339_millis(UNIX_EPOCH + Duration::from_millis(ev.at_ms)).to_string();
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

pub fn sign(secret: &str, body: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC takes any key length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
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
        let mut req = client
            .post(&t.url)
            .header("content-type", "application/cloudevents+json")
            .body(body.to_vec());
        if let Some(s) = &t.secret {
            req = req.header("x-talaan-signature", sign(s, body));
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
}
