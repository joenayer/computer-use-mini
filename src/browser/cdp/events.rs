use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

pub(super) const MAX_RING_EVENTS: usize = 200;
const MAX_CONSOLE_TEXT_CHARS: usize = 512;
const MAX_NETWORK_URL_CHARS: usize = 240;

pub(super) fn truncate_text(s: &str, max_chars: usize) -> String {
    if s.len() <= max_chars || s.chars().count() <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn push_ring(ring: &Arc<Mutex<VecDeque<Value>>>, item: Value) {
    let mut q = ring.lock().unwrap_or_else(|e| e.into_inner());
    if q.len() >= MAX_RING_EVENTS {
        q.pop_front();
    }
    q.push_back(item);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_event(
    method: &str,
    params: &Value,
    console: &Arc<Mutex<VecDeque<Value>>>,
    network: &Arc<Mutex<VecDeque<Value>>>,
    dialog: &Arc<Mutex<Option<Value>>>,
    dialog_notify: &Arc<Notify>,
    load_gen: &Arc<AtomicU64>,
    load_notify: &Arc<Notify>,
) {
    match method {
        "Runtime.consoleAPICalled" => {
            let kind = params.get("type").and_then(|v| v.as_str()).unwrap_or("log");
            let args: Vec<String> = params
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .map(|a| {
                            a.get("value")
                                .map(|v| match v {
                                    Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                })
                                .or_else(|| {
                                    a.get("description")
                                        .and_then(|d| d.as_str())
                                        .map(|s| s.to_string())
                                })
                                .unwrap_or_else(|| a.to_string())
                        })
                        .collect()
                })
                .unwrap_or_default();
            let text = truncate_text(&args.join(" "), MAX_CONSOLE_TEXT_CHARS);
            push_ring(console, json!({"level": kind, "text": text}));
        }
        "Runtime.exceptionThrown" => {
            let details = params.get("exceptionDetails").unwrap_or(&Value::Null);
            let raw_text = details
                .pointer("/exception/description")
                .or_else(|| details.get("text"))
                .and_then(|v| v.as_str())
                .unwrap_or("uncaught exception");
            let text = truncate_text(raw_text, MAX_CONSOLE_TEXT_CHARS);
            push_ring(console, json!({"level": "exception", "text": text}));
        }
        "Network.requestWillBeSent" => {
            let raw_url = params
                .pointer("/request/url")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !raw_url.starts_with("data:") {
                let url = truncate_text(raw_url, MAX_NETWORK_URL_CHARS);
                push_ring(
                    network,
                    json!({
                        "event": "request",
                        "request_id": params["requestId"],
                        "method": params.pointer("/request/method"),
                        "url": url,
                        "type": params["type"]
                    }),
                );
            }
        }
        "Network.responseReceived" => {
            let raw_url = params
                .pointer("/response/url")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !raw_url.starts_with("data:") {
                let url = truncate_text(raw_url, MAX_NETWORK_URL_CHARS);
                let req_id = params.get("requestId").and_then(|v| v.as_str());
                let mut q = network.lock().unwrap_or_else(|e| e.into_inner());
                let merged = if let Some(rid) = req_id {
                    if let Some(existing) = q
                        .iter_mut()
                        .rev()
                        .find(|e| e.get("request_id").and_then(|v| v.as_str()) == Some(rid))
                    {
                        existing["event"] = json!("completed");
                        if let Some(status) = params.pointer("/response/status") {
                            existing["status"] = status.clone();
                        }
                        if let Some(mime) = params.pointer("/response/mimeType") {
                            existing["mime"] = mime.clone();
                        }
                        if !url.is_empty() {
                            existing["url"] = json!(url);
                        }
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !merged {
                    if q.len() >= MAX_RING_EVENTS {
                        q.pop_front();
                    }
                    q.push_back(json!({
                        "event": "response",
                        "request_id": params["requestId"],
                        "status": params.pointer("/response/status"),
                        "url": url,
                        "mime": params.pointer("/response/mimeType")
                    }));
                }
            }
        }
        "Network.loadingFailed" => {
            let req_id = params.get("requestId").and_then(|v| v.as_str());
            let mut q = network.lock().unwrap_or_else(|e| e.into_inner());
            let merged = if let Some(rid) = req_id {
                if let Some(existing) = q
                    .iter_mut()
                    .rev()
                    .find(|e| e.get("request_id").and_then(|v| v.as_str()) == Some(rid))
                {
                    existing["event"] = json!("failed");
                    if let Some(err) = params.get("errorText") {
                        existing["error"] = err.clone();
                    }
                    if let Some(canceled) = params.get("canceled") {
                        existing["canceled"] = canceled.clone();
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if !merged {
                if q.len() >= MAX_RING_EVENTS {
                    q.pop_front();
                }
                q.push_back(json!({
                    "event": "failed",
                    "request_id": params["requestId"],
                    "error": params["errorText"],
                    "canceled": params["canceled"]
                }));
            }
        }
        "Page.javascriptDialogOpening" => {
            *dialog.lock().unwrap_or_else(|e| e.into_inner()) = Some(json!({
                "type": params["type"],
                "message": params["message"],
                "default_prompt": params["defaultPrompt"],
                "url": params["url"]
            }));
            dialog_notify.notify_waiters();
        }
        "Page.javascriptDialogClosed" => {
            *dialog.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        "Page.loadEventFired" | "Page.domContentEventFired" => {
            load_gen.fetch_add(1, Ordering::SeqCst);
            load_notify.notify_waiters();
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_event_merges_network_lifecycle_and_truncates_url() {
        let console = Arc::new(Mutex::new(VecDeque::new()));
        let network = Arc::new(Mutex::new(VecDeque::new()));
        let dialog = Arc::new(Mutex::new(None));
        let dialog_notify = Arc::new(Notify::new());
        let load_gen = Arc::new(AtomicU64::new(0));
        let load_notify = Arc::new(Notify::new());

        let long_url = format!("https://example.com/{}", "a".repeat(300));
        record_event(
            "Network.requestWillBeSent",
            &json!({
                "requestId": "req-1",
                "type": "XHR",
                "request": {"method": "GET", "url": long_url}
            }),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        record_event(
            "Network.responseReceived",
            &json!({
                "requestId": "req-1",
                "response": {
                    "url": long_url,
                    "status": 200,
                    "mimeType": "application/json"
                }
            }),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );

        record_event(
            "Network.requestWillBeSent",
            &json!({
                "requestId": "req-2",
                "type": "Fetch",
                "request": {"method": "POST", "url": "https://example.com/fail"}
            }),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        record_event(
            "Network.loadingFailed",
            &json!({
                "requestId": "req-2",
                "errorText": "net::ERR_FAILED",
                "canceled": false
            }),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );

        let evs = network.lock().unwrap();
        assert_eq!(
            evs.len(),
            2,
            "response/failure should merge into existing request entries"
        );
        assert_eq!(evs[0]["request_id"], "req-1");
        assert_eq!(evs[0]["event"], "completed");
        assert_eq!(evs[0]["status"], 200);
        assert_eq!(evs[0]["mime"], "application/json");
        assert_eq!(evs[0]["method"], "GET");
        let recorded_url = evs[0]["url"].as_str().unwrap();
        assert_eq!(recorded_url.chars().count(), MAX_NETWORK_URL_CHARS);
        assert!(recorded_url.ends_with("..."));

        assert_eq!(evs[1]["request_id"], "req-2");
        assert_eq!(evs[1]["event"], "failed");
        assert_eq!(evs[1]["error"], "net::ERR_FAILED");
        assert_eq!(evs[1]["canceled"], false);
    }

    #[test]
    fn record_event_truncates_console_and_tracks_dialog_and_load_gen() {
        let console = Arc::new(Mutex::new(VecDeque::new()));
        let network = Arc::new(Mutex::new(VecDeque::new()));
        let dialog = Arc::new(Mutex::new(None));
        let dialog_notify = Arc::new(Notify::new());
        let load_gen = Arc::new(AtomicU64::new(0));
        let load_notify = Arc::new(Notify::new());

        let long_msg = "x".repeat(900);
        record_event(
            "Runtime.consoleAPICalled",
            &json!({"type": "error", "args": [{"value": long_msg}]}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        record_event(
            "Runtime.exceptionThrown",
            &json!({"exceptionDetails": {"text": "y".repeat(700)}}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        record_event(
            "Page.javascriptDialogOpening",
            &json!({"type": "confirm", "message": "Delete?", "defaultPrompt": "", "url": "https://example.com"}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        record_event(
            "Page.domContentEventFired",
            &json!({}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        record_event(
            "Page.loadEventFired",
            &json!({}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );

        let logs = console.lock().unwrap();
        assert_eq!(logs.len(), 2);
        let t0 = logs[0]["text"].as_str().unwrap();
        assert_eq!(t0.chars().count(), MAX_CONSOLE_TEXT_CHARS);
        assert!(t0.ends_with("..."));
        let t1 = logs[1]["text"].as_str().unwrap();
        assert_eq!(t1.chars().count(), MAX_CONSOLE_TEXT_CHARS);
        assert!(t1.ends_with("..."));

        assert_eq!(
            dialog.lock().unwrap().as_ref().unwrap()["message"],
            "Delete?"
        );
        assert_eq!(load_gen.load(Ordering::SeqCst), 2);

        record_event(
            "Page.javascriptDialogClosed",
            &json!({"result": true, "userInput": ""}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        assert!(
            dialog.lock().unwrap().is_none(),
            "Page.javascriptDialogClosed must clear pending_dialog"
        );
    }

    #[test]
    fn truncate_text_handles_fast_path_and_multibyte_utf8() {
        assert_eq!(truncate_text("hello", 10), "hello");
        assert_eq!(truncate_text("hello", 5), "hello");
        assert_eq!(truncate_text("hello world", 8), "hello...");
        assert_eq!(truncate_text("🚀🔥✨🎉", 4), "🚀🔥✨🎉");
        assert_eq!(truncate_text("🚀🔥✨🎉!", 4), "🚀...");
        assert_eq!(truncate_text("abcdef", 3), "abc");
    }
}
