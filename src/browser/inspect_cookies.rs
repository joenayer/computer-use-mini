use super::super::act_cdp_classify::{dialog_opened_metadata, is_dialog_opened};
use super::super::cdp::{is_cdp_timeout_error, ActiveProfile, TabSession};
use super::super::{build_dialog_blocked_payload, fetch, BrowserEngine};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;

pub(super) enum InspectCdpOutcome {
    Value(Value),
    BlockedByDialog(Value),
}

pub(super) fn classify_inspect_cdp_result(
    base: Value,
    res: Value,
    fallback_dlg: Option<&Value>,
) -> InspectCdpOutcome {
    if is_dialog_opened(&res) {
        return InspectCdpOutcome::BlockedByDialog(build_dialog_blocked_payload(
            base,
            dialog_opened_metadata(&res, fallback_dlg),
            false,
        ));
    }
    InspectCdpOutcome::Value(res)
}

pub(super) fn format_inspect_cookies_response(
    mut base: Value,
    res: Value,
    domain: Option<&str>,
    fallback_dlg: Option<&Value>,
) -> Value {
    match classify_inspect_cdp_result(base.clone(), res, fallback_dlg) {
        InspectCdpOutcome::BlockedByDialog(payload) => payload,
        InspectCdpOutcome::Value(v) => {
            let cookies = v
                .get("cookies")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let filtered = fetch::filter_cookies_by_domain(cookies, domain);
            base["count"] = json!(filtered.len());
            base["cookies"] = Value::Array(filtered);
            base
        }
    }
}

impl BrowserEngine {
    pub(super) async fn call_inspect_cdp_dialog_aware(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        method: &str,
        params: Value,
        base: &Value,
    ) -> Result<InspectCdpOutcome> {
        if let Some(dlg) = sess.pending_dialog_snapshot() {
            return Ok(InspectCdpOutcome::BlockedByDialog(
                build_dialog_blocked_payload(base.clone(), Some(&dlg), false),
            ));
        }
        let res = match self
            .call_tab_cdp_dialog_aware(profile, tab_id, sess, method, params)
            .await
        {
            Ok(v) => v,
            Err(e) if is_cdp_timeout_error(&e) => {
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(InspectCdpOutcome::BlockedByDialog(
                        build_dialog_blocked_payload(base.clone(), Some(&dlg), false),
                    ));
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        let live = sess.pending_dialog_snapshot();
        match classify_inspect_cdp_result(base.clone(), res, live.as_ref()) {
            InspectCdpOutcome::BlockedByDialog(payload) => {
                Ok(InspectCdpOutcome::BlockedByDialog(payload))
            }
            InspectCdpOutcome::Value(v) => {
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(InspectCdpOutcome::BlockedByDialog(
                        build_dialog_blocked_payload(base.clone(), Some(&dlg), false),
                    ));
                }
                Ok(InspectCdpOutcome::Value(v))
            }
        }
    }

    pub(super) async fn inspect_bypass_sw(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        base: &mut Value,
    ) -> Result<Option<Value>> {
        if let Ok(InspectCdpOutcome::BlockedByDialog(payload)) = self
            .call_inspect_cdp_dialog_aware(profile, tab_id, sess, "Network.enable", json!({}), base)
            .await
        {
            return Ok(Some(payload));
        }
        if let InspectCdpOutcome::BlockedByDialog(payload) = self
            .call_inspect_cdp_dialog_aware(
                profile,
                tab_id,
                sess,
                "Network.setBypassServiceWorker",
                json!({"bypass": true}),
                base,
            )
            .await?
        {
            return Ok(Some(payload));
        }
        base["bypass_sw"] = json!(true);
        Ok(None)
    }

    pub(super) async fn inspect_cookies(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        base: Value,
        domain: Option<&str>,
    ) -> Result<Value> {
        let res = match self
            .call_inspect_cdp_dialog_aware(
                profile,
                tab_id,
                sess,
                "Network.getCookies",
                json!({}),
                &base,
            )
            .await?
        {
            InspectCdpOutcome::BlockedByDialog(payload) => return Ok(payload),
            InspectCdpOutcome::Value(v) => v,
        };
        let live = sess.pending_dialog_snapshot();
        Ok(format_inspect_cookies_response(
            base,
            res,
            domain,
            live.as_ref(),
        ))
    }

    pub(super) async fn inspect_set_cookies(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        mut base: Value,
        set_cookies: Option<Vec<Value>>,
    ) -> Result<Value> {
        let cookies =
            set_cookies.ok_or_else(|| anyhow!("missing 'cookies' array for mode='set_cookies'"))?;
        let count = cookies.len();
        if let InspectCdpOutcome::BlockedByDialog(payload) = self
            .call_inspect_cdp_dialog_aware(
                profile,
                tab_id,
                sess,
                "Network.setCookies",
                json!({"cookies": cookies}),
                &base,
            )
            .await?
        {
            return Ok(payload);
        }
        base["set"] = json!(count);
        Ok(base)
    }

    pub(super) async fn inspect_sync_cookies(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        mut base: Value,
        source_profile: &str,
        domain: Option<&str>,
    ) -> Result<Value> {
        let src_profile = self
            .resolve_profile(&json!({"profile": source_profile}))
            .await?;
        let (src_tab_id, mut src_sess) = self.get_tab_session(&src_profile, None).await?;
        let mut src_base = Self::profile_meta(&src_profile);
        src_base["tab_id"] = json!(src_tab_id);
        src_base["source_profile"] = json!(src_profile.kind);
        src_base["target_profile"] = json!(profile.kind);
        let res = match self
            .call_inspect_cdp_dialog_aware(
                &src_profile,
                &src_tab_id,
                &mut src_sess,
                "Network.getCookies",
                json!({}),
                &src_base,
            )
            .await?
        {
            InspectCdpOutcome::BlockedByDialog(payload) => return Ok(payload),
            InspectCdpOutcome::Value(v) => v,
        };
        let cookies = res
            .get("cookies")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let filtered = fetch::filter_cookies_by_domain(cookies, domain);
        let count = filtered.len();
        base["source_profile"] = json!(src_profile.kind);
        base["target_profile"] = json!(profile.kind);
        if !filtered.is_empty() {
            if let InspectCdpOutcome::BlockedByDialog(payload) = self
                .call_inspect_cdp_dialog_aware(
                    profile,
                    tab_id,
                    sess,
                    "Network.setCookies",
                    json!({"cookies": filtered}),
                    &base,
                )
                .await?
            {
                return Ok(payload);
            }
        }
        base["synced"] = json!(count);
        Ok(base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_cdp_dialog_classifier_blocks_on_dialog_and_passes_clean_results() {
        let base = json!({"profile": "user", "tab_id": "t1"});
        let blocked_res = json!({
            "dialog_opened": {"type": "alert", "message": "Confirm session"},
            "cookies": [{"name": "sid", "domain": ".example.com"}]
        });
        match classify_inspect_cdp_result(base.clone(), blocked_res, None) {
            InspectCdpOutcome::BlockedByDialog(out) => {
                assert_eq!(out["tab_id"], "t1");
                assert_eq!(out["blocked_by_dialog"], true);
                assert_eq!(out["dialog_type"], "alert");
                assert_eq!(out["dialog_message"], "Confirm session");
                assert_eq!(out["pending_dialog"]["type"], "alert");
                assert!(out["hint"].as_str().is_some_and(|s| !s.is_empty()));
                assert!(out.get("cookies").is_none());
            }
            InspectCdpOutcome::Value(v) => panic!("expected BlockedByDialog, got Value: {v}"),
        }

        for clean in [
            json!({"ok": true}),
            json!({"dialog_opened": null, "ok": true}),
        ] {
            match classify_inspect_cdp_result(base.clone(), clean, None) {
                InspectCdpOutcome::Value(v) => assert_eq!(v["ok"], true),
                InspectCdpOutcome::BlockedByDialog(v) => {
                    panic!("expected Value for clean response, got BlockedByDialog: {v}")
                }
            }
        }
    }

    #[test]
    fn inspect_cookies_response_blocks_on_dialog_and_filters_domain_when_clean() {
        let base = json!({"profile": "user", "tab_id": "t2"});
        let blocked_res = json!({
            "dialog_opened": {"type": "confirm", "message": "Leave page?"},
            "cookies": [{"name": "sid", "domain": ".example.com"}]
        });
        let blocked =
            format_inspect_cookies_response(base.clone(), blocked_res, Some("example.com"), None);
        assert_eq!(blocked["tab_id"], "t2");
        assert_eq!(blocked["blocked_by_dialog"], true);
        assert_eq!(blocked["dialog_type"], "confirm");
        assert_eq!(blocked["dialog_message"], "Leave page?");
        assert_eq!(blocked["pending_dialog"]["type"], "confirm");
        assert!(blocked["hint"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(blocked.get("cookies").is_none());
        assert!(blocked.get("count").is_none());

        let clean_res = json!({
            "dialog_opened": null,
            "cookies": [
                {"name": "sid", "domain": ".example.com"},
                {"name": "other", "domain": ".other.org"}
            ]
        });
        let filtered = format_inspect_cookies_response(
            base.clone(),
            clean_res.clone(),
            Some("example.com"),
            None,
        );
        assert!(filtered.get("blocked_by_dialog").is_none());
        assert_eq!(filtered["count"], 1);
        assert_eq!(filtered["cookies"][0]["name"], "sid");

        let unfiltered = format_inspect_cookies_response(base.clone(), clean_res, None, None);
        assert!(unfiltered.get("blocked_by_dialog").is_none());
        assert_eq!(unfiltered["count"], 2);

        let empty = format_inspect_cookies_response(base, json!({}), None, None);
        assert!(empty.get("blocked_by_dialog").is_none());
        assert_eq!(empty["count"], 0);
        assert_eq!(empty["cookies"], json!([]));
    }

    #[test]
    fn inspect_pdf_cdp_result_ignores_dialog_opened_false_and_normalizes_bool_true() {
        let base = json!({"profile": "user", "tab_id": "t7"});
        let false_res = json!({"dialog_opened": false, "data": "JVBERi0="});
        let super::super::extractors::InspectPdfOutcome::PdfBase64(b64) =
            super::super::extractors::classify_inspect_pdf_cdp_result(
                base.clone(),
                &false_res,
                None,
            )
            .unwrap()
        else {
            panic!("dialog_opened=false must not trigger BlockedByDialog");
        };
        assert_eq!(b64, "JVBERi0=");

        let eval_clean = super::super::format_eval_cdp_response(
            base.clone(),
            &json!({"dialog_opened": false, "result": {"value": 99}}),
            "result",
            None,
        );
        assert_eq!(eval_clean["result"], 99);
        assert!(eval_clean.get("blocked_by_dialog").is_none());

        let cookies_clean = format_inspect_cookies_response(
            base.clone(),
            json!({"dialog_opened": false, "cookies": [{"name": "a", "domain": ".ex.com"}]}),
            None,
            None,
        );
        assert!(cookies_clean.get("blocked_by_dialog").is_none());
        assert_eq!(cookies_clean["count"], 1);

        let true_res = json!({"dialog_opened": true});
        let super::super::extractors::InspectPdfOutcome::BlockedByDialog(p) =
            super::super::extractors::classify_inspect_pdf_cdp_result(
                base.clone(),
                &true_res,
                None,
            )
            .unwrap()
        else {
            panic!("expected BlockedByDialog for dialog_opened=true");
        };
        assert_eq!(p["blocked_by_dialog"], true);
        assert_eq!(p["dialog_type"], "unknown");
        assert!(
            p["pending_dialog"].is_object(),
            "pending_dialog must be a structured object, got: {}",
            p["pending_dialog"]
        );

        let live = json!({"type": "confirm", "message": "Live dialog"});
        let super::super::extractors::InspectPdfOutcome::BlockedByDialog(pdf_fb) =
            super::super::extractors::classify_inspect_pdf_cdp_result(
                base.clone(),
                &true_res,
                Some(&live),
            )
            .unwrap()
        else {
            panic!("expected BlockedByDialog for pdf with live fallback");
        };
        assert_eq!(pdf_fb["dialog_type"], "confirm");
        assert_eq!(pdf_fb["dialog_message"], "Live dialog");

        let ck_fb = format_inspect_cookies_response(
            base.clone(),
            json!({"dialog_opened": {}}),
            None,
            Some(&live),
        );
        assert_eq!(ck_fb["blocked_by_dialog"], true);
        assert_eq!(ck_fb["dialog_type"], "confirm");
        assert_eq!(ck_fb["dialog_message"], "Live dialog");

        let eval_fb = super::super::format_eval_cdp_response(
            base,
            &json!({"dialog_opened": {}}),
            "result",
            Some(&live),
        );
        assert_eq!(eval_fb["blocked_by_dialog"], true);
        assert_eq!(eval_fb["dialog_type"], "confirm");
        assert_eq!(eval_fb["dialog_message"], "Live dialog");
    }
}
