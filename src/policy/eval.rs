use super::{PermissionSet, ToolLevel};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;

pub(super) fn path_matches_ct(req_path: &str, secret_path: &str) -> bool {
    if secret_path.is_empty() {
        return false;
    }
    let trimmed = req_path.trim_end_matches('/');
    let target = secret_path.trim_end_matches('/');
    if target.is_empty() {
        return false;
    }
    if trimmed.len() == target.len() && bool::from(trimmed.as_bytes().ct_eq(target.as_bytes())) {
        return true;
    }
    let t_bytes = target.as_bytes();
    let r_bytes = req_path.as_bytes();
    if r_bytes.len() > t_bytes.len() && r_bytes[t_bytes.len()] == b'/' {
        return bool::from(r_bytes[..t_bytes.len()].ct_eq(t_bytes));
    }
    false
}

pub(super) fn normalize_path_slashes_and_case(raw_str: &str, case_insensitive: bool) -> String {
    let s = raw_str.replace('\\', "/");
    let stripped = s
        .strip_prefix("//?/")
        .or_else(|| s.strip_prefix("//./"))
        .unwrap_or(&s);
    let trimmed = stripped.trim_end_matches('/');
    let out = if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    };
    if case_insensitive {
        out.to_ascii_lowercase()
    } else {
        out
    }
}

fn norm_path_str(raw: &str) -> Result<String, &'static str> {
    let expanded = crate::fs_ops::expand_path(raw);
    let expanded_str = expanded.to_string_lossy();
    let resolved = crate::guard::resolve_canonical_path(&expanded_str)?;
    let resolved_str = resolved.to_string_lossy();
    Ok(normalize_path_slashes_and_case(
        &resolved_str,
        cfg!(windows),
    ))
}

pub(super) fn path_within(target: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return target.starts_with('/');
    }
    target == prefix || target.starts_with(&format!("{prefix}/"))
}

pub(crate) fn check_path_scope(perms: &PermissionSet, raw_path: &str) -> Result<(), String> {
    if raw_path.contains('\0') {
        return Err("Policy denied path containing NUL byte".to_string());
    }
    let target = norm_path_str(raw_path)
        .map_err(|reason| format!("Policy denied path '{raw_path}' ({reason})"))?;
    if !perms.allow_destructive {
        let policy_path = super::policy_file_path();
        let secret_path = crate::guard::user_home_dir()
            .join(".config")
            .join("computer-use-mini")
            .join("secret-path");
        let url_file_path = crate::url_file_path();
        let audit_path = crate::guard::audit_log_path();
        for protected in [&policy_path, &secret_path, &url_file_path, &audit_path] {
            if let Ok(p) = norm_path_str(&protected.to_string_lossy()) {
                if path_within(&target, &p) {
                    return Err(format!(
                        "Policy denied path '{raw_path}' (protected control-plane file)"
                    ));
                }
            }
        }
    }
    for denied in &perms.denied_paths {
        let d = norm_path_str(denied).map_err(|reason| {
            format!(
                "Policy denied path '{raw_path}' (invalid denied_paths entry '{denied}': {reason})"
            )
        })?;
        if path_within(&target, &d) {
            return Err(format!(
                "Policy denied path '{raw_path}' (matches denied prefix '{denied}')"
            ));
        }
    }
    if !perms.allowed_paths.is_empty() {
        let mut ok = false;
        for allowed in &perms.allowed_paths {
            if let Ok(a) = norm_path_str(allowed) {
                if path_within(&target, &a) {
                    ok = true;
                    break;
                }
            }
        }
        if !ok {
            return Err(format!(
                "Policy denied path '{raw_path}' (outside allowed_paths)"
            ));
        }
    }
    Ok(())
}

fn check_path_scope_ctx(
    perms: &PermissionSet,
    raw_path: &str,
    allow_batch_template: bool,
) -> Result<(), String> {
    if allow_batch_template && raw_path.contains("${{") {
        return Ok(());
    }
    check_path_scope(perms, raw_path)
}

/// Enforce policy permissions on a single tool call, optionally clamping depth or injecting defaults.
pub fn enforce_tool_policy(
    perms: &PermissionSet,
    tool: &str,
    args: &mut Value,
) -> Result<(), String> {
    enforce_tool_policy_inner(perms, tool, args, false)
}

fn enforce_tool_policy_inner(
    perms: &PermissionSet,
    tool: &str,
    args: &mut Value,
    in_batch: bool,
) -> Result<(), String> {
    let level = perms.level_for(tool);
    if level == ToolLevel::Off {
        return Err(format!("Policy blocked: tool '{tool}' is disabled (OFF)"));
    }

    // Read-only enforcement
    if level == ToolLevel::ReadOnly {
        let allowed_ro = match tool {
            "about_this_machine" | "system_info" | "fs_read" | "fs_search" | "fs_list"
            | "browser_snapshot" | "desktop_observe" | "batch" => true,
            "browser_tabs" => {
                let a = match args.get("action") {
                    None | Some(Value::Null) => "list".to_string(),
                    Some(Value::String(s)) => s.trim().to_ascii_lowercase(),
                    Some(_) => String::new(),
                };
                matches!(a.as_str(), "list" | "release")
            }
            "browser_inspect" => {
                let m = match args.get("mode") {
                    None | Some(Value::Null) => "text".to_string(),
                    Some(Value::String(s)) => s.trim().to_ascii_lowercase(),
                    Some(_) => String::new(),
                };
                matches!(
                    m.as_str(),
                    "text" | "console" | "network" | "cookies" | "fast_fetch"
                )
            }
            "pty_manage" => {
                let a = match args.get("action") {
                    None | Some(Value::Null) => "list",
                    Some(Value::String(s)) => s.trim(),
                    Some(_) => "",
                };
                matches!(a, "list" | "processes")
            }
            "fs_edit" => {
                matches!(args.get("rollback_id"), None | Some(Value::Null))
                    && args
                        .get("dry_run")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
            }
            _ => false,
        };
        if !allowed_ro {
            return Err(format!(
                "Policy blocked: tool '{tool}' is restricted to READ_ONLY"
            ));
        }
    }

    // Enforce nested calls inside `batch` up front (fail-closed)
    if tool == "batch" {
        if let Some(calls) = args.get_mut("calls").and_then(|v| v.as_array_mut()) {
            for (idx, call) in calls.iter_mut().enumerate() {
                let sub_tool = call
                    .get("tool")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("")
                    .to_string();
                if sub_tool == "batch" {
                    return Err(format!(
                        "Policy blocked: nested 'batch' call at calls[{idx}] is not allowed"
                    ));
                }
                if !sub_tool.is_empty() {
                    let capped_perms;
                    let sub_perms = if level == ToolLevel::ReadOnly
                        && perms.level_for(&sub_tool) != ToolLevel::Off
                    {
                        let mut p = perms.clone();
                        p.tools.insert(sub_tool.clone(), ToolLevel::ReadOnly);
                        capped_perms = p;
                        &capped_perms
                    } else {
                        perms
                    };
                    if let Some(sub_args) = call.get_mut("args").filter(|v| !v.is_null()) {
                        enforce_tool_policy_inner(sub_perms, &sub_tool, sub_args, true)
                            .map_err(|e| format!("batch calls[{idx}] ({sub_tool}): {e}"))?;
                    } else {
                        let mut empty = json!({});
                        enforce_tool_policy_inner(sub_perms, &sub_tool, &mut empty, true)
                            .map_err(|e| format!("batch calls[{idx}] ({sub_tool}): {e}"))?;
                    }
                }
            }
        }
    }

    // Sudo & destructive gates (covers both explicit `sudo: true` and inline `sudo` words)
    if matches!(tool, "shell_exec" | "pty_start" | "pty_io") {
        let want_sudo_flag = args.get("sudo").and_then(|v| v.as_bool()).unwrap_or(false);
        let inline_sudo = args
            .get("command")
            .or_else(|| args.get("input"))
            .and_then(|v| v.as_str())
            .is_some_and(crate::shell::contains_sudo_word);
        if (want_sudo_flag || inline_sudo) && (!perms.allow_sudo || level == ToolLevel::Scoped) {
            return Err("Policy blocked: sudo execution is disabled for this agent".to_string());
        }
    }
    if tool == "desktop_advanced"
        && args
            .get("op")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
            == Some("run_script")
    {
        let inline_sudo = args.get("params").is_some_and(|params| {
            ["script", "code", "command"].iter().any(|k| {
                params
                    .get(*k)
                    .and_then(|v| v.as_str())
                    .is_some_and(crate::shell::contains_sudo_word)
            })
        });
        if inline_sudo && (!perms.allow_sudo || level == ToolLevel::Scoped) {
            return Err("Policy blocked: sudo execution is disabled for this agent".to_string());
        }
    }
    let want_destructive = args
        .get("confirm_destructive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || args
            .get("params")
            .and_then(|p| p.get("confirm_destructive"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        || args
            .get("steps")
            .and_then(|s| s.as_array())
            .map(|steps| {
                steps.iter().any(|step| {
                    step.get("confirm_destructive")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);
    if want_destructive && (!perms.allow_destructive || level == ToolLevel::Scoped) {
        return Err(
            "Policy blocked: confirm_destructive override is disabled for this agent".to_string(),
        );
    }

    // Network fetch gate
    if !perms.allow_network_fetch {
        if tool == "fs_read" && args.get("url").and_then(|v| v.as_str()).is_some() {
            return Err("Policy blocked: network fetch is disabled for this agent".to_string());
        }
        if tool == "browser_inspect"
            && args
                .get("mode")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref()
                == Some("fast_fetch")
        {
            return Err("Policy blocked: fast_fetch is disabled for this agent".to_string());
        }
    }

    // Path scope checks
    if matches!(
        tool,
        "fs_read" | "fs_write" | "fs_edit" | "fs_search" | "fs_list"
    ) {
        if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
            check_path_scope_ctx(perms, p, in_batch)?;
        } else if matches!(tool, "fs_search" | "fs_list") {
            check_path_scope_ctx(perms, ".", in_batch)?;
        }
        if let Some(dest) = args.get("destination").and_then(|v| v.as_str()) {
            check_path_scope_ctx(perms, dest, in_batch)?;
        }
        if let Some(paths) = args.get("paths").and_then(|v| v.as_array()) {
            for item in paths {
                if let Some(p) = item.as_str() {
                    check_path_scope_ctx(perms, p, in_batch)?;
                }
            }
        }
        if let Some(edits) = args.get("edits").and_then(|v| v.as_array()) {
            for item in edits {
                if let Some(p) = item.get("path").and_then(|v| v.as_str()) {
                    check_path_scope_ctx(perms, p, in_batch)?;
                }
            }
        }
    }
    if tool == "browser_inspect" {
        if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
            check_path_scope_ctx(perms, p, in_batch)?;
        }
    }
    if matches!(tool, "shell_exec" | "pty_start") {
        if let Some(cwd) = args.get("cwd").and_then(|v| v.as_str()) {
            check_path_scope_ctx(perms, cwd, in_batch)?;
        }
    }
    for key in [
        "output_path",
        "image_path",
        "file_path",
        "screenshot_out_file",
    ] {
        if let Some(p) = args.get(key).and_then(|v| v.as_str()) {
            check_path_scope_ctx(perms, p, in_batch)?;
        }
    }
    if let Some(params) = args.get("params").and_then(|v| v.as_object()) {
        for key in [
            "path",
            "destination",
            "output_path",
            "image_path",
            "file_path",
            "screenshot_out_file",
            "cwd",
        ] {
            if let Some(p) = params.get(key).and_then(|v| v.as_str()) {
                check_path_scope_ctx(perms, p, in_batch)?;
            }
        }
    }
    if let Some(files) = args.get("files").and_then(|v| v.as_array()) {
        for item in files {
            if let Some(p) = item.as_str() {
                check_path_scope_ctx(perms, p, in_batch)?;
            }
        }
    }
    if let Some(steps) = args.get("steps").and_then(|v| v.as_array()) {
        for step in steps {
            if let Some(files) = step.get("files").and_then(|v| v.as_array()) {
                for item in files {
                    if let Some(p) = item.as_str() {
                        check_path_scope_ctx(perms, p, in_batch)?;
                    }
                }
            }
        }
    }

    // Depth cap on fs_list (preserve invalid non-u64 values so fs_list fails fast)
    if tool == "fs_list" {
        if let Some(obj) = args.as_object_mut() {
            match obj.get("depth") {
                None | Some(Value::Null) => {
                    let capped = 2usize.min(perms.max_fs_depth);
                    obj.insert("depth".into(), json!(capped));
                }
                Some(v) => {
                    if let Some(cur) = v.as_u64() {
                        let capped = cur.min(perms.max_fs_depth as u64) as usize;
                        obj.insert("depth".into(), json!(capped));
                    }
                }
            }
        }
    }

    // Default browser profile injection
    if matches!(
        tool,
        "browser_tabs" | "browser_snapshot" | "browser_act" | "browser_eval" | "browser_inspect"
    ) {
        if let Some(obj) = args.as_object_mut() {
            if !obj.contains_key("profile") {
                obj.insert("profile".into(), json!(perms.default_browser_profile));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_readonly_browser_and_fs_edit_fail_closed() {
        let mut ro = PermissionSet::from_preset("readonly");
        ro.tools.insert("fs_edit".to_string(), ToolLevel::ReadOnly);
        for (tool, mut ok_args) in [
            ("browser_tabs", json!({})),
            ("browser_tabs", json!({"action": null})),
            ("browser_tabs", json!({"action": " list "})),
            ("browser_tabs", json!({"action": " LIST "})),
            ("browser_inspect", json!({})),
            ("browser_inspect", json!({"mode": " text "})),
            ("browser_inspect", json!({"mode": " TEXT "})),
            ("fs_edit", json!({"dry_run": true, "rollback_id": null})),
        ] {
            assert!(
                enforce_tool_policy(&ro, tool, &mut ok_args).is_ok(),
                "expected readonly allow for {tool} {ok_args}"
            );
        }
        for (tool, mut blocked_args) in [
            ("browser_tabs", json!({"action": 123})),
            ("browser_tabs", json!({"action": ""})),
            ("browser_inspect", json!({"mode": 123})),
            ("browser_inspect", json!({"mode": "   "})),
            ("fs_edit", json!({"dry_run": "true"})),
            ("fs_edit", json!({"dry_run": true, "rollback_id": "rb-1"})),
            ("fs_edit", json!({"dry_run": true, "rollback_id": 123})),
        ] {
            let err = enforce_tool_policy(&ro, tool, &mut blocked_args).expect_err(&format!(
                "expected readonly block for {tool} {blocked_args}"
            ));
            assert!(
                err.contains("restricted to READ_ONLY"),
                "unexpected error for {tool} {blocked_args}: {err}"
            );
        }

        // allow_network_fetch = false must block fast_fetch case-insensitively
        let mut no_net = PermissionSet::from_preset("full");
        no_net.allow_network_fetch = false;
        for mode in ["fast_fetch", "FAST_FETCH", " Fast_Fetch "] {
            let mut args = json!({"mode": mode, "url": "https://example.com"});
            let err = enforce_tool_policy(&no_net, "browser_inspect", &mut args)
                .expect_err(&format!("expected fast_fetch block for mode={mode}"));
            assert!(
                err.contains("fast_fetch is disabled"),
                "unexpected error for mode={mode}: {err}"
            );
        }

        // fs_list depth clamping: cap > max and u64::MAX, default null, preserve non-u64 (-1)
        let mut capped = PermissionSet::from_preset("full");
        capped.max_fs_depth = 3;
        let mut over = json!({"depth": 10});
        enforce_tool_policy(&capped, "fs_list", &mut over).unwrap();
        assert_eq!(over["depth"], json!(3));

        let mut max_u64 = json!({"depth": u64::MAX});
        enforce_tool_policy(&capped, "fs_list", &mut max_u64).unwrap();
        assert_eq!(max_u64["depth"], json!(3));

        let mut null_depth = json!({"depth": null});
        enforce_tool_policy(&capped, "fs_list", &mut null_depth).unwrap();
        assert_eq!(null_depth["depth"], json!(2));

        let mut bad_depth = json!({"depth": -1});
        enforce_tool_policy(&capped, "fs_list", &mut bad_depth).unwrap();
        assert_eq!(bad_depth["depth"], json!(-1));

        // desktop_advanced op='run_script' must enforce allow_sudo on script/code/command
        let mut no_sudo = PermissionSet::from_preset("full");
        no_sudo.allow_sudo = false;
        for (op, field) in [
            ("run_script", "script"),
            (" RUN_SCRIPT ", "code"),
            ("Run_Script", "command"),
        ] {
            let mut args = json!({"op": op, "params": {field: "sudo id"}});
            let err = enforce_tool_policy(&no_sudo, "desktop_advanced", &mut args)
                .expect_err(&format!("expected sudo block for op={op} field={field}"));
            assert!(
                err.contains("sudo execution is disabled"),
                "unexpected error for op={op} field={field}: {err}"
            );
        }

        // ToolLevel::Scoped blocks desktop_advanced run_script with inline sudo even when allow_sudo=true
        let mut scoped_sudo = PermissionSet::from_preset("full");
        scoped_sudo.allow_sudo = true;
        scoped_sudo
            .tools
            .insert("desktop_advanced".to_string(), ToolLevel::Scoped);
        let mut scoped_args = json!({"op": "run_script", "params": {"script": "sudo id"}});
        let err = enforce_tool_policy(&scoped_sudo, "desktop_advanced", &mut scoped_args)
            .expect_err("expected Scoped sudo block on desktop_advanced run_script");
        assert!(
            err.contains("sudo execution is disabled"),
            "unexpected error for Scoped desktop_advanced: {err}"
        );

        // ToolLevel::ReadOnly blocks desktop_advanced
        let mut ro_adv = PermissionSet::from_preset("readonly");
        ro_adv
            .tools
            .insert("desktop_advanced".to_string(), ToolLevel::ReadOnly);
        let mut ro_args = json!({"op": "run_script", "params": {"script": "echo hi"}});
        let err = enforce_tool_policy(&ro_adv, "desktop_advanced", &mut ro_args)
            .expect_err("expected ReadOnly block on desktop_advanced");
        assert!(
            err.contains("restricted to READ_ONLY"),
            "unexpected error for ReadOnly desktop_advanced: {err}"
        );

        // Non-object / null params on desktop_advanced(op='run_script') must not panic
        for params in [json!(null), json!("bad"), json!([])] {
            let mut args = json!({"op": "run_script", "params": params});
            assert!(
                enforce_tool_policy(&no_sudo, "desktop_advanced", &mut args).is_ok(),
                "non-object params should pass policy for downstream fail-fast validation"
            );
        }

        // Top-level confirm_destructive: null with params.confirm_destructive: true blocked when allow_destructive=false
        let mut no_dest = PermissionSet::from_preset("full");
        no_dest.allow_destructive = false;
        let mut dest_args = json!({
            "op": "run_script",
            "confirm_destructive": null,
            "params": {"script": "echo hi", "confirm_destructive": true}
        });
        let err = enforce_tool_policy(&no_dest, "desktop_advanced", &mut dest_args)
            .expect_err("expected destructive block when params.confirm_destructive=true");
        assert!(
            err.contains("confirm_destructive override is disabled"),
            "unexpected error: {err}"
        );
    }
}
