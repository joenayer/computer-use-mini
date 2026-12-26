//! Built-in MCP Prompts (`prompts/list` & `prompts/get`, MCP 2025-06-18).
//!
//! Ships 5 ready-to-run workflow recipes so users connecting Gemini, Claude,
//! Cursor, or VS Code via a single URL get immediate value in 30 seconds.

use serde_json::{json, Value};

pub fn list_prompts() -> Value {
    json!({
        "prompts": [
            {
                "name": "audit_signed_in_prs",
                "title": "Audit Open PRs in Signed-In Chrome",
                "description": "Inspect open GitHub pull requests in your already-signed-in Chrome tab group and cross-check local repo tests in a persistent PTY.",
                "arguments": [
                    {
                        "name": "repo_url",
                        "description": "GitHub repository pulls URL (e.g. https://github.com/org/repo/pulls)",
                        "required": false
                    },
                    {
                        "name": "local_path",
                        "description": "Optional local checkout path to run tests against",
                        "required": false
                    }
                ]
            },
            {
                "name": "debug_local_service",
                "title": "Debug a Failing Local Service",
                "description": "Check live ports, services, and resource usage with system_info, inspect logs, and apply a rollback-safe atomic fix.",
                "arguments": [
                    {
                        "name": "service",
                        "description": "Service name, port, or container name to diagnose",
                        "required": true
                    }
                ]
            },
            {
                "name": "summarize_local_doc",
                "title": "Summarize a Local PDF, DOCX, or XLSX",
                "description": "Extract text directly from a local document using fs_read without spawning external converters and produce an executive summary.",
                "arguments": [
                    {
                        "name": "path",
                        "description": "Absolute or ~/ path to the PDF, DOCX, XLSX, or text file",
                        "required": true
                    }
                ]
            },
            {
                "name": "safe_multifile_refactor",
                "title": "Safe Multi-File Refactor With Rollback",
                "description": "Use ripgrep-speed fs_search, preview with fs_edit(dry_run=true), apply atomically with rollback_id, and verify tests.",
                "arguments": [
                    {
                        "name": "symbol",
                        "description": "Symbol, pattern, or behavior to refactor",
                        "required": true
                    },
                    {
                        "name": "directory",
                        "description": "Workspace directory to search",
                        "required": true
                    }
                ]
            },
            {
                "name": "signed_in_browser_with_2fa",
                "title": "Signed-In Web Workflow With 2FA Handoff",
                "description": "Automate a task in your signed-in Chrome using low-token since='latest' diff snapshots, pausing cleanly with browser_act(action='ask_user') if 2FA or CAPTCHA appears.",
                "arguments": [
                    {
                        "name": "url",
                        "description": "Target web app URL",
                        "required": true
                    },
                    {
                        "name": "goal",
                        "description": "What you want the agent to accomplish on that site",
                        "required": true
                    }
                ]
            }
        ]
    })
}

fn opt_arg_str<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then_some(trimmed))
        }
        Some(_) => Err(format!("argument '{key}' must be a string")),
    }
}

pub fn get_prompt(name: &str, arguments: &Value) -> Result<Value, String> {
    let (description, prompt_text) = match name {
        "audit_signed_in_prs" => {
            let repo_url =
                opt_arg_str(arguments, "repo_url")?.unwrap_or("https://github.com/pulls");
            let local_path = opt_arg_str(arguments, "local_path")?.unwrap_or("(current workspace)");
            (
                "Audit open pull requests in signed-in Chrome and verify local tests.",
                format!(
                    "1. Use `browser_tabs(action=\"open\", url=\"{repo_url}\")` in my already-signed-in Chrome.\n\
                     2. Call `browser_snapshot` (and `since=\"latest\"` for subsequent updates) to list open PRs, CI states, and review blockers.\n\
                     3. If any login or 2FA wall appears, pause with `browser_act(action=\"ask_user\", message=\"Please complete sign-in in Chrome and click Continue\")`.\n\
                     4. Cross-check local files in `{local_path}` with `fs_search` and report prioritized action items."
                ),
            )
        }
        "debug_local_service" => {
            let service = opt_arg_str(arguments, "service")?
                .ok_or_else(|| "missing required argument 'service'".to_string())?;
            (
                "Diagnose a failing local service and prepare a rollback-safe fix.",
                format!(
                    "1. Call `system_info` (sections: ports, services, docker) to check the live state of `{service}`.\n\
                     2. Inspect recent logs via `shell_exec` or `fs_read` (negative offset for tail).\n\
                     3. Identify the root cause before modifying any files.\n\
                     4. Preview any config/code fix with `fs_edit(dry_run=true)` first, apply atomically (keep the `rollback_id`), and re-verify health."
                ),
            )
        }
        "summarize_local_doc" => {
            let path = opt_arg_str(arguments, "path")?
                .ok_or_else(|| "missing required argument 'path'".to_string())?;
            (
                "Extract and summarize a local PDF, DOCX, or XLSX file.",
                format!(
                    "Read `{path}` directly with `fs_read` (it natively extracts PDF, DOCX, XLSX, and text). Summarize the key findings, numbers, dates, and action items concisely."
                ),
            )
        }
        "safe_multifile_refactor" => {
            let symbol = opt_arg_str(arguments, "symbol")?;
            let directory = opt_arg_str(arguments, "directory")?;
            let (Some(symbol), Some(directory)) = (symbol, directory) else {
                return Err("missing required arguments 'symbol' and 'directory'".to_string());
            };
            (
                "Search, preview, atomically apply, and test a multi-file refactor.",
                format!(
                    "1. Find all occurrences of `{symbol}` in `{directory}` using `fs_search`.\n\
                     2. Inspect surrounding context with `fs_read(mode=\"outline\")` or targeted line ranges.\n\
                     3. Preview the change with `fs_edit(dry_run=true)` across all affected files.\n\
                     4. Apply atomically with `fs_edit` (note the `rollback_id`) and run the test suite via `shell_exec`."
                ),
            )
        }
        "signed_in_browser_with_2fa" => {
            let url = opt_arg_str(arguments, "url")?;
            let goal = opt_arg_str(arguments, "goal")?;
            let (Some(url), Some(goal)) = (url, goal) else {
                return Err("missing required arguments 'url' and 'goal'".to_string());
            };
            (
                "Run a browser workflow in signed-in Chrome with human 2FA/CAPTCHA handoff.",
                format!(
                    "1. Open `{url}` in my signed-in Chrome with `browser_tabs` and take a compact `browser_snapshot`.\n\
                     2. Accomplish this goal: {goal}\n\
                     3. Batch multi-step clicks/fills with `browser_act(steps=[...], observe=\"diff\")` to minimize tokens and round-trips.\n\
                     4. If you encounter a 2FA prompt, CAPTCHA, or irreversible confirmation, call `browser_act(action=\"ask_user\", message=\"...\", observe=\"semantic\")` and wait for me to approve in `/ui`."
                ),
            )
        }
        other => return Err(format!("unknown prompt '{other}'")),
    };

    Ok(json!({
        "description": description,
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": prompt_text
                }
            }
        ]
    }))
}

pub fn handle_prompts_get(id: &Value, params: &Value) -> Result<Value, Value> {
    let Some(name) = params
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32602, "message": "Invalid params: missing prompt 'name'"}
        }));
    };
    let p_args = match params.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(v) if v.is_object() => v.clone(),
        Some(_) => {
            return Err(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32602, "message": "Invalid params: 'arguments' must be a JSON object"}
            }));
        }
    };
    get_prompt(name, &p_args).map_err(|msg| {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32602, "message": msg}
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompts_list_and_get_work_and_validate_required_args() {
        let listed = list_prompts();
        let prompts = listed["prompts"].as_array().unwrap();
        assert_eq!(prompts.len(), 5);

        let pr = get_prompt("audit_signed_in_prs", &json!({})).unwrap();
        assert!(pr["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("ask_user"));

        let err = get_prompt("debug_local_service", &json!({})).unwrap_err();
        assert!(err.contains("service"));

        let ok = get_prompt("debug_local_service", &json!({"service": "postgres"})).unwrap();
        assert!(ok["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("postgres"));

        let unknown = get_prompt("does_not_exist", &json!({})).unwrap_err();
        assert!(unknown.contains("unknown prompt"));
    }

    #[test]
    fn prompts_get_rejects_blank_name_and_non_object_or_non_string_args() {
        // Whitespace-only prompt name -> -32602 missing prompt 'name'
        let err = handle_prompts_get(&json!(1), &json!({"name": "   "})).unwrap_err();
        assert_eq!(err["error"]["code"], -32602);
        assert!(err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("missing prompt 'name'"));

        // Surrounding whitespace on valid prompt name is trimmed
        let ok = handle_prompts_get(
            &json!(2),
            &json!({"name": "  debug_local_service ", "arguments": {"service": "nginx"}}),
        )
        .unwrap();
        assert!(ok["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("nginx"));

        // Non-object arguments -> -32602
        for bad_args in [json!("str"), json!(123), json!(true), json!([])] {
            let err = handle_prompts_get(
                &json!(3),
                &json!({"name": "audit_signed_in_prs", "arguments": bad_args}),
            )
            .unwrap_err();
            assert_eq!(err["error"]["code"], -32602);
            assert!(err["error"]["message"]
                .as_str()
                .unwrap()
                .contains("'arguments' must be a JSON object"));
        }

        // Non-string argument values -> explicit type error instead of silent fallback
        let bad_opt = get_prompt("audit_signed_in_prs", &json!({"repo_url": 123})).unwrap_err();
        assert!(bad_opt.contains("repo_url") && bad_opt.contains("string"));

        let bad_req = get_prompt("debug_local_service", &json!({"service": 8080})).unwrap_err();
        assert!(bad_req.contains("service") && bad_req.contains("string"));

        let bad_path = get_prompt("summarize_local_doc", &json!({"path": true})).unwrap_err();
        assert!(bad_path.contains("path") && bad_path.contains("string"));

        let bad_refactor = get_prompt(
            "safe_multifile_refactor",
            &json!({"symbol": "foo", "directory": []}),
        )
        .unwrap_err();
        assert!(bad_refactor.contains("directory") && bad_refactor.contains("string"));

        let bad_browser = get_prompt(
            "signed_in_browser_with_2fa",
            &json!({"url": {}, "goal": "check"}),
        )
        .unwrap_err();
        assert!(bad_browser.contains("url") && bad_browser.contains("string"));

        // Null arguments still accepted as omitted/default
        let null_args = handle_prompts_get(
            &json!(4),
            &json!({"name": "audit_signed_in_prs", "arguments": null}),
        )
        .unwrap();
        assert!(null_args["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("https://github.com/pulls"));
    }
}
