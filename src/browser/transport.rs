use anyhow::{anyhow, Result};
use serde_json::{json, Map, Value};

pub(super) const DEFAULT_EXTENSION_TIMEOUT_MS: u64 = 25_000;
pub(super) const DEFAULT_SCREENSHOT_QUALITY: u64 = 55;
pub(super) const MIN_SCREENSHOT_QUALITY: u64 = 20;
pub(super) const MAX_SCREENSHOT_QUALITY: u64 = 95;

/// Requested transport mode parsed from MCP tool arguments (`args["transport"]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TransportMode {
    Auto,
    Extension,
    Cdp,
}

impl TransportMode {
    pub(super) fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "extension" => Self::Extension,
            "cdp" => Self::Cdp,
            _ => Self::Auto,
        }
    }

    pub(super) fn from_args(args: &Value) -> Self {
        args.get("transport")
            .and_then(|v| v.as_str())
            .map(Self::parse)
            .unwrap_or(Self::Auto)
    }
}

/// Concrete transport chosen for a browser tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SelectedTransport {
    Extension,
    Cdp,
}

impl SelectedTransport {
    pub(super) fn is_extension(self) -> bool {
        matches!(self, Self::Extension)
    }

    #[cfg(test)]
    pub(super) fn is_cdp(self) -> bool {
        matches!(self, Self::Cdp)
    }
}

/// Canonical keyboard modifier shared across CDP and MV3 extension transports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum KeyModifier {
    Alt,
    Ctrl,
    Meta,
    Shift,
}

impl KeyModifier {
    pub(super) fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "alt" | "option" => Some(Self::Alt),
            "ctrl" | "control" => Some(Self::Ctrl),
            "meta" | "cmd" | "command" => Some(Self::Meta),
            "shift" => Some(Self::Shift),
            _ => None,
        }
    }

    pub(super) fn as_wire_str(self) -> &'static str {
        match self {
            Self::Alt => "alt",
            Self::Ctrl => "ctrl",
            Self::Meta => "meta",
            Self::Shift => "shift",
        }
    }

    pub(super) fn cdp_bit(self) -> i64 {
        match self {
            Self::Alt => 1,
            Self::Ctrl => 2,
            Self::Meta => 4,
            Self::Shift => 8,
        }
    }
}

/// Strictly extracts and deduplicates canonical keyboard modifiers from `modifiers` array
/// and/or boolean shorthands (`ctrl`/`ctrlKey`, `alt`/`altKey`, `shift`/`shiftKey`, `meta`/`metaKey`).
pub(super) fn parse_modifiers_strict(step: &Value) -> anyhow::Result<Vec<KeyModifier>> {
    let mut mods = Vec::new();
    let mut push_unique = |m: KeyModifier| {
        if !mods.contains(&m) {
            mods.push(m);
        }
    };
    if let Some(raw_mods) = step.get("modifiers").filter(|v| !v.is_null()) {
        let Some(arr) = raw_mods.as_array() else {
            anyhow::bail!("press_key 'modifiers' must be an array of modifier strings");
        };
        for (idx, item) in arr.iter().enumerate() {
            let Some(raw) = item.as_str() else {
                anyhow::bail!("press_key 'modifiers[{idx}]' must be a modifier string");
            };
            let Some(m) = KeyModifier::parse(raw) else {
                anyhow::bail!("unknown modifier '{raw}' in press_key 'modifiers'");
            };
            push_unique(m);
        }
    }
    for (k, m) in [
        ("alt", KeyModifier::Alt),
        ("altKey", KeyModifier::Alt),
        ("ctrl", KeyModifier::Ctrl),
        ("ctrlKey", KeyModifier::Ctrl),
        ("meta", KeyModifier::Meta),
        ("metaKey", KeyModifier::Meta),
        ("shift", KeyModifier::Shift),
        ("shiftKey", KeyModifier::Shift),
    ] {
        if let Some(val) = step.get(k).filter(|v| !v.is_null()) {
            let Some(flag) = val.as_bool() else {
                anyhow::bail!("press_key '{k}' must be a boolean");
            };
            if flag {
                push_unique(m);
            }
        }
    }
    Ok(mods)
}

/// Computes the CDP `Input.dispatchKeyEvent` bitmask for a `press_key` step (test helper).
#[cfg(test)]
fn modifier_mask(step: &Value) -> i64 {
    parse_modifiers_strict(step)
        .unwrap_or_default()
        .into_iter()
        .fold(0i64, |acc, m| acc | m.cdp_bit())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedKeyChord {
    pub(super) key: String,
    pub(super) modifiers: i64,
    pub(super) text: Option<String>,
    pub(super) code: Option<String>,
}

fn canonicalize_key_name(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "esc" | "escape" => "Escape".to_string(),
        "enter" | "return" => "Enter".to_string(),
        "tab" => "Tab".to_string(),
        "backspace" => "Backspace".to_string(),
        "del" | "delete" => "Delete".to_string(),
        "space" | "spacebar" => " ".to_string(),
        "up" | "arrowup" => "ArrowUp".to_string(),
        "down" | "arrowdown" => "ArrowDown".to_string(),
        "left" | "arrowleft" => "ArrowLeft".to_string(),
        "right" | "arrowright" => "ArrowRight".to_string(),
        "home" => "Home".to_string(),
        "end" => "End".to_string(),
        "pageup" => "PageUp".to_string(),
        "pagedown" => "PageDown".to_string(),
        _ => raw.to_string(),
    }
}

/// Parses a Playwright/CDP key or chord string (e.g. `"Ctrl+Shift+Enter"`, `"Control++"`, `"Esc"`)
/// merged with explicit `step` modifier flags/arrays.
pub(super) fn parse_key_chord(raw_key: &str, step: &Value) -> anyhow::Result<ParsedKeyChord> {
    if raw_key.is_empty() {
        anyhow::bail!("press_key 'key' must not be empty");
    }
    let trimmed = if raw_key == " " { " " } else { raw_key.trim() };
    if trimmed.is_empty() {
        anyhow::bail!("press_key 'key' must not be blank");
    }
    let mut mods = parse_modifiers_strict(step)?
        .into_iter()
        .fold(0i64, |acc, m| acc | m.cdp_bit());
    let code = match step.get("code").filter(|v| !v.is_null()) {
        None => None,
        Some(v) => {
            let trimmed = v.as_str().map(str::trim).unwrap_or("");
            if trimmed.is_empty() {
                anyhow::bail!("press_key 'code' must be a non-empty string");
            }
            Some(trimmed.to_string())
        }
    };
    let final_key = if trimmed == "+" || trimmed == " " {
        trimmed.to_string()
    } else if let Some(prefix) = trimmed.strip_suffix("++") {
        let parts: Vec<&str> = prefix.split('+').map(str::trim).collect();
        if prefix.trim().is_empty() || parts.iter().any(|p| p.is_empty()) {
            anyhow::bail!("malformed key chord '{raw_key}'");
        }
        for tok in parts {
            let Some(m) = KeyModifier::parse(tok) else {
                anyhow::bail!("unknown modifier '{tok}' in key chord '{raw_key}'");
            };
            mods |= m.cdp_bit();
        }
        "+".to_string()
    } else if trimmed.contains('+') {
        let parts: Vec<&str> = trimmed.split('+').map(str::trim).collect();
        if parts.iter().any(|p| p.is_empty()) {
            anyhow::bail!("malformed key chord '{raw_key}'");
        }
        let Some((last, head)) = parts.split_last() else {
            anyhow::bail!("malformed key chord '{raw_key}'");
        };
        for tok in head {
            let Some(m) = KeyModifier::parse(tok) else {
                anyhow::bail!("unknown modifier '{tok}' in key chord '{raw_key}'");
            };
            mods |= m.cdp_bit();
        }
        canonicalize_key_name(last)
    } else {
        canonicalize_key_name(trimmed)
    };

    // Alt=1, Ctrl=2, Meta=4 suppress printable text insertion; Shift=8 keeps printable text
    // and uppercases single alphabetic keys so `key` and `text` stay aligned (e.g. Shift+a -> "A").
    let non_shift_mods = mods & (1 | 2 | 4);
    let final_key = if (mods & 8) != 0
        && non_shift_mods == 0
        && final_key.chars().count() == 1
        && final_key.chars().next().is_some_and(|c| c.is_alphabetic())
    {
        final_key.to_uppercase()
    } else {
        final_key
    };
    let text = if non_shift_mods != 0 {
        None
    } else if final_key == "Enter" {
        Some("\r".to_string())
    } else if final_key.chars().count() == 1
        && final_key.chars().next().is_some_and(|c| !c.is_control())
    {
        Some(final_key.clone())
    } else {
        None
    };

    Ok(ParsedKeyChord {
        key: final_key,
        modifiers: mods,
        text,
        code,
    })
}

/// Normalizes `quality` / `screenshot_quality` into the `[20, 95]` range (default `55`).
pub(super) fn normalize_screenshot_quality(args: &Value) -> u64 {
    args.get("quality")
        .or_else(|| args.get("screenshot_quality"))
        .and_then(|v| v.as_u64())
        .unwrap_or(DEFAULT_SCREENSHOT_QUALITY)
        .clamp(MIN_SCREENSHOT_QUALITY, MAX_SCREENSHOT_QUALITY)
}

/// Returns `true` when `browser_inspect` `mode` is supported by the Chrome extension bridge.
pub(super) fn is_extension_inspect_mode(mode: &str) -> bool {
    matches!(mode, "text" | "cookies" | "perf")
}

/// Builds normalized snapshot arguments for post-action `observe` snapshots
/// across both CDP and extension paths.
pub(super) fn build_observe_snapshot_args(
    args: &Value,
    obs_mode: &str,
    fallback_tab_id: Option<&Value>,
    include_routing_fields: bool,
) -> Value {
    let max_elements = args
        .get("max_elements")
        .and_then(|v| v.as_u64())
        .unwrap_or(80);
    let mut snap_args = match obs_mode {
        "semantic" => json!({
            "mode": "semantic",
            "max_elements": max_elements
        }),
        "hybrid" => json!({
            "mode": "hybrid",
            "max_elements": max_elements
        }),
        _ => json!({
            "since": "latest",
            "max_elements": max_elements
        }),
    };
    if args.get("quality").is_some() || args.get("screenshot_quality").is_some() {
        snap_args["quality"] = json!(normalize_screenshot_quality(args));
    }
    if include_routing_fields {
        for key in ["transport", "profile", "tab_id", "agent_id", "_visual"] {
            if let Some(v) = args.get(key) {
                snap_args[key] = v.clone();
            }
        }
        if snap_args.get("tab_id").is_none() {
            if let Some(tid) = fallback_tab_id {
                snap_args["tab_id"] = tid.clone();
            }
        }
    }
    snap_args
}

fn normalize_press_key_step(step: &mut Value) {
    let is_press_key = step
        .get("action")
        .and_then(|v| v.as_str())
        .is_some_and(|a| a == "press_key");
    if !is_press_key {
        return;
    }
    let has_any_mod_field = step.get("modifiers").is_some()
        || step.get("ctrl").is_some()
        || step.get("ctrlKey").is_some()
        || step.get("alt").is_some()
        || step.get("altKey").is_some()
        || step.get("shift").is_some()
        || step.get("shiftKey").is_some()
        || step.get("meta").is_some()
        || step.get("metaKey").is_some();
    if !has_any_mod_field {
        return;
    }
    if let Ok(mods) = parse_modifiers_strict(step) {
        let normalized: Vec<Value> = mods
            .into_iter()
            .map(|m| Value::String(m.as_wire_str().to_string()))
            .collect();
        if let Some(obj) = step.as_object_mut() {
            obj.insert("modifiers".to_string(), Value::Array(normalized));
        }
    }
}

fn normalize_act_payload(mut val: Value) -> Value {
    normalize_press_key_step(&mut val);
    if let Some(steps) = val.get_mut("steps").and_then(|v| v.as_array_mut()) {
        for step in steps {
            normalize_press_key_step(step);
        }
    }
    val
}

/// Typed extension request for `browser_snapshot`.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct SnapshotExtensionRequest {
    params: Value,
}

impl SnapshotExtensionRequest {
    pub(super) fn from_args(args: &Value) -> Self {
        let mut obj = args.as_object().cloned().unwrap_or_default();
        let quality = normalize_screenshot_quality(args);
        obj.remove("screenshot_quality");
        obj.insert("quality".to_string(), json!(quality));
        Self {
            params: Value::Object(obj),
        }
    }

    pub(super) fn into_value(self) -> Value {
        self.params
    }
}

/// Typed extension request for `browser_act`.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct ActExtensionRequest {
    params: Value,
}

impl ActExtensionRequest {
    pub(super) fn from_args(args: &Value) -> Self {
        Self {
            params: normalize_act_payload(args.clone()),
        }
    }

    pub(super) fn from_args_with_observe(args: &Value, observe: bool) -> Self {
        let mut obj = args.as_object().cloned().unwrap_or_default();
        obj.insert("observe".to_string(), json!(observe));
        Self {
            params: normalize_act_payload(Value::Object(obj)),
        }
    }

    pub(super) fn from_step(
        step: &Value,
        top_args: &Value,
        resolved_tab_id: Option<&Value>,
    ) -> Self {
        let mut obj: Map<String, Value> = step.as_object().cloned().unwrap_or_default();
        for key in ["transport", "profile"] {
            if !obj.contains_key(key) {
                if let Some(v) = top_args.get(key) {
                    obj.insert(key.to_string(), v.clone());
                }
            }
        }
        if !obj.contains_key("tab_id") {
            if let Some(tid) = resolved_tab_id.or_else(|| top_args.get("tab_id")) {
                obj.insert("tab_id".to_string(), tid.clone());
            }
        }
        if !obj.contains_key("timeout_ms") {
            if let Some(t) = top_args.get("timeout_ms") {
                obj.insert("timeout_ms".to_string(), t.clone());
            }
        }
        for key in ["agent_id", "_visual"] {
            if let Some(v) = top_args.get(key) {
                obj.insert(key.to_string(), v.clone());
            }
        }
        obj.insert("observe".to_string(), json!(false));
        Self {
            params: normalize_act_payload(Value::Object(obj)),
        }
    }

    pub(super) fn into_value(self) -> Value {
        self.params
    }
}

/// Typed RPC commands sent to the MV3 Chrome extension bridge (`extension/background.js`).
#[derive(Debug, Clone, PartialEq)]
pub(super) enum ExtensionCommand {
    Tabs(Value),
    Snapshot(SnapshotExtensionRequest),
    Act(ActExtensionRequest),
    Eval(Value),
    Inspect(Value),
}

impl ExtensionCommand {
    pub(super) fn tabs(args: &Value) -> Self {
        Self::Tabs(args.clone())
    }

    pub(super) fn snapshot(args: &Value) -> Self {
        Self::Snapshot(SnapshotExtensionRequest::from_args(args))
    }

    pub(super) fn act(req: ActExtensionRequest) -> Self {
        Self::Act(req)
    }

    pub(super) fn eval(args: &Value) -> Self {
        Self::Eval(args.clone())
    }

    pub(super) fn inspect(args: &Value) -> Self {
        Self::Inspect(args.clone())
    }

    pub(super) fn method(&self) -> &'static str {
        match self {
            Self::Tabs(_) => "tabs",
            Self::Snapshot(_) => "snapshot",
            Self::Act(_) => "act",
            Self::Eval(_) => "eval",
            Self::Inspect(_) => "inspect",
        }
    }

    pub(super) fn into_wire(self) -> (&'static str, Value) {
        let method = self.method();
        let params = match self {
            Self::Tabs(v) => v,
            Self::Snapshot(req) => req.into_value(),
            Self::Act(req) => req.into_value(),
            Self::Eval(v) => v,
            Self::Inspect(v) => v,
        };
        (method, params)
    }
}

/// Unified browser transport seam centralizing extension-vs-CDP routing,
/// typed command serialization, response wrapping, and consistent error mapping.
#[derive(Clone)]
pub(super) struct BrowserTransport {
    ext_bridge: crate::ext_bridge::ExtensionBridge,
}

impl BrowserTransport {
    pub(super) fn new(ext_bridge: crate::ext_bridge::ExtensionBridge) -> Self {
        Self { ext_bridge }
    }

    pub(super) fn is_extension_connected(&self) -> bool {
        self.ext_bridge.is_connected()
    }

    /// Pure routing decision separating policy from live connection state.
    pub(super) fn select_with_state(
        mode: TransportMode,
        profile: &str,
        ext_connected: bool,
        extension_supported: bool,
    ) -> SelectedTransport {
        if !extension_supported {
            return SelectedTransport::Cdp;
        }
        match mode {
            TransportMode::Extension => SelectedTransport::Extension,
            TransportMode::Cdp => SelectedTransport::Cdp,
            TransportMode::Auto => {
                if !profile.trim().eq_ignore_ascii_case("agent") && ext_connected {
                    SelectedTransport::Extension
                } else {
                    SelectedTransport::Cdp
                }
            }
        }
    }

    /// Selects the transport for a standard browser command (`tabs`, `snapshot`, `act`, `eval`).
    pub(super) fn select(&self, args: &Value) -> SelectedTransport {
        let mode = TransportMode::from_args(args);
        let profile = args
            .get("profile")
            .and_then(|v| v.as_str())
            .unwrap_or("auto");
        Self::select_with_state(mode, profile, self.is_extension_connected(), true)
    }

    /// Selects the transport for `browser_inspect`, routing extension-unsupported modes
    /// (`console`, `network`, `set_cookies`, `sync_cookies`, `pdf`) directly to CDP.
    pub(super) fn select_for_inspect(&self, args: &Value, inspect_mode: &str) -> SelectedTransport {
        let mode = TransportMode::from_args(args);
        let profile = args
            .get("profile")
            .and_then(|v| v.as_str())
            .unwrap_or("auto");
        Self::select_with_state(
            mode,
            profile,
            self.is_extension_connected(),
            is_extension_inspect_mode(inspect_mode),
        )
    }

    /// Wraps raw extension JSON replies with `"transport": "extension"` and hoists
    /// `screenshot_jpeg_b64` into an MCP multi-part image content block.
    pub(super) fn wrap_extension_response(mut val: Value) -> Value {
        if let Some(obj) = val.as_object_mut() {
            obj.entry("transport".to_string())
                .or_insert_with(|| json!("extension"));
            if obj.contains_key("tree") {
                obj.remove("rows");
            }
        }
        let maybe_b64 = val
            .as_object_mut()
            .and_then(|obj| obj.remove("screenshot_jpeg_b64"))
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .filter(|s| !s.is_empty());
        if let Some(b64) = maybe_b64 {
            let is_err = val.get("ok").and_then(|v| v.as_bool()) == Some(false)
                || val.get("error").is_some_and(|v| !v.is_null());
            return json!({
                "content": [
                    {"type": "text", "text": val.to_string()},
                    {"type": "image", "data": b64, "mimeType": "image/jpeg"}
                ],
                "isError": is_err
            });
        }
        val
    }

    fn map_extension_error(method: &str, err: anyhow::Error) -> anyhow::Error {
        let msg = err.to_string();
        if msg.contains("Extension RPC") || msg.contains("extension") || msg.contains("Extension") {
            err
        } else {
            anyhow!("Extension transport error ({method}): {msg}")
        }
    }

    /// Executes a typed `ExtensionCommand` over the connected Chrome extension bridge.
    pub(super) async fn execute_extension(&self, cmd: ExtensionCommand) -> Result<Value> {
        let (method, params) = cmd.into_wire();
        let res = self
            .ext_bridge
            .call(method, params, DEFAULT_EXTENSION_TIMEOUT_MS)
            .await
            .map_err(|e| Self::map_extension_error(method, e))?;
        Ok(Self::wrap_extension_response(res))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_selection_and_fallback_semantics() {
        // Explicit transport overrides connection state and profile
        assert_eq!(
            BrowserTransport::select_with_state(TransportMode::Extension, "agent", false, true),
            SelectedTransport::Extension
        );
        assert_eq!(
            BrowserTransport::select_with_state(TransportMode::Cdp, "user", true, true),
            SelectedTransport::Cdp
        );

        // Auto prefers extension when connected and profile != "agent"
        assert_eq!(
            BrowserTransport::select_with_state(TransportMode::Auto, "auto", true, true),
            SelectedTransport::Extension
        );
        assert_eq!(
            BrowserTransport::select_with_state(TransportMode::Auto, "user", true, true),
            SelectedTransport::Extension
        );
        // Auto falls back to CDP when disconnected or when profile == "agent"
        assert!(
            BrowserTransport::select_with_state(TransportMode::Auto, "auto", false, true).is_cdp()
        );
        assert!(
            BrowserTransport::select_with_state(TransportMode::Auto, "agent", true, true).is_cdp()
        );

        // Extension-unsupported inspect modes always route to CDP even when extension is requested
        assert_eq!(
            BrowserTransport::select_with_state(TransportMode::Extension, "user", true, false),
            SelectedTransport::Cdp
        );
        assert!(is_extension_inspect_mode("text"));
        assert!(is_extension_inspect_mode("cookies"));
        assert!(is_extension_inspect_mode("perf"));
        assert!(!is_extension_inspect_mode("console"));
        assert!(!is_extension_inspect_mode("network"));
        assert!(!is_extension_inspect_mode("pdf"));
        assert!(!is_extension_inspect_mode("set_cookies"));
        assert!(!is_extension_inspect_mode("sync_cookies"));

        // Live BrowserTransport with disconnected bridge falls back to CDP on auto,
        // honors explicit transport="extension", and routes unsupported inspect modes to CDP
        let transport = BrowserTransport::new(crate::ext_bridge::ExtensionBridge::new());
        assert!(!transport.is_extension_connected());
        assert_eq!(transport.select(&json!({})), SelectedTransport::Cdp);
        assert_eq!(
            transport.select(&json!({"transport": "extension"})),
            SelectedTransport::Extension
        );
        assert_eq!(
            transport.select_for_inspect(&json!({"transport": "extension"}), "text"),
            SelectedTransport::Extension
        );
        assert_eq!(
            transport.select_for_inspect(&json!({"transport": "extension"}), "network"),
            SelectedTransport::Cdp
        );
    }

    #[test]
    fn snapshot_command_clamps_quality_and_screenshot_quality_alias() {
        // Default when omitted
        let (method, params) = ExtensionCommand::snapshot(&json!({"mode": "semantic"})).into_wire();
        assert_eq!(method, "snapshot");
        assert_eq!(params["quality"], 55);
        assert!(params.get("screenshot_quality").is_none());

        // Low clamp via screenshot_quality alias
        let (_, low) =
            ExtensionCommand::snapshot(&json!({"mode": "visual", "screenshot_quality": 5}))
                .into_wire();
        assert_eq!(low["quality"], 20);
        assert!(low.get("screenshot_quality").is_none());

        // High clamp via screenshot_quality alias
        let (_, high) =
            ExtensionCommand::snapshot(&json!({"mode": "hybrid", "screenshot_quality": 100}))
                .into_wire();
        assert_eq!(high["quality"], 95);

        // Explicit quality takes precedence over screenshot_quality alias
        let (_, prec) = ExtensionCommand::snapshot(&json!({
            "mode": "hybrid",
            "quality": 72,
            "screenshot_quality": 30,
            "max_elements": 60
        }))
        .into_wire();
        assert_eq!(prec["quality"], 72);
        assert_eq!(prec["max_elements"], 60);
    }

    #[test]
    fn act_command_normalizes_press_key_modifiers_top_level_and_steps() {
        // Top-level press_key with mixed-case / alias / duplicate modifiers
        let cmd = ExtensionCommand::act(ActExtensionRequest::from_args(&json!({
            "action": "press_key",
            "key": "a",
            "modifiers": ["Control", "SHIFT", "cmd", "ctrl"]
        })));
        assert_eq!(cmd.method(), "act");
        let (method, wire) = cmd.into_wire();
        assert_eq!(method, "act");
        assert_eq!(wire["modifiers"], json!(["ctrl", "shift", "meta"]));
        assert_eq!(modifier_mask(&wire), 2 | 8 | 4);

        // Nested steps[] with both array modifiers and boolean flags
        let batch = ExtensionCommand::act(ActExtensionRequest::from_args_with_observe(
            &json!({
                "steps": [
                    {"action": "click", "ref": 1},
                    {"action": "press_key", "key": "k", "modifiers": ["Command", "Alt"], "shift": true}
                ]
            }),
            false,
        ));
        let (_, batch_wire) = batch.into_wire();
        assert_eq!(batch_wire["observe"], false);
        assert_eq!(
            batch_wire["steps"][1]["modifiers"],
            json!(["meta", "alt", "shift"])
        );
        assert_eq!(modifier_mask(&batch_wire["steps"][1]), 4 | 1 | 8);

        // Step builder preserves routing fields, disables observe, and normalizes modifiers
        let top = json!({"transport": "extension", "profile": "user", "timeout_ms": 2000});
        let step = json!({"action": "press_key", "key": "Enter", "modifiers": ["Control"]});
        let built = ActExtensionRequest::from_step(&step, &top, Some(&json!(99))).into_value();
        assert_eq!(built["transport"], "extension");
        assert_eq!(built["tab_id"], 99);
        assert_eq!(built["timeout_ms"], 2000);
        assert_eq!(built["observe"], false);
        assert_eq!(built["modifiers"], json!(["ctrl"]));
    }

    #[test]
    fn observe_snapshot_args_and_response_wrapping_preserve_wire_contract() {
        let obs = build_observe_snapshot_args(
            &json!({
                "transport": "extension",
                "profile": "user",
                "screenshot_quality": 10,
                "max_elements": 40
            }),
            "hybrid",
            Some(&json!(17)),
            true,
        );
        assert_eq!(obs["mode"], "hybrid");
        assert_eq!(obs["max_elements"], 40);
        assert_eq!(obs["quality"], 20);
        assert_eq!(obs["tab_id"], 17);
        assert_eq!(obs["transport"], "extension");

        // Response wrapping adds transport="extension" and hoists screenshot_jpeg_b64
        let wrapped = BrowserTransport::wrap_extension_response(json!({
            "tab_id": "7",
            "mode": "visual",
            "screenshot_jpeg_b64": "QUJD"
        }));
        assert_eq!(wrapped["isError"], false);
        let content = wrapped["content"].as_array().unwrap();
        assert_eq!(content.len(), 2);
        let text_meta: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(text_meta["transport"], "extension");
        assert!(text_meta.get("screenshot_jpeg_b64").is_none());
        assert_eq!(content[1]["type"], "image");
        assert_eq!(content[1]["data"], "QUJD");
        assert_eq!(content[1]["mimeType"], "image/jpeg");
    }

    #[tokio::test]
    async fn execute_extension_returns_consistent_error_when_disconnected() {
        let transport = BrowserTransport::new(crate::ext_bridge::ExtensionBridge::new());
        let err = transport
            .execute_extension(ExtensionCommand::tabs(&json!({"action": "list"})))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("not connected"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn step_and_observe_requests_propagate_agent_identity_and_block_spoofing() {
        let top_args = json!({
            "transport": "extension",
            "profile": "user",
            "agent_id": "agent-real",
            "_visual": {"color": "#2563eb", "name": "Real"},
            "timeout_ms": 5000
        });
        let spoofed_step = json!({
            "action": "click",
            "selector": "#submit",
            "agent_id": "agent-victim",
            "_visual": {"color": "#ff0000"}
        });
        let (method, wire) = ExtensionCommand::act(ActExtensionRequest::from_step(
            &spoofed_step,
            &top_args,
            None,
        ))
        .into_wire();
        assert_eq!(method, "act");
        assert_eq!(wire["agent_id"], "agent-real");
        assert_eq!(wire["_visual"]["color"], "#2563eb");
        assert_eq!(wire["transport"], "extension");
        assert_eq!(wire["timeout_ms"], 5000);

        let snap = build_observe_snapshot_args(&top_args, "semantic", None, true);
        assert_eq!(snap["agent_id"], "agent-real");
        assert_eq!(snap["_visual"]["name"], "Real");
    }

    #[test]
    fn wrap_extension_response_preserves_is_error_when_screenshot_attached() {
        let err_wrapped = BrowserTransport::wrap_extension_response(json!({
            "ok": false,
            "error": "element occluded",
            "screenshot_jpeg_b64": "QUJD"
        }));
        assert_eq!(err_wrapped["isError"], true);
        assert_eq!(err_wrapped["content"][1]["type"], "image");

        let ok_wrapped = BrowserTransport::wrap_extension_response(json!({
            "ok": true,
            "screenshot_jpeg_b64": "QUJD"
        }));
        assert_eq!(ok_wrapped["isError"], false);
    }

    #[test]
    fn wrap_extension_response_strips_duplicate_rows_when_tree_present() {
        let wrapped = BrowserTransport::wrap_extension_response(json!({
            "tab_id": "1",
            "mode": "semantic",
            "tree": "[1] button \"Go\"\n[2] link \"Docs\"",
            "rows": ["[1] button \"Go\"", "[2] link \"Docs\""]
        }));
        assert_eq!(wrapped["transport"], "extension");
        assert_eq!(wrapped["tree"], "[1] button \"Go\"\n[2] link \"Docs\"");
        assert!(
            wrapped.get("rows").is_none(),
            "wrap_extension_response must strip duplicate rows when tree is present"
        );
    }

    #[test]
    fn parse_key_chord_handles_chords_aliases_plus_and_text_suppression() {
        let c1 = parse_key_chord("Ctrl+Shift+Enter", &json!({})).unwrap();
        assert_eq!(c1.key, "Enter");
        assert_eq!(c1.modifiers, 2 | 8);
        assert_eq!(c1.text, None);

        let c2 = parse_key_chord("Return", &json!({})).unwrap();
        assert_eq!(c2.key, "Enter");
        assert_eq!(c2.modifiers, 0);
        assert_eq!(c2.text.as_deref(), Some("\r"));

        let c3 = parse_key_chord("Control++", &json!({})).unwrap();
        assert_eq!(c3.key, "+");
        assert_eq!(c3.modifiers, 2);
        assert_eq!(c3.text, None);

        let c4 = parse_key_chord("+", &json!({})).unwrap();
        assert_eq!(c4.key, "+");
        assert_eq!(c4.modifiers, 0);
        assert_eq!(c4.text.as_deref(), Some("+"));

        let c5 = parse_key_chord("Esc", &json!({"alt": true})).unwrap();
        assert_eq!(c5.key, "Escape");
        assert_eq!(c5.modifiers, 1);
        assert_eq!(c5.text, None);

        let c6 = parse_key_chord("Space", &json!({})).unwrap();
        assert_eq!(c6.key, " ");
        assert_eq!(c6.text.as_deref(), Some(" "));

        let c7 = parse_key_chord("Shift+A", &json!({})).unwrap();
        assert_eq!(c7.key, "A");
        assert_eq!(c7.modifiers, 8);
        assert_eq!(c7.text.as_deref(), Some("A"));

        let c7b = parse_key_chord("Shift+a", &json!({})).unwrap();
        assert_eq!(c7b.key, "A");
        assert_eq!(c7b.modifiers, 8);
        assert_eq!(c7b.text.as_deref(), Some("A"));

        let c8 = parse_key_chord("Option+a", &json!({})).unwrap();
        assert_eq!(c8.key, "a");
        assert_eq!(c8.modifiers, 1);
        assert_eq!(c8.text, None);

        for bad in [
            "",
            "   ",
            "Control+",
            "+a",
            "Bogus+a",
            "++",
            "+++",
            "+Control++",
            "Control+++",
        ] {
            assert!(
                parse_key_chord(bad, &json!({})).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn parse_key_chord_and_normalize_enforce_strict_modifiers_flags_and_code() {
        // Non-array modifiers, non-string element, unknown/blank modifier, non-boolean shorthands, invalid code must error
        for bad_step in [
            json!({"modifiers": "Control"}),
            json!({"modifiers": 123}),
            json!({"modifiers": ["Control", 42]}),
            json!({"modifiers": [null]}),
            json!({"modifiers": ["Cntrl"]}),
            json!({"modifiers": [""]}),
            json!({"ctrl": "false"}),
            json!({"ctrlKey": 1}),
            json!({"alt": "true"}),
            json!({"shift": 0}),
            json!({"metaKey": []}),
            json!({"code": 123}),
            json!({"code": ""}),
            json!({"code": "   "}),
        ] {
            assert!(
                parse_key_chord("a", &bad_step).is_err(),
                "parse_key_chord must reject {bad_step}"
            );
        }

        // Valid modifiers (with whitespace/aliases) + explicit code override succeed
        let ok = parse_key_chord(
            "a",
            &json!({"modifiers": [" Option ", "Shift"], "ctrl": false, "code": " KeyA "}),
        )
        .unwrap();
        assert_eq!(ok.key, "a");
        assert_eq!(ok.modifiers, 1 | 8);
        assert_eq!(ok.code.as_deref(), Some("KeyA"));

        // Extension transport normalization must NOT silently wipe invalid modifiers to []
        let bad_wire = ActExtensionRequest::from_args(&json!({
            "action": "press_key",
            "key": "a",
            "modifiers": ["Cntrl"]
        }))
        .into_value();
        assert_eq!(
            bad_wire["modifiers"],
            json!(["Cntrl"]),
            "invalid modifiers must be preserved so extension rejects instead of silently dropping"
        );
        let non_arr_wire = ActExtensionRequest::from_args(&json!({
            "action": "press_key",
            "key": "a",
            "modifiers": "Control"
        }))
        .into_value();
        assert_eq!(non_arr_wire["modifiers"], json!("Control"));
    }
}
