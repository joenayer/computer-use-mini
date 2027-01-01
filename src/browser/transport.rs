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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InspectTransportSupport {
    ExtensionOrCdp,
    CdpOnly,
}

/// Single source of truth classifying `browser_inspect` modes by transport support.
pub(super) fn classify_inspect_mode(mode: &str) -> Option<InspectTransportSupport> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "text" | "cookies" | "perf" => Some(InspectTransportSupport::ExtensionOrCdp),
        "console" | "network" | "pdf" | "set_cookies" | "sync_cookies" => {
            Some(InspectTransportSupport::CdpOnly)
        }
        _ => None,
    }
}

/// Returns `true` when `browser_inspect` `mode` is supported by the Chrome extension bridge.
pub(super) fn is_extension_inspect_mode(mode: &str) -> bool {
    matches!(
        classify_inspect_mode(mode),
        Some(InspectTransportSupport::ExtensionOrCdp)
    )
}

/// Returns `true` when `browser_inspect` `mode` requires CDP transport and is not supported
/// over the Chrome extension bridge.
pub(super) fn is_cdp_only_inspect_mode(mode: &str) -> bool {
    matches!(
        classify_inspect_mode(mode),
        Some(InspectTransportSupport::CdpOnly)
    )
}

/// Returns `true` when `tab_id` has the shape of a 32-char hexadecimal CDP target ID
/// (as opposed to a numeric Chrome extension tab ID).
pub(super) fn is_cdp_target_id(tab_id: &str) -> bool {
    let t = tab_id.trim();
    t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` when `tab_id` has the shape of a positive 32-bit Chrome extension tab ID.
pub(super) fn is_extension_tab_id(tab_id: &str) -> bool {
    let t = tab_id.trim();
    !t.is_empty()
        && t.len() <= 10
        && t.bytes().all(|b| b.is_ascii_digit())
        && t.parse::<u32>().is_ok_and(|n| n > 0)
}

/// Returns an actionable error when a caller passes a Chrome extension tab ID to a CDP-only
/// `browser_inspect` mode (`console`, `network`, `pdf`, `set_cookies`, `sync_cookies`).
pub(super) fn cdp_only_inspect_extension_tab_error(mode: &str, tab_id: &str) -> Option<String> {
    if is_cdp_only_inspect_mode(mode) && is_extension_tab_id(tab_id) {
        let m = mode.trim().to_ascii_lowercase();
        let tid = tab_id.trim();
        Some(format!(
            "browser_inspect mode='{m}' requires CDP transport, but tab_id '{tid}' is a Chrome extension tab ID. Open a CDP tab with browser_tabs(action='open', visibility='headless') or list CDP tabs with browser_tabs(action='list', transport='cdp'), or use browser_eval on the extension tab."
        ))
    } else {
        None
    }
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

    /// Pure routing decision incorporating optional `tab_id`: when `mode == Auto` and `tab_id`
    /// is a 32-char hex CDP target ID, route directly to CDP instead of failing in the extension.
    pub(super) fn select_with_tab_state(
        mode: TransportMode,
        profile: &str,
        tab_id: Option<&str>,
        ext_connected: bool,
        extension_supported: bool,
    ) -> SelectedTransport {
        if mode == TransportMode::Auto && tab_id.is_some_and(is_cdp_target_id) {
            return SelectedTransport::Cdp;
        }
        Self::select_with_state(mode, profile, ext_connected, extension_supported)
    }

    /// Selects the transport for a standard browser command (`tabs`, `snapshot`, `act`, `eval`).
    pub(super) fn select(&self, args: &Value) -> SelectedTransport {
        let mode = TransportMode::from_args(args);
        let profile = args
            .get("profile")
            .and_then(|v| v.as_str())
            .unwrap_or("auto");
        let tab_id = args.get("tab_id").and_then(|v| v.as_str());
        Self::select_with_tab_state(mode, profile, tab_id, self.is_extension_connected(), true)
    }

    /// Selects the transport for `browser_inspect`, routing extension-unsupported modes
    /// (`console`, `network`, `set_cookies`, `sync_cookies`, `pdf`) directly to CDP.
    pub(super) fn select_for_inspect(&self, args: &Value, inspect_mode: &str) -> SelectedTransport {
        let mode = TransportMode::from_args(args);
        let profile = args
            .get("profile")
            .and_then(|v| v.as_str())
            .unwrap_or("auto");
        let tab_id = args.get("tab_id").and_then(|v| v.as_str());
        Self::select_with_tab_state(
            mode,
            profile,
            tab_id,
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
#[path = "transport_tests.rs"]
mod tests;
