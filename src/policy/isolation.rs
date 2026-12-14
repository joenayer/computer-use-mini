use super::default_true;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct InputSeatConfig {
    pub(super) enabled: bool,
    #[serde(default)]
    pub(super) name: String,
    #[serde(default)]
    pub(super) master_pointer_id: Option<u32>,
    #[serde(default)]
    #[allow(dead_code)]
    pub(super) master_keyboard_id: Option<u32>,
    #[serde(default)]
    pub(super) status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct VirtualMonitorConfig {
    pub(super) enabled: bool,
    #[serde(default)]
    pub(super) name: String,
    #[serde(default = "default_mon_width")]
    pub(super) width: u32,
    #[serde(default = "default_mon_height")]
    #[allow(dead_code)]
    pub(super) height: u32,
    #[serde(default = "default_mon_offset_x")]
    pub(super) offset_x: i32,
    #[serde(default)]
    #[allow(dead_code)]
    pub(super) offset_y: i32,
    #[serde(default)]
    pub(super) status: String,
}

fn default_mon_width() -> u32 {
    1920
}

fn default_mon_height() -> u32 {
    1080
}

pub(super) fn default_mon_offset_x() -> i32 {
    3440
}

impl Default for VirtualMonitorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            name: String::new(),
            width: default_mon_width(),
            height: default_mon_height(),
            offset_x: default_mon_offset_x(),
            offset_y: 0,
            status: "disabled".to_string(),
        }
    }
}

pub const AGENT_COLOR_PALETTE: &[&str] = &[
    "#e84a27", // Vermilion
    "#15803d", // Emerald
    "#a78bfa", // Violet
    "#f59e0b", // Amber
    "#f43f5e", // Rose
    "#06b6d4", // Cyan
    "#fb923c", // Orange
    "#ec4899", // Pink
];

fn default_primary_color() -> String {
    AGENT_COLOR_PALETTE[0].to_string()
}

fn default_primary_name() -> String {
    "Agent 1".to_string()
}

pub(super) fn default_agent_color() -> String {
    AGENT_COLOR_PALETTE[1].to_string()
}

pub(super) fn sanitize_hex_color(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() == 7
        && trimmed.starts_with('#')
        && trimmed[1..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        trimmed.to_ascii_lowercase()
    } else {
        fallback.to_string()
    }
}

fn default_on_finish() -> String {
    "release".to_string()
}

pub(super) fn sanitize_on_finish(raw: &str) -> String {
    if raw.trim().eq_ignore_ascii_case("close") {
        "close".to_string()
    } else {
        "release".to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct VisualIndicatorConfig {
    #[serde(default = "default_true")]
    pub(super) enabled: bool,
    #[serde(default = "default_primary_color")]
    pub(super) primary_color: String,
    #[serde(default = "default_primary_name")]
    pub(super) primary_name: String,
    #[serde(default = "default_true")]
    pub(super) show_tab_groups: bool,
    #[serde(default = "default_true")]
    pub(super) show_cursor: bool,
    #[serde(default = "default_true")]
    pub(super) show_border: bool,
    #[serde(default = "default_on_finish")]
    pub(super) on_finish: String,
}

impl Default for VisualIndicatorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            primary_color: default_primary_color(),
            primary_name: default_primary_name(),
            show_tab_groups: true,
            show_cursor: true,
            show_border: true,
            on_finish: default_on_finish(),
        }
    }
}

impl VisualIndicatorConfig {
    pub(super) fn normalize(&mut self) {
        self.primary_color = sanitize_hex_color(&self.primary_color, AGENT_COLOR_PALETTE[0]);
        let trimmed = self.primary_name.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("primary") {
            self.primary_name = default_primary_name();
        } else if trimmed.chars().count() > 128 {
            self.primary_name = trimmed.chars().take(128).collect();
        } else {
            self.primary_name = trimmed.to_string();
        }
        self.on_finish = sanitize_on_finish(&self.on_finish);
    }
}

/// Provision an isolated X11 MPX virtual master pointer + keyboard pair for an agent.
pub(super) fn provision_input_seat(seat_name: &str) -> InputSeatConfig {
    #[cfg(unix)]
    {
        let display = std::env::var("DISPLAY").unwrap_or_else(|_| ":0".into());
        let create = Command::new("xinput")
            .env("DISPLAY", &display)
            .args(["create-master", seat_name])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();
        match create {
            Ok(out) if out.status.success() => {
                let (ptr_id, kbd_id) = lookup_xinput_master_ids(&display, seat_name);
                InputSeatConfig {
                    enabled: true,
                    name: seat_name.to_string(),
                    master_pointer_id: ptr_id,
                    master_keyboard_id: kbd_id,
                    status: "active".to_string(),
                }
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                InputSeatConfig {
                    enabled: true,
                    name: seat_name.to_string(),
                    master_pointer_id: None,
                    master_keyboard_id: None,
                    status: format!("xinput error: {err}"),
                }
            }
            Err(e) => InputSeatConfig {
                enabled: true,
                name: seat_name.to_string(),
                master_pointer_id: None,
                master_keyboard_id: None,
                status: format!("xinput unavailable: {e}"),
            },
        }
    }
    #[cfg(not(unix))]
    {
        InputSeatConfig {
            enabled: true,
            name: seat_name.to_string(),
            master_pointer_id: None,
            master_keyboard_id: None,
            status: "virtual seat requires Linux X11 MPX".to_string(),
        }
    }
}

#[cfg(unix)]
fn lookup_xinput_master_ids(display: &str, seat_name: &str) -> (Option<u32>, Option<u32>) {
    let Ok(out) = Command::new("xinput")
        .env("DISPLAY", display)
        .args(["list", "--short"])
        .output()
    else {
        return (None, None);
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let ptr_needle = format!("{seat_name} pointer");
    let kbd_needle = format!("{seat_name} keyboard");
    let mut ptr_id = None;
    let mut kbd_id = None;
    for line in text.lines() {
        if let Some(id_pos) = line.find("id=") {
            let num: String = line[id_pos + 3..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(id) = num.parse::<u32>() {
                if line.contains(&ptr_needle) {
                    ptr_id = Some(id);
                } else if line.contains(&kbd_needle) {
                    kbd_id = Some(id);
                }
            }
        }
    }
    (ptr_id, kbd_id)
}

pub(super) fn teardown_input_seat(seat: &InputSeatConfig) {
    #[cfg(unix)]
    {
        let display = std::env::var("DISPLAY").unwrap_or_else(|_| ":0".into());
        let id_opt = seat
            .master_pointer_id
            .or_else(|| lookup_xinput_master_ids(&display, &seat.name).0);
        if let Some(id) = id_opt {
            let _ = Command::new("xinput")
                .env("DISPLAY", &display)
                .args(["remove-master", &id.to_string(), "Return"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = seat;
    }
}

/// Provision an optional isolated virtual monitor via `xrandr --setmonitor`.
pub(super) fn provision_virtual_monitor(
    name: &str,
    width: u32,
    height: u32,
    offset_x: i32,
    offset_y: i32,
) -> VirtualMonitorConfig {
    let w = width.clamp(800, 7680);
    let h = height.clamp(600, 4320);
    #[cfg(unix)]
    {
        let display = std::env::var("DISPLAY").unwrap_or_else(|_| ":0".into());
        // ~96 DPI physical mm approximation
        let w_mm = (w as f64 * 25.4 / 96.0).round() as u32;
        let h_mm = (h as f64 * 25.4 / 96.0).round() as u32;
        let geom = format!("{w}/{w_mm}x{h}/{h_mm}+{offset_x}+{offset_y}");
        let res = Command::new("xrandr")
            .env("DISPLAY", &display)
            .args(["--setmonitor", name, &geom, "none"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();
        let status = match res {
            Ok(out) if out.status.success() => format!("active ({w}x{h}+{offset_x}+{offset_y})"),
            Ok(out) => format!(
                "xrandr error: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
            Err(e) => format!("xrandr unavailable: {e}"),
        };
        VirtualMonitorConfig {
            enabled: true,
            name: name.to_string(),
            width: w,
            height: h,
            offset_x,
            offset_y,
            status,
        }
    }
    #[cfg(not(unix))]
    {
        VirtualMonitorConfig {
            enabled: true,
            name: name.to_string(),
            width: w,
            height: h,
            offset_x,
            offset_y,
            status: "virtual monitor requires Linux X11 xrandr".to_string(),
        }
    }
}

pub(super) fn teardown_virtual_monitor(mon: &VirtualMonitorConfig) {
    #[cfg(unix)]
    {
        if mon.name.is_empty() {
            return;
        }
        let display = std::env::var("DISPLAY").unwrap_or_else(|_| ":0".into());
        let _ = Command::new("xrandr")
            .env("DISPLAY", &display)
            .args(["--delmonitor", &mon.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = mon;
    }
}

#[cfg(test)]
mod visual_indicator_tests {
    use super::*;

    #[test]
    fn visual_indicators_migrates_legacy_primary_name() {
        let mut vi = VisualIndicatorConfig {
            primary_name: "Primary".to_string(),
            ..VisualIndicatorConfig::default()
        };
        vi.normalize();
        assert_eq!(vi.primary_name, "Agent 1");

        let mut custom = VisualIndicatorConfig {
            primary_name: "Gemini".to_string(),
            ..VisualIndicatorConfig::default()
        };
        custom.normalize();
        assert_eq!(custom.primary_name, "Gemini");
    }
}
