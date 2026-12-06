// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Types and helpers shared by the Samara agent and server.

use std::path::Path;

pub mod winacl;

use samara_proto::v1::{HostInfo, Platform};
use serde::de::DeserializeOwned;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Attribution required by the AGPL Section 7(b) additional term in NOTICE.
/// Must remain visible in user-facing "about"/status output of derived works.
pub const ATTRIBUTION: &str = "Based on Samara (https://github.com/palmatum/samara)";

/// Agent certificates carry the agent id in the subject CN with this prefix,
/// so the server can derive identity from the verified mTLS peer cert.
pub const AGENT_CN_PREFIX: &str = "samara-agent:";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("parsing {path}: {source}")]
    Parse {
        path: String,
        source: toml::de::Error,
    },
}

/// Load a TOML config file into `T`.
pub fn load_toml<T: DeserializeOwned>(path: &Path) -> Result<T, ConfigError> {
    let display = path.display().to_string();
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: display.clone(),
        source,
    })?;
    toml::from_str(&text).map_err(|source| ConfigError::Parse {
        path: display,
        source,
    })
}

pub fn current_platform() -> Platform {
    match std::env::consts::OS {
        "windows" => Platform::Windows,
        "macos" => Platform::Macos,
        "linux" => Platform::Linux,
        _ => Platform::Unspecified,
    }
}

/// Basic host facts reported at enrollment and on every heartbeat.
pub fn host_info(hostname: String, os_version: String) -> HostInfo {
    HostInfo {
        hostname,
        platform: current_platform() as i32,
        os_version,
        arch: std::env::consts::ARCH.to_string(),
        agent_version: VERSION.to_string(),
    }
}

/// Extract the agent id from a certificate subject CN, if it is an agent cert.
pub fn agent_id_from_cn(cn: &str) -> Option<&str> {
    cn.strip_prefix(AGENT_CN_PREFIX).filter(|id| !id.is_empty())
}

/// Make a server- or user-supplied string safe to print to a terminal or a
/// single log line: control characters (newlines, ANSI escapes, ...) become
/// U+FFFD, and the result is truncated to `max` characters.
pub fn display_safe(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| if is_unsafe_char(c) { '\u{FFFD}' } else { c })
        .collect()
}

/// Control characters (Cc), plus the format (Cf) and separator (Zl/Zp)
/// characters that can visually reorder or hide text: bidi overrides and
/// isolates, zero-width characters, line/paragraph separators, BOM, tags.
fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}' | '\u{061C}' | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}')
}

/// Validate a human-readable name (organizations etc.): 1–100 characters,
/// no control characters, not blank.
pub fn valid_name(s: &str) -> bool {
    let n = s.chars().count();
    (1..=100).contains(&n) && !s.trim().is_empty() && !s.chars().any(char::is_control)
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_safe_neutralises_control_chars() {
        assert_eq!(
            display_safe("Acme\n\x1b[31mX", 100),
            "Acme\u{FFFD}\u{FFFD}[31mX"
        );
        assert_eq!(display_safe("abcdef", 3), "abc");
        // Bidi override, zero-width joiner, line separator, BOM, tag char.
        for evil in [
            "\u{202E}",
            "\u{2066}",
            "\u{200D}",
            "\u{2028}",
            "\u{FEFF}",
            "\u{E0041}",
        ] {
            assert_eq!(
                display_safe(&format!("a{evil}b"), 10),
                "a\u{FFFD}b",
                "{evil:?}"
            );
        }
        assert_eq!(display_safe("Zürich 東京 🍁", 20), "Zürich 東京 🍁");
    }

    #[test]
    fn name_validation() {
        assert!(valid_name("Acme Corp"));
        assert!(!valid_name(""));
        assert!(!valid_name("   "));
        assert!(!valid_name("Acme\nINFO audit: forged"));
        assert!(!valid_name(&"x".repeat(101)));
    }

    #[test]
    fn parses_agent_cn() {
        assert_eq!(agent_id_from_cn("samara-agent:abc"), Some("abc"));
        assert_eq!(agent_id_from_cn("samara-agent:"), None);
        assert_eq!(agent_id_from_cn("someone-else"), None);
    }
}
