// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure display model for the tray: what the icon, tooltip and menu show.
//! Platform-independent so it is tested on every OS.

use samara_agent::status::{Health, Readout};

/// Windows truncates tooltips at 127 UTF-16 units; stay well inside it.
/// Counted in UTF-16 units.
pub const MAX_TOOLTIP: usize = 100;
/// Longest menu line in characters (before `&` is doubled), so a long
/// detail can't make an absurdly wide menu.
pub const MAX_LINE: usize = 100;
/// Most check rows shown; the rest are summarised in one line.
pub const MAX_CHECKS: usize = 30;

#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))] // icon: tray platforms only
pub const ICON_SIZE: u32 = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    Text(String),
    Separator,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub health: Health,
    pub tooltip: String,
    pub lines: Vec<Line>,
}

/// The readout could not be read (e.g. the agent is not installed, or the
/// files are not readable by this user).
pub fn unavailable(why: &str) -> View {
    View {
        health: Health::Inactive,
        tooltip: tooltip("Status unavailable"),
        lines: vec![
            header(),
            text("Status unavailable"),
            text(why),
            Line::Separator,
            text(samara_common::ATTRIBUTION),
        ],
    }
}

pub fn view(r: &Readout) -> View {
    let mut lines = vec![header(), text(&r.headline), Line::Separator];
    for (label, value) in &r.rows {
        lines.push(text(&format!("{label}: {value}")));
    }
    if !r.checks.is_empty() {
        lines.push(Line::Separator);
        for c in r.checks.iter().take(MAX_CHECKS) {
            let mut s = format!("[{}] {}", c.state, c.title);
            if !c.detail.is_empty() {
                s.push_str(" — ");
                s.push_str(&c.detail);
            }
            lines.push(text(&s));
        }
        if r.checks.len() > MAX_CHECKS {
            lines.push(text(&format!(
                "… and {} more (run `samara-agent status`)",
                r.checks.len() - MAX_CHECKS
            )));
        }
    }
    lines.push(Line::Separator);
    lines.push(text(samara_common::ATTRIBUTION));
    View {
        health: r.health,
        tooltip: tooltip(&r.headline),
        lines,
    }
}

fn header() -> Line {
    text(&format!("Samara agent {}", samara_common::VERSION))
}

/// Capped in UTF-16 units, which is what Windows counts.
fn tooltip(s: &str) -> String {
    let mut units = 0;
    samara_common::display_safe(&format!("Samara: {s}"), MAX_TOOLTIP)
        .chars()
        .take_while(|c| {
            units += c.len_utf16();
            units <= MAX_TOOLTIP
        })
        .collect()
}

/// Menu text: display-safe, bounded, and with `&` escaped because both the
/// Windows and macOS menu backends treat a single `&` as a mnemonic marker.
fn text(s: &str) -> Line {
    Line::Text(samara_common::display_safe(s, MAX_LINE).replace('&', "&&"))
}

/// RGBA colour for each state. The shape differs too (see [`icon_rgba`]), so
/// the state does not depend on colour vision alone.
#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))] // icon: tray platforms only
pub fn colour(h: Health) -> [u8; 3] {
    match h {
        Health::Good => [0x2e, 0xa0, 0x43],
        Health::Attention => [0xd9, 0x8e, 0x04],
        Health::Bad => [0xd1, 0x24, 0x2f],
        Health::Inactive => [0x8c, 0x95, 0x9f],
    }
}

/// A `ICON_SIZE`² RGBA icon: a filled disc (good), a ring (attention), a
/// disc with a bar through it (bad), or a thin grey ring (inactive).
#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))] // icon: tray platforms only
pub fn icon_rgba(h: Health) -> Vec<u8> {
    let n = ICON_SIZE as usize;
    let [r, g, b] = colour(h);
    let c = (n as f32 - 1.0) / 2.0;
    let outer = n as f32 / 2.0 - 1.0;
    let inner = match h {
        Health::Good | Health::Bad => 0.0,
        Health::Attention => outer * 0.45,
        Health::Inactive => outer * 0.70,
    };
    let mut px = vec![0u8; n * n * 4];
    for y in 0..n {
        for x in 0..n {
            let (dx, dy) = (x as f32 - c, y as f32 - c);
            let d = (dx * dx + dy * dy).sqrt();
            // One-pixel anti-aliased edges.
            let outside = (outer + 0.5 - d).clamp(0.0, 1.0);
            let hole = if inner == 0.0 {
                1.0
            } else {
                (d - inner + 0.5).clamp(0.0, 1.0)
            };
            let cover = outside * hole;
            let bar = h == Health::Bad && dy.abs() <= n as f32 * 0.09 && dx.abs() <= outer * 0.6;
            let i = (y * n + x) * 4;
            let (pr, pg, pb) = if bar { (255, 255, 255) } else { (r, g, b) };
            px[i..i + 4].copy_from_slice(&[pr, pg, pb, (cover * 255.0).round() as u8]);
        }
    }
    px
}

#[cfg(test)]
mod tests {
    use super::*;
    use samara_agent::status::CheckRow;

    fn readout(checks: usize, detail: &str) -> Readout {
        Readout {
            health: Health::Attention,
            headline: "In sync · Needs attention".into(),
            rows: vec![("Organization", "Acme & Co".into())],
            checks: (0..checks)
                .map(|i| CheckRow {
                    state: "fail".into(),
                    title: format!("Check {i}"),
                    detail: detail.into(),
                })
                .collect(),
        }
    }

    fn texts(v: &View) -> Vec<&str> {
        v.lines
            .iter()
            .filter_map(|l| match l {
                Line::Text(t) => Some(t.as_str()),
                Line::Separator => None,
            })
            .collect()
    }

    #[test]
    fn shows_headline_rows_checks_and_attribution() {
        let v = view(&readout(2, "off"));
        let t = texts(&v);
        assert!(t[0].starts_with("Samara agent "));
        assert_eq!(t[1], "In sync · Needs attention");
        assert!(t.contains(&"Organization: Acme && Co"), "{t:?}");
        assert!(t.contains(&"[fail] Check 1 — off"), "{t:?}");
        assert_eq!(*t.last().unwrap(), samara_common::ATTRIBUTION);
        assert_eq!(v.tooltip, "Samara: In sync · Needs attention");
        assert_eq!(v.health, Health::Attention);
    }

    #[test]
    fn output_is_bounded() {
        let long = "x".repeat(10_000);
        let mut r = readout(1_000, &long);
        r.headline = long.clone();
        let v = view(&r);
        assert!(v.tooltip.encode_utf16().count() <= MAX_TOOLTIP);
        // Astral characters are two UTF-16 units each.
        r.headline = "😀".repeat(MAX_TOOLTIP);
        assert!(view(&r).tooltip.encode_utf16().count() <= MAX_TOOLTIP);
        // MAX_LINE before `&` escaping; these lines contain none.
        assert!(texts(&v).iter().all(|t| t.chars().count() <= MAX_LINE));
        // header, headline, rows, checks, overflow, attribution + separators.
        assert!(
            v.lines.len() <= 1 + 1 + 1 + MAX_CHECKS + 1 + 1 + 3,
            "{}",
            v.lines.len()
        );
        assert!(texts(&v).iter().any(|t| t.contains("970 more")));
    }

    #[test]
    fn hostile_strings_are_neutralised() {
        let v = view(&readout(1, "a\u{202e}b\x1b[31m\tc\nd"));
        for t in texts(&v) {
            assert!(
                !t.chars().any(|c| c.is_control() || c == '\u{202e}'),
                "{t:?}"
            );
        }
        let v = unavailable("bad\r\nline");
        assert!(texts(&v).iter().all(|t| !t.contains('\n')));
    }

    #[test]
    fn single_ampersands_never_reach_the_menu() {
        let v = view(&readout(1, "a & b && c"));
        for t in texts(&v) {
            // Every run of `&` has even length, so no mnemonic is formed.
            let mut run = 0;
            for ch in t.chars().chain(std::iter::once(' ')) {
                if ch == '&' {
                    run += 1;
                } else {
                    assert_eq!(run % 2, 0, "{t:?}");
                    run = 0;
                }
            }
        }
    }

    #[test]
    fn icons_differ_by_shape_not_just_colour() {
        let alpha = |h| -> Vec<u8> { icon_rgba(h).chunks(4).map(|p| p[3]).collect() };
        let shapes = [Health::Good, Health::Attention, Health::Inactive].map(alpha);
        assert_ne!(shapes[0], shapes[1]);
        assert_ne!(shapes[1], shapes[2]);
        let n = ICON_SIZE as usize;
        let centre = (n / 2 * n + n / 2) * 4;
        let good = icon_rgba(Health::Good);
        let bad = icon_rgba(Health::Bad);
        assert_eq!(good.len(), n * n * 4);
        assert_eq!(good[centre + 3], 255);
        assert_eq!(
            alpha(Health::Attention)[n / 2 * n + n / 2],
            0,
            "ring has a hole"
        );
        assert_eq!(&bad[centre..centre + 3], &[255, 255, 255], "bad has a bar");
        assert_eq!(good[3], 0, "corners are transparent");
    }
}
