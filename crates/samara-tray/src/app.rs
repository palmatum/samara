// SPDX-License-Identifier: AGPL-3.0-or-later
//! The event loop and tray icon (macOS and Windows only).

use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::view::{self, Line, View};

/// What is on screen. `items[i]` is the menu item for `view.lines[i]`
/// (`None` for separators).
struct Shown {
    tray: TrayIcon,
    items: Vec<Option<MenuItem>>,
    view: View,
}

pub fn run() -> Result<()> {
    let store = samara_agent::state::Store::new(samara_agent::state::default_data_dir());
    let mut event_loop = EventLoopBuilder::new().build();

    #[cfg(target_os = "macos")]
    {
        use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
        // Menu-bar only: no Dock icon, not in Cmd-Tab.
        event_loop.set_activation_policy(ActivationPolicy::Accessory);
        event_loop.set_dock_visibility(false);
    }
    #[cfg(not(target_os = "macos"))]
    let _ = &mut event_loop;

    // Every item is disabled, so there is nothing to handle; drop events
    // rather than letting the libraries' unbounded channels fill up.
    TrayIconEvent::set_event_handler(Some(|_| {}));
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(|_| {})));

    let poll = Duration::from_secs(crate::POLL_SECS);
    let mut shown: Option<Shown> = None;

    event_loop.run(move |event, _, flow| {
        let tick = matches!(
            event,
            Event::NewEvents(StartCause::Init | StartCause::ResumeTimeReached { .. })
        );
        if !tick {
            return;
        }
        *flow = ControlFlow::WaitUntil(Instant::now() + poll);
        let v = crate::current(&store);
        // The tray must be created once the loop is running (macOS).
        let result = match shown.as_mut() {
            None => build(v).map(|s| shown = Some(s)),
            Some(s) => update(s, v),
        };
        if let Err(e) = result {
            // Retried at the next tick; nothing else to report it to.
            eprintln!("samara-tray: {e:#}");
        }
    })
}

fn build(view: View) -> Result<Shown> {
    let (menu, items) = menu(&view)?;
    let tray = TrayIconBuilder::new()
        .with_icon(icon(&view)?)
        .with_tooltip(&view.tooltip)
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(true)
        .build()
        .context("creating tray icon")?;
    Ok(Shown { tray, items, view })
}

fn update(s: &mut Shown, v: View) -> Result<()> {
    if s.view == v {
        return Ok(());
    }
    if s.view.health != v.health {
        s.tray.set_icon(Some(icon(&v)?)).context("setting icon")?;
    }
    if s.view.tooltip != v.tooltip {
        s.tray
            .set_tooltip(Some(&v.tooltip))
            .context("setting tooltip")?;
    }
    if same_shape(&s.view.lines, &v.lines) {
        // Usually only a relative time changed ("Last sync: 5s ago"). Edit
        // the items in place: replacing the menu destroys it, and the user
        // may have it open.
        for ((item, old), new) in s.items.iter().zip(&s.view.lines).zip(&v.lines) {
            if let (Some(item), Line::Text(t)) = (item, new)
                && old != new
            {
                item.set_text(t);
            }
        }
    } else {
        let (menu, items) = menu(&v)?;
        s.tray.set_menu(Some(Box::new(menu)));
        s.items = items;
    }
    s.view = v;
    Ok(())
}

/// Same sequence of text lines and separators.
fn same_shape(a: &[Line], b: &[Line]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(x, y)| matches!(x, Line::Separator) == matches!(y, Line::Separator))
}

fn icon(v: &View) -> Result<Icon> {
    Icon::from_rgba(view::icon_rgba(v.health), view::ICON_SIZE, view::ICON_SIZE)
        .context("building icon")
}

fn menu(v: &View) -> Result<(Menu, Vec<Option<MenuItem>>)> {
    let m = Menu::new();
    let mut items = Vec::with_capacity(v.lines.len());
    for line in &v.lines {
        match line {
            Line::Text(t) => {
                // Disabled: a read-only display with no actions.
                let item = MenuItem::new(t, false, None);
                m.append(&item).context("building menu")?;
                items.push(Some(item));
            }
            Line::Separator => {
                m.append(&PredefinedMenuItem::separator())
                    .context("building menu")?;
                items.push(None);
            }
        }
    }
    Ok((m, items))
}
