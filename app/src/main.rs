//! Sarathy Client for macOS: a menu bar item and a window around the client's own
//! local page (docs/DESIGN.md section 7).
//!
//! The page has no access to Tauri. It asks for the few things only an app can do
//! by following a `sarathy://` link, which is caught below and never loaded.

mod client;

use client::{Client, Status};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;
use tauri::image::Image;
use tauri::menu::{MenuBuilder, MenuItem, MenuItemBuilder};
use tauri::tray::{TrayIcon, TrayIconBuilder};
use tauri::{AppHandle, Manager, RunEvent, Url, UserAttentionType, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};

#[derive(Clone, PartialEq, Debug)]
enum Phase {
    Starting,
    Running(Status),
    /// Answering, but started by someone else, so not ours to stop.
    Elsewhere(Status),
    Stopped(String),
}

struct Shared {
    protos: PathBuf,
    inner: Mutex<Inner>,
    tray: TrayIcon,
    headline: MenuItem<tauri::Wry>,
    toggle: MenuItem<tauri::Wry>,
}

struct Inner {
    client: Option<Client>,
    addr: Option<SocketAddr>,
    phase: Phase,
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let headline = MenuItemBuilder::with_id("headline", "Starting…").enabled(false).build(app)?;
            let open = MenuItemBuilder::with_id("open", "Open Sarathy Client").build(app)?;
            let toggle = MenuItemBuilder::with_id("toggle", "Stop client").build(app)?;
            let quit = MenuItemBuilder::with_id("quit", "Quit and stop client").build(app)?;
            let menu = MenuBuilder::new(app)
                .items(&[&headline]).separator().items(&[&open, &toggle]).separator().items(&[&quit]).build()?;
            let tray = TrayIconBuilder::with_id("main")
                .icon(icon(Look::Off)).icon_as_template(true).tooltip("Sarathy Client").menu(&menu)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "open" => show_window(app),
                    "toggle" => toggle_client(app),
                    "quit" => app.exit(0),
                    _ => {}
                })
                .build(app)?;
            let protos = app.path().resource_dir()?.join("protos");
            app.manage(Shared {
                protos,
                inner: Mutex::new(Inner { client: None, addr: None, phase: Phase::Stopped(String::new()) }),
                tray, headline, toggle,
            });
            show_window(app.handle());
            start(app.handle());
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(1));
                check(&handle);
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                close_window(window.app_handle());
            }
        })
        .build(tauri::generate_context!())
        .expect("the app could not be set up")
        .run(|app, event| match event {
            RunEvent::Reopen { .. } => show_window(app),
            RunEvent::Exit => stop(app, String::new()),
            _ => {}
        });
}

// ------------------------------------------------------------------- the client

fn start(app: &AppHandle) {
    let shared = app.state::<Shared>();
    let next = {
        let mut inner = shared.inner.lock().unwrap();
        if inner.client.is_some() {
            return;
        }
        match client::address(&shared.protos) {
            Err(why) => Phase::Stopped(why),
            Ok(addr) => {
                inner.addr = Some(addr);
                // Two clients would fight over one identity, so join a running one.
                match client::status(addr) {
                    Some(s) => Phase::Elsewhere(s),
                    None => match Client::start(&shared.protos) {
                        Ok(c) => {
                            inner.client = Some(c);
                            Phase::Starting
                        }
                        Err(why) => Phase::Stopped(why),
                    },
                }
            }
        }
    };
    set_phase(app, next);
}

fn stop(app: &AppHandle, why: String) {
    let client = app.state::<Shared>().inner.lock().unwrap().client.take();
    if let Some(c) = client {
        c.stop();
        set_phase(app, Phase::Stopped(why));
    }
}

fn toggle_client(app: &AppHandle) {
    // Stopping waits for running jobs to end, which must not freeze the menu.
    let app = app.clone();
    std::thread::spawn(move || {
        let phase = app.state::<Shared>().inner.lock().unwrap().phase.clone();
        match phase {
            Phase::Stopped(_) => start(&app),
            Phase::Elsewhere(_) => {}
            _ => stop(&app, String::new()),
        }
    });
}

/// Runs once a second: notices a client that stopped, and what is waiting.
fn check(app: &AppHandle) {
    let shared = app.state::<Shared>();
    let (addr, ours) = {
        let mut inner = shared.inner.lock().unwrap();
        if let Some(why) = inner.client.as_mut().and_then(Client::exited) {
            inner.client = None;
            drop(inner);
            set_phase(app, Phase::Stopped(why));
            return;
        }
        (inner.addr, inner.client.is_some())
    };
    let status = addr.and_then(client::status);
    let next = {
        let inner = shared.inner.lock().unwrap();
        if inner.client.is_some() != ours {
            return; // started or stopped meanwhile; that change reports itself
        }
        match (status, ours, &inner.phase) {
            (Some(s), true, _) => Phase::Running(s),
            (Some(s), false, Phase::Elsewhere(_)) => Phase::Elsewhere(s),
            (None, false, Phase::Elsewhere(_)) => Phase::Stopped("The client that was running has ended.".into()),
            _ => return,
        }
    };
    set_phase(app, next);
}

// ------------------------------------------------------------------ what is shown

/// Shapes, not colours: macOS draws menu bar icons in one colour, light or dark.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Look {
    /// Connected.
    On,
    /// Running, but something is missing.
    Attention,
    /// Not running.
    Off,
}

fn icon(look: Look) -> Image<'static> {
    match look {
        Look::On => tauri::include_image!("icons/tray-on.png"),
        Look::Attention => tauri::include_image!("icons/tray-attention.png"),
        Look::Off => tauri::include_image!("icons/tray-off.png"),
    }
}

fn describe(phase: &Phase) -> (Look, String) {
    match phase {
        Phase::Starting => (Look::Off, "Starting…".into()),
        Phase::Stopped(why) if why.is_empty() => (Look::Off, "Stopped".into()),
        Phase::Stopped(_) => (Look::Attention, "Stopped because of a problem".into()),
        Phase::Running(s) | Phase::Elsewhere(s) => {
            let (look, state) = match (s.paired, s.linked) {
                (false, _) => (Look::Attention, "not paired"),
                (true, false) => (Look::Attention, "not connected"),
                (true, true) => (Look::On, "connected"),
            };
            (look, format!("{}: {state}", s.name))
        }
    }
}

fn waiting(phase: &Phase) -> usize {
    match phase {
        Phase::Running(s) | Phase::Elsewhere(s) => s.waiting,
        _ => 0,
    }
}

fn set_phase(app: &AppHandle, next: Phase) {
    let shared = app.state::<Shared>();
    let (before, addr) = {
        let mut inner = shared.inner.lock().unwrap();
        if inner.phase == next {
            return;
        }
        (std::mem::replace(&mut inner.phase, next.clone()), inner.addr)
    };
    let (look, headline) = describe(&next);
    let count = waiting(&next);
    let _ = shared.tray.set_icon_with_as_template(Some(icon(look)), true);
    let _ = shared.tray.set_title((count > 0).then(|| count.to_string()));
    let _ = shared.headline.set_text(match count {
        0 => headline,
        n => format!("{headline}, {n} waiting for you"),
    });
    let _ = shared.toggle.set_text(match next {
        Phase::Stopped(_) => "Start client",
        Phase::Elsewhere(_) => "Started outside this app",
        _ => "Stop client",
    });
    let _ = shared.toggle.set_enabled(!matches!(next, Phase::Elsewhere(_)));

    let Some(window) = app.get_webview_window("main") else { return };
    if count > waiting(&before) {
        let _ = window.request_user_attention(Some(UserAttentionType::Informational));
    }
    let up = |p: &Phase| matches!(p, Phase::Running(_) | Phase::Elsewhere(_));
    if !up(&before) || !up(&next) {
        let _ = window.navigate(page(&next, addr));
    }
}

/// The client's own page while it runs, otherwise the app's "stopped" page.
fn page(phase: &Phase, addr: Option<SocketAddr>) -> Url {
    let mut splash: Url = "tauri://localhost/index.html".parse().expect("a fixed address");
    match (phase, addr) {
        (Phase::Running(_) | Phase::Elsewhere(_), Some(a)) => {
            return format!("http://{a}/").parse().expect("a socket address is a valid host")
        }
        (Phase::Stopped(why), _) => splash.set_fragment(Some(&format!("stopped={}", why.replace('%', "%25")))),
        _ => {}
    }
    splash
}

/// Closing leaves the client working in the menu bar. Nothing on screen says so, and
/// it looks like quitting, so the first time the owner is told and can choose.
fn close_window(app: &AppHandle) {
    let told = app.path().app_data_dir().map(|d| d.join("told-about-menu-bar"));
    if told.as_ref().is_ok_and(|f| f.exists()) {
        return hide_window(app);
    }
    let Some(window) = app.get_webview_window("main") else { return };
    let app = app.clone();
    app.dialog()
        .message("Sarathy can still reach this Mac while the window is closed. To quit later, use the icon in the menu bar.")
        .title("Keep Sarathy Client running?")
        .buttons(MessageDialogButtons::OkCancelCustom("Keep Running".into(), "Quit".into()))
        .parent(&window)
        .show({
            let app = app.clone();
            move |keep| {
                if !keep {
                    return app.exit(0);
                }
                // If this cannot be saved, the question comes again. That is harmless.
                if let Ok(file) = told {
                    let _ = file.parent().map(std::fs::create_dir_all);
                    let _ = std::fs::write(file, "");
                }
                hide_window(&app);
            }
        });
}

/// Without a window there is nothing for the Dock to show, only the menu bar icon.
fn hide_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Accessory);
}

fn show_window(app: &AppHandle) {
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    let window = match app.get_webview_window("main") {
        Some(w) => w,
        None => {
            let handle = app.clone();
            let built = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("Sarathy Client")
                .inner_size(1080.0, 760.0)
                .min_inner_size(720.0, 480.0)
                .initialization_script("window.SARATHY_APP = true;")
                .on_navigation(move |url| navigate(&handle, url))
                .build();
            match built {
                Ok(w) => w,
                Err(e) => return eprintln!("no window: {e}"),
            }
        }
    };
    let _ = window.show();
    let _ = window.unminimize();
    let _ = window.set_focus();
}

/// Decides every address the window tries to open. Only the app's own page and the
/// client's page load; anything else is ignored.
fn navigate(app: &AppHandle, url: &Url) -> bool {
    match url.scheme() {
        "tauri" => url.host_str() == Some("localhost"),
        "sarathy" => {
            match url.host_str() {
                Some("start") => toggle_client(app),
                Some("pick-folder") => pick(app),
                _ => {}
            }
            false
        }
        "http" => {
            let addr = app.state::<Shared>().inner.lock().unwrap().addr;
            addr.is_some_and(|a| url.host_str() == Some(&a.ip().to_string()) && url.port() == Some(a.port()))
        }
        _ => false,
    }
}

/// Opens the Mac's own picker and hands the page the path. Choosing changes
/// nothing by itself: the page still has to ask the client, which checks it.
fn pick(app: &AppHandle) {
    let Some(window) = app.get_webview_window("main") else { return };
    app.dialog().file().set_parent(&window).pick_folder(move |path| {
        if let Some(path) = path.and_then(|p| p.into_path().ok()) {
            tell_page(&window, &path.to_string_lossy());
        }
    });
}

fn tell_page(window: &WebviewWindow, path: &str) {
    let detail = serde_json::json!({ "path": path });
    let _ = window.eval(format!("window.dispatchEvent(new CustomEvent('picked', {{ detail: {detail} }}))"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_shows_the_client_only_while_it_runs() {
        let addr = Some("127.0.0.1:17871".parse().unwrap());
        let s = Status { name: "Mac".into(), linked: false, paired: false, waiting: 0 };
        assert_eq!(page(&Phase::Running(s), addr).as_str(), "http://127.0.0.1:17871/");
        let stopped = page(&Phase::Stopped("port 100% busy".into()), addr);
        assert_eq!(stopped.scheme(), "tauri");
        assert!(stopped.fragment().unwrap().contains("100%25"), "{stopped}");
    }

    #[test]
    fn the_plain_icon_means_connected_and_nothing_else() {
        for (paired, linked, want) in [(true, true, Look::On), (true, false, Look::Attention), (false, false, Look::Attention)] {
            let s = Status { name: "Mac".into(), linked, paired, waiting: 0 };
            assert_eq!(describe(&Phase::Running(s)).0, want);
        }
        assert_eq!(describe(&Phase::Stopped(String::new())).0, Look::Off);
    }
}
