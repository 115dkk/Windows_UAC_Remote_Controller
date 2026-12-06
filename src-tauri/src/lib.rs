//! Thin native shell. Persistence and command semantics live in controller-runtime.
#![forbid(unsafe_code)]

mod admission;
#[cfg(target_os = "android")]
mod android_window;
mod commands;
#[cfg(all(windows, feature = "lab-startup-notes"))]
mod lab_startup;
mod language;
mod lifecycle_policy;
mod mobile;
mod taskbar;

#[cfg(not(target_os = "android"))]
use controller_runtime::{AppIssue, AppPrivateDirectory, AppRuntime, Platform, PlatformAdapter};
use tauri::Manager;
use tauri::webview::{PermissionKind, PermissionResponse};

macro_rules! lab_startup_note {
    ($stage:literal) => {
        #[cfg(all(windows, feature = "lab-startup-notes"))]
        lab_startup::note($stage);
    };
}

#[cfg(not(target_os = "android"))]
fn native_platform() -> Platform {
    if cfg!(target_os = "android") {
        Platform::Android
    } else if cfg!(windows) {
        Platform::Windows
    } else {
        Platform::Unsupported
    }
}

#[cfg(not(target_os = "android"))]
fn initialize_runtime(app: &tauri::AppHandle) -> Result<AppRuntime, AppIssue> {
    let directory = app
        .path()
        .app_data_dir()
        .map_err(|_| commands::storage_issue())?;
    // The native shell chooses this package-specific path, never an IPC argument.
    std::fs::create_dir_all(&directory).map_err(|_| commands::storage_issue())?;
    let directory = AppPrivateDirectory::from_native_app_data(directory).map_err(AppIssue::from)?;
    #[cfg(windows)]
    let adapter: Box<dyn PlatformAdapter> = Box::new(controller_runtime::WindowsPlatformAdapter);
    #[cfg(not(windows))]
    let adapter: Box<dyn PlatformAdapter> =
        Box::new(controller_runtime::UnavailablePlatformAdapter);
    // No environment-supplied machine identity. Until the native device owner
    // supplies a verified display name, the UI uses its neutral "this PC" label.
    AppRuntime::open(directory, native_platform(), None, adapter)
}

fn local_navigation(url: &tauri::Url) -> bool {
    match (url.scheme(), url.host_str()) {
        ("tauri", Some("localhost")) => {
            url.port().is_none() && url.username().is_empty() && url.password().is_none()
        }
        ("http" | "https", Some("tauri.localhost")) => {
            url.port().is_none() && url.username().is_empty() && url.password().is_none()
        }
        ("http", Some("127.0.0.1")) if cfg!(debug_assertions) => url.port() == Some(1420),
        _ => false,
    }
}

/// No page asks for a browser permission, so every kind is refused (ADR 0057).
/// Wry's Android client would otherwise hand a page the camera that the phone
/// app holds for its native QR scanner.
fn refuse_web_permission(_kind: PermissionKind) -> PermissionResponse {
    PermissionResponse::Deny
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    lab_startup_note!("run_enter");
    #[cfg(all(windows, feature = "lab-startup-notes"))]
    windows_service_host::lab_probe_pairing_offer();
    let builder = tauri::Builder::default()
        .on_permission_request(|_, kind| refuse_web_permission(kind))
        .plugin(mobile::init());
    lab_startup_note!("builder_ready");
    let app = builder
        .setup(|app| {
            lab_startup_note!("setup_enter");
            // Shell integration is optional. A failure disables the taskbar
            // request, not the approval app; this is never called by the service.
            lab_startup_note!("appid_begin");
            #[cfg(windows)]
            let _ = windows_service_host::initialize_desktop_shell_identity();
            lab_startup_note!("appid_end");
            // A failed runtime is kept as an explicit error, not replaced by
            // successful default state. The UI can render the real failure.
            lab_startup_note!("runtime_begin");
            #[cfg(not(target_os = "android"))]
            app.manage(commands::ControllerState::new(initialize_runtime(
                app.handle(),
            )));
            lab_startup_note!("runtime_end");
            // Android's Application owns the only durable Rust policy store.
            // Never open the old AppRuntime/policy writer from an Activity.
            #[cfg(target_os = "android")]
            {
                app.manage(commands::ControllerState::android());
                android_window::install(app.handle())?;
            }
            #[cfg(not(target_os = "android"))]
            {
                lab_startup_note!("window_begin");
                let config = app
                    .config()
                    .app
                    .windows
                    .first()
                    .ok_or("missing main window configuration")?;
                tauri::WebviewWindowBuilder::from_config(app, config)?
                    .on_navigation(local_navigation)
                    .build()?;
                lab_startup_note!("window_end");
            }
            lab_startup_note!("setup_end");
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_snapshot,
            language::get_language,
            language::set_language,
            commands::save_notification_policy,
            commands::control_service,
            commands::begin_pairing,
            commands::begin_pairing_usb,
            commands::open_pairing_scanner,
            commands::open_pairing_usb,
            commands::remove_device,
            commands::set_relay,
            commands::set_external_access,
            commands::query_parked_prompt_handling,
            commands::set_parked_prompt_handling,
            taskbar::taskbar_offer,
            taskbar::request_taskbar_pin,
            commands::decide_request,
            commands::request_details,
            commands::clear_activity,
            commands::open_diagnostics_folder,
            commands::open_lock_settings,
            commands::open_notification_settings,
            commands::export_android_diagnostics,
            commands::save_android_diagnostics,
        ])
        .build(tauri::generate_context!())
        .expect("native application host could not run");
    lab_startup_note!("build_end");

    lab_startup_note!("event_loop_enter");
    app.run(|_app, event| {
        #[cfg(windows)]
        if matches!(&event, tauri::RunEvent::Exit) {
            windows_service_host::shutdown_desktop_shell();
        }
        #[cfg(target_os = "android")]
        android_window::on_event(_app, &event);
        if let tauri::RunEvent::ExitRequested { code, api, .. } = event
            && lifecycle_policy::prevent_implicit_exit(cfg!(target_os = "android"), code)
        {
            // Finishing the last Android Activity must not call process::exit
            // on the Application-owned foreground service/Rust policy owner.
            // Android retains process-lifetime authority; explicit Tauri exit
            // and restart still follow their original path on every platform.
            api.prevent_exit();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::local_navigation;
    use super::refuse_web_permission;
    use tauri::webview::{PermissionKind, PermissionResponse};

    #[test]
    fn every_web_permission_kind_is_refused() {
        for kind in [
            PermissionKind::Camera,
            PermissionKind::Microphone,
            PermissionKind::Geolocation,
            PermissionKind::Notifications,
            PermissionKind::ClipboardRead,
            PermissionKind::DisplayCapture,
            PermissionKind::MediaKeySystemAccess,
            PermissionKind::FileSystemAccess,
            PermissionKind::Other,
        ] {
            assert_eq!(refuse_web_permission(kind), PermissionResponse::Deny);
        }
    }

    #[test]
    fn only_local_application_origins_may_navigate() {
        for allowed in [
            "tauri://localhost/index.html",
            "http://tauri.localhost/index.html",
            "https://tauri.localhost/",
        ] {
            assert!(local_navigation(&allowed.parse().unwrap()));
        }
        for denied in [
            "https://example.com/",
            "file:///C:/Windows/",
            "https://tauri.localhost.example.com/",
            "http://127.0.0.1:9000/",
            "http://tauri.localhost:9000/",
            "tauri://localhost:1234/",
            "https://user@tauri.localhost/",
        ] {
            assert!(!local_navigation(&denied.parse().unwrap()));
        }
    }
}
