use keyring::Entry;
use rand::RngCore;
use serde::Serialize;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, RunEvent, State};

const KEYRING_SERVICE: &str = "io.polytechnic.securityagent";

#[derive(Clone, Serialize)]
pub struct BackendConnection {
    pub url: String,
    pub port: u16,
    pub token: String,
    pub data_dir: String,
    pub os: String,
    pub healthy: bool,
}

pub struct BackendState {
    pub port: u16,
    pub token: String,
    pub data_dir: PathBuf,
    pub child: Arc<Mutex<Option<Child>>>,
}

fn generate_local_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn resolve_data_dir(app: &AppHandle) -> PathBuf {
    let base = app
        .path()
        .app_local_data_dir()
        .unwrap_or_else(|_| PathBuf::from("."));
    let _ = std::fs::create_dir_all(base.join("db"));
    let _ = std::fs::create_dir_all(base.join("logs"));
    let _ = std::fs::create_dir_all(base.join("tools"));
    let _ = std::fs::create_dir_all(base.join("reports"));
    let _ = std::fs::create_dir_all(base.join("backups"));
    base
}

fn spawn_python_backend(
    port: u16,
    token: &str,
    data_dir: &PathBuf,
) -> Result<Child, String> {
    let db_path = data_dir.join("db").join("agent_state.db");
    let log_dir = data_dir.join("logs");

    // In release builds, look for bundled PyInstaller sidecar adjacent to executable
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));

    let sidecar_name = if cfg!(target_os = "windows") {
        "cti-backend.exe"
    } else {
        "cti-backend"
    };

    let sidecar_path = exe_dir.as_ref().map(|d| d.join(sidecar_name));

    let mut cmd = if let Some(path) = sidecar_path.filter(|p| p.exists()) {
        Command::new(path)
    } else {
        // Development fallback: launch local Python 3.11+ FastAPI server
        let python_bin = if cfg!(target_os = "windows") {
            "python"
        } else {
            "python3"
        };
        let mut c = Command::new(python_bin);
        c.arg("backend/api/main.py");
        c
    };

    cmd.env("CTI_HOST", "127.0.0.1")
        .env("CTI_PORT", port.to_string())
        .env("API_PORT", port.to_string())
        .env("LOCAL_API_TOKEN", token)
        .env("API_TOKEN", token)
        .env("DATABASE_PATH", db_path.to_string_lossy().to_string())
        .env("CTI_DATA_DIR", data_dir.to_string_lossy().to_string())
        .env("CTI_LOG_DIR", log_dir.to_string_lossy().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    cmd.spawn()
        .map_err(|e| format!("Failed to spawn Python backend: {e}"))
}

fn check_backend_health(port: u16) -> bool {
    let url = format!("http://127.0.0.1:{port}/health");
    let client = match reqwest::blocking::Client::builder()
        .timeout(Duration::from_millis(800))
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    matches!(client.get(url).send(), Ok(resp) if resp.status().is_success())
}

fn shutdown_backend(state: &BackendState) {
    let url = format!("http://127.0.0.1:{}/internal/shutdown", state.port);
    if let Ok(client) = reqwest::blocking::Client::builder()
        .timeout(Duration::from_millis(600))
        .build()
    {
        let _ = client
            .post(url)
            .header("x-local-token", &state.token)
            .send();
    }
    if let Ok(mut guard) = state.child.lock() {
        if let Some(mut child) = guard.take() {
            std::thread::sleep(Duration::from_millis(250));
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[tauri::command]
fn get_backend_connection(state: State<'_, BackendState>) -> BackendConnection {
    BackendConnection {
        url: format!("http://127.0.0.1:{}", state.port),
        port: state.port,
        token: state.token.clone(),
        data_dir: state.data_dir.to_string_lossy().to_string(),
        os: std::env::consts::OS.to_string(),
        healthy: check_backend_health(state.port),
    }
}

#[tauri::command]
fn restart_backend(state: State<'_, BackendState>) -> Result<BackendConnection, String> {
    shutdown_backend(&state);
    let child = spawn_python_backend(state.port, &state.token, &state.data_dir)?;
    if let Ok(mut guard) = state.child.lock() {
        *guard = Some(child);
    }
    for _ in 0..20 {
        if check_backend_health(state.port) {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(BackendConnection {
        url: format!("http://127.0.0.1:{}", state.port),
        port: state.port,
        token: state.token.clone(),
        data_dir: state.data_dir.to_string_lossy().to_string(),
        os: std::env::consts::OS.to_string(),
        healthy: check_backend_health(state.port),
    })
}

#[tauri::command]
fn store_secret(key: String, value: String) -> Result<(), String> {
    let entry = Entry::new(KEYRING_SERVICE, &key).map_err(|e| e.to_string())?;
    entry.set_password(&value).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_secret(key: String) -> Result<Option<String>, String> {
    let entry = Entry::new(KEYRING_SERVICE, &key).map_err(|e| e.to_string())?;
    match entry.get_password() {
        Ok(val) => Ok(Some(val)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn delete_secret(key: String) -> Result<(), String> {
    let entry = Entry::new(KEYRING_SERVICE, &key).map_err(|e| e.to_string())?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

pub fn run() {
    let port = portpicker::pick_unused_port().unwrap_or(18420);
    let token = generate_local_token();
    let child_holder: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_notification::init())
        .setup(move |app| {
            let handle = app.handle().clone();
            let data_dir = resolve_data_dir(&handle);

            if let Ok(child) = spawn_python_backend(port, &token, &data_dir) {
                if let Ok(mut guard) = child_holder.lock() {
                    *guard = Some(child);
                }
            }

            app.manage(BackendState {
                port,
                token: token.clone(),
                data_dir,
                child: Arc::clone(&child_holder),
            });

            // System tray with Show / Quit actions
            let show_item = MenuItem::with_id(app, "show", "Open Security Platform", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &quit_item])?;

            if let Some(icon) = app.default_window_icon().cloned() {
                let _ = TrayIconBuilder::new()
                    .icon(icon)
                    .menu(&menu)
                    .on_menu_event(|app, event| match event.id.as_ref() {
                        "show" => {
                            if let Some(win) = app.get_webview_window("main") {
                                let _ = win.show();
                                let _ = win.set_focus();
                            }
                        }
                        "quit" => {
                            app.exit(0);
                        }
                        _ => {}
                    })
                    .build(app);
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_backend_connection,
            restart_backend,
            store_secret,
            get_secret,
            delete_secret
        ])
        .build(tauri::generate_context!())
        .expect("error while building Tauri application");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            let state = app_handle.state::<BackendState>();
            shutdown_backend(&state);
        }
    });
}
