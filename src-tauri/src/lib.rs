use keyring::Entry;
use rand::RngCore;
use serde::Serialize;
use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, RunEvent, State};
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;

#[cfg(debug_assertions)]
use std::io::{BufRead, BufReader};
#[cfg(debug_assertions)]
use std::process::{Child, Command, Stdio};

const KEYRING_SERVICE: &str = "io.polytechnic.securityagent";
const MAX_DIAGNOSTIC_LOG_LINES: usize = 80;
const HEALTH_WAIT_TIMEOUT: Duration = Duration::from_secs(20);
const HEALTH_POLL_INTERVAL: Duration = Duration::from_millis(250);

enum BackendProcess {
    Sidecar(CommandChild),
    #[cfg(debug_assertions)]
    DevPython(Child),
}

#[derive(Default)]
struct BackendDiagnostics {
    healthy: bool,
    starting: bool,
    launch_mode: String,
    backend_version: Option<String>,
    db_path: Option<String>,
    db_available: bool,
    last_error: Option<String>,
    last_exit_code: Option<i32>,
    recent_logs: VecDeque<String>,
}

#[derive(Clone, Serialize)]
pub struct BackendConnection {
    pub url: String,
    pub port: u16,
    pub token: String,
    pub data_dir: String,
    pub data_dir_writable: bool,
    pub os: String,
    pub app_version: String,
    pub healthy: bool,
    pub starting: bool,
    pub launch_mode: String,
    pub backend_version: Option<String>,
    pub db_path: Option<String>,
    pub db_available: bool,
    pub last_error: Option<String>,
    pub last_exit_code: Option<i32>,
    pub recent_logs: Vec<String>,
}

pub struct BackendState {
    pub port: Arc<Mutex<u16>>,
    pub token: String,
    pub data_dir: PathBuf,
    pub data_dir_writable: bool,
    child: Arc<Mutex<Option<BackendProcess>>>,
    diagnostics: Arc<Mutex<BackendDiagnostics>>,
    lifecycle_lock: Arc<Mutex<()>>,
}

fn generate_local_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn resolve_data_dir(app: &AppHandle) -> (PathBuf, bool, Option<String>) {
    let base = app
        .path()
        .app_local_data_dir()
        .unwrap_or_else(|_| PathBuf::from("."));
    for sub in ["db", "logs", "tools", "reports", "backups"] {
        if let Err(e) = std::fs::create_dir_all(base.join(sub)) {
            return (
                base.clone(),
                false,
                Some(format!(
                    "Failed to create application data directory {}: {e}",
                    base.display()
                )),
            );
        }
    }

    let probe = base.join("db").join(".tauri_write_probe");
    match std::fs::write(&probe, b"ok").and_then(|_| std::fs::remove_file(&probe)) {
        Ok(()) => (base, true, None),
        Err(e) => (
            base.clone(),
            false,
            Some(format!(
                "Application data directory is not writable ({}): {e}",
                base.display()
            )),
        ),
    }
}

fn allocate_free_port() -> u16 {
    if let Some(p) = portpicker::pick_unused_port() {
        return p;
    }
    TcpListener::bind(("127.0.0.1", 0))
        .ok()
        .and_then(|listener| listener.local_addr().ok().map(|addr| addr.port()))
        .unwrap_or(18420)
}

fn sanitize_log_line(raw: &str, token: &str) -> String {
    let cleaned = raw.trim_end_matches(&['\r', '\n'][..]);
    if !token.is_empty() {
        cleaned.replace(token, "[REDACTED]")
    } else {
        cleaned.to_string()
    }
}

fn append_diagnostic_log(
    diagnostics: &Arc<Mutex<BackendDiagnostics>>,
    log_file: &Path,
    token: &str,
    stream: &str,
    raw_chunk: &str,
) {
    let lines: Vec<String> = raw_chunk
        .lines()
        .map(|l| sanitize_log_line(l, token))
        .filter(|l| !l.is_empty())
        .collect();

    if lines.is_empty() {
        return;
    }

    if let Ok(mut diag) = diagnostics.lock() {
        for line in &lines {
            if diag.recent_logs.len() >= MAX_DIAGNOSTIC_LOG_LINES {
                diag.recent_logs.pop_front();
            }
            diag.recent_logs.push_back(format!("[{stream}] {line}"));
        }
    }

    if let Some(parent) = log_file.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_file) {
        for line in &lines {
            let _ = writeln!(file, "[{stream}] {line}");
        }
    }
}

struct HealthCheckInfo {
    healthy: bool,
    version: Option<String>,
    db_path: Option<String>,
    db_available: bool,
}

fn check_backend_health(port: u16) -> Option<HealthCheckInfo> {
    if port == 0 {
        return None;
    }
    let url = format!("http://127.0.0.1:{port}/health");
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_millis(800))
        .no_proxy()
        .build()
        .ok()?;
    let resp = client.get(url).send().ok()?;
    if !resp.status().is_success() {
        return None;
    }
    match resp.json::<serde_json::Value>() {
        Ok(v) => {
            let status_ok = v.get("status").and_then(|s| s.as_str()) == Some("ok");
            if !status_ok {
                return None;
            }
            Some(HealthCheckInfo {
                healthy: true,
                version: v.get("version").and_then(|s| s.as_str()).map(|s| s.to_string()),
                db_path: v.get("db_path").and_then(|s| s.as_str()).map(|s| s.to_string()),
                db_available: v
                    .get("db_available")
                    .and_then(|b| b.as_bool())
                    .unwrap_or(true),
            })
        }
        Err(_) => Some(HealthCheckInfo {
            healthy: true,
            version: None,
            db_path: None,
            db_available: false,
        }),
    }
}

fn wait_for_backend_ready(
    port: u16,
    diagnostics: &Arc<Mutex<BackendDiagnostics>>,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(info) = check_backend_health(port) {
            if let Ok(mut diag) = diagnostics.lock() {
                diag.healthy = info.healthy;
                diag.starting = false;
                diag.backend_version = info.version;
                diag.db_path = info.db_path;
                diag.db_available = info.db_available;
                diag.last_error = None;
            }
            return true;
        }

        // Abort immediately if the spawned backend already exited or reported an error.
        if let Ok(diag) = diagnostics.lock() {
            if !diag.starting && (diag.last_exit_code.is_some() || diag.last_error.is_some()) {
                return false;
            }
        }

        std::thread::sleep(HEALTH_POLL_INTERVAL);
    }

    if let Ok(mut diag) = diagnostics.lock() {
        diag.healthy = false;
        diag.starting = false;
        diag.db_available = false;
        if diag.last_error.is_none() {
            diag.last_error = Some(format!(
                "Local backend on 127.0.0.1:{port} did not become healthy within {}s.",
                timeout.as_secs()
            ));
        }
    }
    false
}

fn stop_backend_process(
    port: u16,
    token: &str,
    child_holder: &Arc<Mutex<Option<BackendProcess>>>,
    diagnostics: &Arc<Mutex<BackendDiagnostics>>,
) {
    if port > 0 {
        let url = format!("http://127.0.0.1:{port}/internal/shutdown");
        if let Ok(client) = reqwest::blocking::Client::builder()
            .timeout(Duration::from_millis(600))
            .no_proxy()
            .build()
        {
            let _ = client.post(url).header("x-local-token", token).send();
        }
    }

    let process = child_holder
        .lock()
        .ok()
        .and_then(|mut guard| guard.take());

    if let Some(proc_handle) = process {
        std::thread::sleep(Duration::from_millis(200));
        match proc_handle {
            BackendProcess::Sidecar(cmd_child) => {
                let _ = cmd_child.kill();
            }
            #[cfg(debug_assertions)]
            BackendProcess::DevPython(mut child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    if let Ok(mut diag) = diagnostics.lock() {
        diag.healthy = false;
        diag.starting = false;
    }
}

#[cfg(debug_assertions)]
fn locate_dev_python_entrypoint() -> Option<PathBuf> {
    let candidates = [
        PathBuf::from("backend/api/main.py"),
        PathBuf::from("../backend/api/main.py"),
    ];
    candidates.into_iter().find(|p| p.exists())
}

#[cfg(debug_assertions)]
fn spawn_dev_python_fallback(
    port: u16,
    token: &str,
    data_dir: &Path,
    child_holder: &Arc<Mutex<Option<BackendProcess>>>,
    diagnostics: &Arc<Mutex<BackendDiagnostics>>,
) -> Result<(), String> {
    let script_path = locate_dev_python_entrypoint().ok_or_else(|| {
        "Sidecar unavailable and development script backend/api/main.py was not found."
            .to_string()
    })?;

    let db_path = data_dir.join("db").join("agent_state.db");
    let log_dir = data_dir.join("logs");
    let log_file = log_dir.join("backend.log");
    let python_bin = if cfg!(target_os = "windows") {
        "python"
    } else {
        "python3"
    };

    append_diagnostic_log(
        diagnostics,
        &log_file,
        token,
        "tauri",
        &format!(
            "Debug build fallback: launching {python_bin} {} on 127.0.0.1:{port}",
            script_path.display()
        ),
    );

    let port_str = port.to_string();
    let data_dir_str = data_dir.to_string_lossy().to_string();
    let mut cmd = Command::new(python_bin);
    cmd.arg(&script_path)
        .args([
            "--host",
            "127.0.0.1",
            "--port",
            port_str.as_str(),
            "--data-dir",
            data_dir_str.as_str(),
        ])
        .env("CTI_HOST", "127.0.0.1")
        .env("CTI_PORT", &port_str)
        .env("API_PORT", &port_str)
        .env("LOCAL_API_TOKEN", token)
        .env("API_TOKEN", token)
        .env("DATABASE_PATH", db_path.to_string_lossy().to_string())
        .env("CTI_DATA_DIR", data_dir.to_string_lossy().to_string())
        .env("CTI_LOG_DIR", log_dir.to_string_lossy().to_string())
        .env("PYTHONUNBUFFERED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch development Python backend ({python_bin}): {e}"))?;

    if let Some(stdout) = child.stdout.take() {
        let diag_clone = Arc::clone(diagnostics);
        let log_clone = log_file.clone();
        let token_clone = token.to_string();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                append_diagnostic_log(&diag_clone, &log_clone, &token_clone, "stdout", &line);
            }
        });
    }

    if let Some(stderr) = child.stderr.take() {
        let diag_clone = Arc::clone(diagnostics);
        let log_clone = log_file.clone();
        let token_clone = token.to_string();
        std::thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(Result::ok) {
                append_diagnostic_log(&diag_clone, &log_clone, &token_clone, "stderr", &line);
            }
        });
    }

    if let Ok(mut guard) = child_holder.lock() {
        *guard = Some(BackendProcess::DevPython(child));
    }
    if let Ok(mut diag) = diagnostics.lock() {
        diag.launch_mode = "dev-python".to_string();
    }

    Ok(())
}

fn spawn_backend_sidecar(
    app: &AppHandle,
    port_holder: &Arc<Mutex<u16>>,
    token: &str,
    data_dir: &Path,
    child_holder: &Arc<Mutex<Option<BackendProcess>>>,
    diagnostics: &Arc<Mutex<BackendDiagnostics>>,
) -> Result<u16, String> {
    let old_port = port_holder.lock().map(|g| *g).unwrap_or(0);
    stop_backend_process(old_port, token, child_holder, diagnostics);

    let port = allocate_free_port();
    if let Ok(mut guard) = port_holder.lock() {
        *guard = port;
    }

    let db_path = data_dir.join("db").join("agent_state.db");
    let log_dir = data_dir.join("logs");
    let log_file = log_dir.join("backend.log");
    let _ = std::fs::create_dir_all(&log_dir);

    if let Ok(mut diag) = diagnostics.lock() {
        diag.healthy = false;
        diag.starting = true;
        diag.launch_mode = "sidecar".to_string();
        diag.last_error = None;
        diag.last_exit_code = None;
    }

    append_diagnostic_log(
        diagnostics,
        &log_file,
        token,
        "tauri",
        &format!("Starting cti-backend sidecar on http://127.0.0.1:{port}"),
    );

    let port_str = port.to_string();
    let data_dir_str = data_dir.to_string_lossy().to_string();
    let sidecar_cmd = app.shell().sidecar("cti-backend").map(|cmd| {
        cmd.args([
            "--host",
            "127.0.0.1",
            "--port",
            port_str.as_str(),
            "--data-dir",
            data_dir_str.as_str(),
        ])
        .env("CTI_HOST", "127.0.0.1")
        .env("CTI_PORT", &port_str)
        .env("API_PORT", &port_str)
        .env("LOCAL_API_TOKEN", token)
        .env("API_TOKEN", token)
        .env("DATABASE_PATH", db_path.to_string_lossy().to_string())
        .env("CTI_DATA_DIR", data_dir.to_string_lossy().to_string())
        .env("CTI_LOG_DIR", log_dir.to_string_lossy().to_string())
        .env("PYTHONUNBUFFERED", "1")
    });

    match sidecar_cmd.and_then(|cmd| cmd.spawn()) {
        Ok((mut rx, child)) => {
            if let Ok(mut guard) = child_holder.lock() {
                *guard = Some(BackendProcess::Sidecar(child));
            }
            let diag_clone = Arc::clone(diagnostics);
            let child_clone = Arc::clone(child_holder);
            let log_clone = log_file.clone();
            let token_clone = token.to_string();

            tauri::async_runtime::spawn(async move {
                while let Some(event) = rx.recv().await {
                    match event {
                        CommandEvent::Stdout(bytes) => {
                            let text = String::from_utf8_lossy(&bytes);
                            append_diagnostic_log(&diag_clone, &log_clone, &token_clone, "stdout", &text);
                        }
                        CommandEvent::Stderr(bytes) => {
                            let text = String::from_utf8_lossy(&bytes);
                            append_diagnostic_log(&diag_clone, &log_clone, &token_clone, "stderr", &text);
                        }
                        CommandEvent::Error(err) => {
                            let safe_err = sanitize_log_line(&err, &token_clone);
                            append_diagnostic_log(&diag_clone, &log_clone, &token_clone, "error", &safe_err);
                            if let Ok(mut diag) = diag_clone.lock() {
                                diag.healthy = false;
                                diag.starting = false;
                                diag.last_error = Some(format!("Sidecar I/O error: {safe_err}"));
                            }
                        }
                        CommandEvent::Terminated(payload) => {
                            let exit_msg = format!(
                                "Sidecar process terminated (code={:?}, signal={:?})",
                                payload.code, payload.signal
                            );
                            append_diagnostic_log(&diag_clone, &log_clone, &token_clone, "lifecycle", &exit_msg);
                            if let Ok(mut guard) = child_clone.lock() {
                                *guard = None;
                            }
                            if let Ok(mut diag) = diag_clone.lock() {
                                diag.healthy = false;
                                diag.starting = false;
                                diag.last_exit_code = payload.code;
                                if payload.code != Some(0) && diag.last_error.is_none() {
                                    diag.last_error = Some(exit_msg);
                                }
                            }
                            break;
                        }
                        _ => {}
                    }
                }
            });

            Ok(port)
        }
        Err(sidecar_err) => {
            let err_msg = format!("Failed to spawn bundled cti-backend sidecar: {sidecar_err}");
            append_diagnostic_log(diagnostics, &log_file, token, "error", &err_msg);

            #[cfg(debug_assertions)]
            {
                if spawn_dev_python_fallback(port, token, data_dir, child_holder, diagnostics).is_ok() {
                    return Ok(port);
                }
            }

            if let Ok(mut diag) = diagnostics.lock() {
                diag.healthy = false;
                diag.starting = false;
                diag.last_error = Some(err_msg.clone());
            }
            Err(err_msg)
        }
    }
}

fn snapshot_connection(state: &BackendState) -> BackendConnection {
    let port = state.port.lock().map(|g| *g).unwrap_or(18420);
    let mut healthy_live = false;
    let starting = state
        .diagnostics
        .lock()
        .map(|d| d.starting)
        .unwrap_or(false);

    if let Some(info) = check_backend_health(port) {
        healthy_live = info.healthy;
        if let Ok(mut diag) = state.diagnostics.lock() {
            diag.healthy = info.healthy;
            diag.starting = false;
            if info.version.is_some() {
                diag.backend_version = info.version;
            }
            if info.db_path.is_some() {
                diag.db_path = info.db_path;
            }
            diag.db_available = info.db_available;
            diag.last_error = None;
        }
    } else if !starting {
        if let Ok(mut diag) = state.diagnostics.lock() {
            diag.healthy = false;
            diag.db_available = false;
        }
    }

    let (
        launch_mode,
        backend_version,
        db_path,
        db_available,
        last_error,
        last_exit_code,
        recent_logs,
        recorded_healthy,
        recorded_starting,
    ) = state
        .diagnostics
        .lock()
        .map(|d| {
            (
                d.launch_mode.clone(),
                d.backend_version.clone(),
                d.db_path.clone(),
                d.db_available,
                d.last_error.clone(),
                d.last_exit_code,
                d.recent_logs.iter().cloned().collect(),
                d.healthy,
                d.starting,
            )
        })
        .unwrap_or_else(|_| {
            (
                "unknown".to_string(),
                None,
                None,
                false,
                None,
                None,
                Vec::new(),
                false,
                false,
            )
        });

    BackendConnection {
        url: format!("http://127.0.0.1:{port}"),
        port,
        token: state.token.clone(),
        data_dir: state.data_dir.to_string_lossy().to_string(),
        data_dir_writable: state.data_dir_writable,
        os: std::env::consts::OS.to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        healthy: healthy_live || recorded_healthy,
        starting: !healthy_live && recorded_starting,
        launch_mode,
        backend_version,
        db_path,
        db_available,
        last_error,
        last_exit_code,
        recent_logs,
    }
}

#[tauri::command]
fn get_backend_connection(state: State<'_, BackendState>) -> BackendConnection {
    snapshot_connection(&state)
}

#[tauri::command]
async fn restart_backend(
    app: AppHandle,
    state: State<'_, BackendState>,
) -> Result<BackendConnection, String> {
    let lock = Arc::clone(&state.lifecycle_lock);
    let port_holder = Arc::clone(&state.port);
    let token = state.token.clone();
    let data_dir = state.data_dir.clone();
    let child_holder = Arc::clone(&state.child);
    let diagnostics = Arc::clone(&state.diagnostics);
    let app_clone = app.clone();

    tauri::async_runtime::spawn_blocking(move || {
        let _guard = lock
            .lock()
            .map_err(|_| "Failed to acquire backend lifecycle lock".to_string())?;
        let port = spawn_backend_sidecar(
            &app_clone,
            &port_holder,
            &token,
            &data_dir,
            &child_holder,
            &diagnostics,
        )?;
        wait_for_backend_ready(port, &diagnostics, HEALTH_WAIT_TIMEOUT);
        Ok::<(), String>(())
    })
    .await
    .map_err(|e| format!("Restart task aborted: {e}"))??;

    Ok(snapshot_connection(&state))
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
    let port_holder: Arc<Mutex<u16>> = Arc::new(Mutex::new(0));
    let token = generate_local_token();
    let child_holder: Arc<Mutex<Option<BackendProcess>>> = Arc::new(Mutex::new(None));
    let diagnostics: Arc<Mutex<BackendDiagnostics>> = Arc::new(Mutex::new(BackendDiagnostics {
        healthy: false,
        starting: true,
        launch_mode: "initializing".to_string(),
        ..Default::default()
    }));
    let lifecycle_lock: Arc<Mutex<()>> = Arc::new(Mutex::new(()));

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_notification::init())
        .setup(move |app| {
            let handle = app.handle().clone();
            let (data_dir, data_dir_writable, dir_err) = resolve_data_dir(&handle);

            if let Some(err_msg) = dir_err.clone() {
                if let Ok(mut diag) = diagnostics.lock() {
                    diag.healthy = false;
                    diag.starting = false;
                    diag.last_error = Some(err_msg);
                }
            }

            let port_copy = Arc::clone(&port_holder);
            let child_copy = Arc::clone(&child_holder);
            let diag_copy = Arc::clone(&diagnostics);
            let lock_copy = Arc::clone(&lifecycle_lock);
            let token_copy = token.clone();
            let data_dir_copy = data_dir.clone();

            app.manage(BackendState {
                port: port_holder,
                token: token.clone(),
                data_dir: data_dir.clone(),
                data_dir_writable,
                child: child_holder,
                diagnostics,
                lifecycle_lock,
            });

            // Spawn the Python sidecar synchronously under lifecycle lock and poll /health without freezing window creation.
            if data_dir_writable {
                if let Ok(_guard) = lock_copy.lock() {
                    if let Ok(port) = spawn_backend_sidecar(
                        &handle,
                        &port_copy,
                        &token_copy,
                        &data_dir_copy,
                        &child_copy,
                        &diag_copy,
                    ) {
                        std::thread::spawn(move || {
                            wait_for_backend_ready(port, &diag_copy, HEALTH_WAIT_TIMEOUT);
                        });
                    }
                }
            }

            // System tray with Show / Quit actions
            let show_item =
                MenuItem::with_id(app, "show", "Open Security Platform", true, None::<&str>)?;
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
            let port = state.port.lock().map(|g| *g).unwrap_or(0);
            stop_backend_process(port, &state.token, &state.child, &state.diagnostics);
        }
    });
}
