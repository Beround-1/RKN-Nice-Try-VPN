use std::sync::{Arc, RwLock};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

use crate::{
    bandwidth::BandwidthTracker,
    config::{AppConfig, AppConfigPatch, core_dir},
    models::UpdateBannerInfo,
    singbox::build_singbox_config,
    themes,
    vpn_engine::{
        ManualServerReq, ServerUpdatePatch, VpnEngine, apply_windows_autostart,
    },
};

#[derive(Clone)]
struct ServerState {
    port:u16,
    config: Arc<RwLock<AppConfig>>,
    engine: VpnEngine,
    bandwidth: Arc<BandwidthTracker>,
    update_info: Arc<RwLock<Option<UpdateBannerInfo>>>,
}

pub async fn start_server(
    config: Arc<RwLock<AppConfig>>,
    engine: VpnEngine,
    bandwidth: Arc<BandwidthTracker>,
    update_info: Arc<RwLock<Option<UpdateBannerInfo>>>,
) -> anyhow::Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let state = ServerState {
        port,
        config,
        engine,
        bandwidth,
        update_info,
    };

    let app = Router::new()
        .route("/", get(serve_index))
        .route("/styles.css", get(serve_styles))
        .route("/themes.css", get(serve_themes_css))
        .route("/themes.js", get(serve_themes_js))
        .route("/app.js", get(serve_app_js))
        .route("/jsqr.min.js", get(serve_jsqr))
        .route("/qrcode.min.js", get(serve_qrcode))
        .route("/theme-art/{name}", get(serve_theme_art))
        .route("/api/state", get(get_state))
        .route("/api/care",post(care_action))
        .route("/api/catalog",post(catalog_action))
        .route("/api/settings", post(update_settings))
        .route("/api/vpn/connect", post(vpn_connect))
        .route("/api/vpn/disconnect", post(vpn_disconnect))
        .route("/api/vpn/fastest", post(vpn_fastest))
        .route("/api/vpn/ping-all", post(vpn_ping_all))
        .route("/api/vpn/auto-failover", post(set_auto_failover))
        .route("/api/vpn/rules/update", post(update_rules))
        .route("/api/vpn/diagnostics", post(run_diagnostics))
        .route("/api/vpn/import-uri", post(vpn_import_uri))
        .route("/api/vpn/import-clipboard", post(vpn_import_clipboard))
        .route("/api/vpn/import-file", post(vpn_import_file))
        .route("/api/vpn/servers/manual", post(create_manual_server))
        .route("/api/vpn/servers/{id}", put(update_server))
        .route("/api/vpn/servers/{id}/select", post(select_server))
        .route("/api/vpn/servers/{id}/favorite", post(toggle_favorite))
        .route("/api/vpn/servers/{id}/uri", get(get_server_uri))
        .route("/api/vpn/servers/{id}", delete(delete_server))
        .route("/api/vpn/servers/{id}/export-config", get(export_server_config))
        .route("/api/vpn/subscriptions", post(add_subscription))
        .route("/api/vpn/subscriptions/{id}/refresh", post(refresh_subscription))
        .route("/api/vpn/subscriptions/{id}", delete(delete_subscription))
        .route("/api/vpn/core/install", post(install_core))
        .route("/api/vpn/pick-app-exe", post(pick_app_exe))
        .route("/api/vpn/logs/clear", post(clear_logs))
        .route("/api/bandwidth/reset", post(reset_bandwidth))
        .route("/api/update/check",post(check_update))
        .route("/api/actions/copy-text", post(copy_text))
        .route("/api/actions/open-core-dir", post(open_core_dir))
        .route("/api/actions/open-url", post(open_external_url))
        .with_state(state);

    tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app).await {
            tracing::error!(error = %err, "HTTP server terminated");
        }
    });

    Ok(port)
}

#[derive(Serialize)]
struct ActionResp {
    ok: bool,
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imported: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    visuals_changed: Option<bool>,
}

impl ActionResp {
    fn ok_msg(msg: impl Into<String>) -> (StatusCode, Json<Self>) {
        (
            StatusCode::OK,
            Json(Self {
                ok: true,
                message: Some(msg.into()),
                imported: None,
                visuals_changed: None,
            }),
        )
    }

    fn err(code: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<Self>) {
        (
            code,
            Json(Self {
                ok: false,
                message: Some(msg.into()),
                imported: None,
                visuals_changed: None,
            }),
        )
    }
}

async fn check_update(State(state): State<ServerState>) -> (StatusCode,Json<ActionResp>){
    match crate::updater::check(&state.update_info).await {
        Ok(true)=>ActionResp::ok_msg("Обновление доступно"),
        Ok(false)=>ActionResp::ok_msg("Установлена актуальная версия"),
        Err(_)=>ActionResp::err(StatusCode::BAD_GATEWAY,"Не удалось проверить релиз GitHub. Проверьте подключение."),
    }
}

async fn serve_index() -> Html<&'static str> {
    Html(include_str!("../ui/index.html"))
}

async fn serve_styles() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/css; charset=utf-8"),
        )],
        include_str!("../ui/styles.css"),
    )
}

async fn serve_themes_css() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/css; charset=utf-8"),
        )],
        include_str!("../ui/themes.css"),
    )
}

async fn serve_themes_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        )],
        include_str!("../ui/themes.js"),
    )
}

async fn serve_app_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        )],
        include_str!("../ui/app.js"),
    )
}

async fn serve_jsqr() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        )],
        include_str!("../ui/jsqr.min.js"),
    )
}

async fn serve_qrcode() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        )],
        include_str!("../ui/qrcode.min.js"),
    )
}

async fn serve_theme_art(Path(name): Path<String>) -> Response {
    let stem = name.strip_suffix(".webp").unwrap_or(&name);
    if let Some(theme) = themes::theme(stem)
        && let Some(bytes) = theme.artwork
    {
        return (
            [(header::CONTENT_TYPE, HeaderValue::from_static("image/webp"))],
            bytes,
        )
            .into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn get_state(State(state): State<ServerState>) -> Json<crate::models::StateSnapshot> {
    let upd = state
        .update_info
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    Json(state.engine.snapshot(upd))
}

async fn update_settings(
    State(state): State<ServerState>,
    Json(patch): Json<AppConfigPatch>,
) -> (StatusCode, Json<ActionResp>) {
    if patch.vpn_mode.is_some(){return ActionResp::err(StatusCode::BAD_REQUEST,"Используйте кнопки режима подключения");}
    let autostart_touched =
        patch.autostart_windows.is_some() || patch.autostart_elevated.is_some();
    let auto_failover_val = patch.auto_failover;

    let (visuals_changed, autostart_en, autostart_elev) = {
        let mut guard = state.config.write().unwrap_or_else(|e| e.into_inner());
        let changed = guard.apply_patch(patch);
        if autostart_touched
            && let Err(err) =
                apply_windows_autostart(guard.autostart_windows, guard.autostart_elevated)
        {
            guard.autostart_elevated = false;
            if guard.autostart_windows {
                let _ = apply_windows_autostart(true, false);
            }
            let _ = guard.save();
            state.engine.push_toast(&err, true);
            return ActionResp::err(StatusCode::BAD_REQUEST, err);
        }
        if let Err(err) = guard.save() {
            return ActionResp::err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
        }
        (changed, guard.autostart_windows, guard.autostart_elevated)
    };
    let _ = (autostart_en, autostart_elev);

    if let Some(enabled) = auto_failover_val {
        state.engine.set_auto_failover(enabled).await;
    }

    (
        StatusCode::OK,
        Json(ActionResp {
            ok: true,
            message: None,
            imported: None,
            visuals_changed: Some(visuals_changed),
        }),
    )
}

#[derive(Deserialize, Default)]
struct ConnectReq {
    server_id: Option<String>,
}

async fn vpn_connect(
    State(state): State<ServerState>,
    payload: Option<Json<ConnectReq>>,
) -> (StatusCode, Json<ActionResp>) {
    let server_id = payload.and_then(|p| p.0.server_id);
    match state.engine.connect(server_id).await {
        Ok(()) => ActionResp::ok_msg("Connected"),
        Err(err) => ActionResp::err(StatusCode::BAD_REQUEST, err),
    }
}

async fn vpn_disconnect(State(state): State<ServerState>) -> (StatusCode, Json<ActionResp>) {
    state.engine.disconnect();
    ActionResp::ok_msg("Disconnected")
}

async fn vpn_fastest(State(state): State<ServerState>) -> (StatusCode, Json<ActionResp>) {
    match state.engine.connect_fastest().await {
        Ok(()) => ActionResp::ok_msg("Connected to fastest server"),
        Err(err) => ActionResp::err(StatusCode::BAD_REQUEST, err),
    }
}

async fn vpn_ping_all(State(state): State<ServerState>) -> (StatusCode, Json<ActionResp>) {
    let eng = state.engine.clone();
    tokio::spawn(async move {
        eng.ping_all_servers().await;
    });
    ActionResp::ok_msg("Ping started")
}

#[derive(Deserialize)]
struct AutoFailoverReq {
    enabled: bool,
}

async fn set_auto_failover(
    State(state): State<ServerState>,
    Json(req): Json<AutoFailoverReq>,
) -> (StatusCode, Json<ActionResp>) {
    state.engine.set_auto_failover(req.enabled).await;
    ActionResp::ok_msg("Updated")
}

async fn update_rules(State(state): State<ServerState>) -> (StatusCode, Json<ActionResp>) {
    match state.engine.update_rule_sets().await {
        Ok(()) => ActionResp::ok_msg("Rule-sets updated"),
        Err(err) => ActionResp::err(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

async fn run_diagnostics(
    State(state): State<ServerState>,
) -> Json<crate::models::DiagnosticsResult> {
    Json(state.engine.run_diagnostics().await)
}

#[derive(Deserialize)]
struct ImportUriReq {
    text: String,
    group: Option<String>,
}

#[cfg(test)]
#[test]
fn recognize_subscription(){
    let link=format!("https://example.org/rkn-sub/{}", "a".repeat(43));
    assert!(personal_subscription(&link));
    assert!(!personal_subscription(&link.replace("https:","http:")));
    assert!(!personal_subscription("https://example.org/"));
}

fn personal_subscription(text:&str)->bool {
    let Ok(link)=url::Url::parse(text.trim()) else{return false};
    link.scheme()=="https" && link.host_str().is_some() && link.username().is_empty()
        && link.password().is_none() && link.query().is_none() && link.fragment().is_none()
        && link.path().strip_prefix("/rkn-sub/").is_some_and(|key|key.len()==43 && key.bytes().all(|b|b.is_ascii_alphanumeric() || b==b'-' || b==b'_'))
}

async fn vpn_import_uri(
    State(state): State<ServerState>,
    Json(req): Json<ImportUriReq>,
) -> (StatusCode, Json<ActionResp>) {
    if personal_subscription(&req.text){
        return add_subscription(State(state),Json(AddSubReq{url:req.text,name:req.group})).await;
    }
    let n = state.engine.import_text(&req.text, req.group.as_deref());
    if n == 0 {
        return ActionResp::err(
            StatusCode::BAD_REQUEST,
            "No valid vless://, vmess://, trojan://, anytls://, ss://, hy2://, tuic://, or wireguard:// entries found",
        );
    }
    state
        .engine
        .push_toast(format!("Импортировано серверов: {n}"), false);
    (
        StatusCode::OK,
        Json(ActionResp {
            ok: true,
            message: Some(format!("Imported {n} server(s)")),
            imported: Some(n),
            visuals_changed: None,
        }),
    )
}

async fn vpn_import_clipboard(State(state): State<ServerState>) -> (StatusCode, Json<ActionResp>) {
    let text_res = tokio::task::spawn_blocking(|| {
        let mut cb = arboard::Clipboard::new().map_err(|e| e.to_string())?;
        cb.get_text().map_err(|e| e.to_string())
    })
    .await;

    let text = match text_res {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return ActionResp::err(StatusCode::BAD_REQUEST, e),
        Err(e) => return ActionResp::err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    if personal_subscription(&text){
        return add_subscription(State(state),Json(AddSubReq{url:text,name:None})).await;
    }
    let n = state.engine.import_text(&text, None);
    if n == 0 {
        state
            .engine
            .push_toast("В буфере обмена нет поддерживаемых VPN-ссылок", true);
        return ActionResp::err(StatusCode::BAD_REQUEST, "Clipboard contains no VPN links");
    }
    state
        .engine
        .push_toast(format!("Импортировано из буфера: {n}"), false);
    (
        StatusCode::OK,
        Json(ActionResp {
            ok: true,
            message: Some(format!("Imported {n} server(s)")),
            imported: Some(n),
            visuals_changed: None,
        }),
    )
}

async fn vpn_import_file(State(state): State<ServerState>) -> (StatusCode, Json<ActionResp>) {
    let picked = tokio::task::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("Импорт конфигурации VPN")
            .add_filter("VPN Config / Subscriptions", &["conf", "txt", "sub", "json"])
            .pick_files()
    })
    .await
    .ok()
    .flatten();

    let Some(paths) = picked else {
        return ActionResp::ok_msg("Cancelled");
    };

    let mut total = 0usize;
    for path in paths {
        let is_conf = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("conf"));
        if is_conf {
            if state.engine.import_wireguard_file(path).is_ok() {
                total += 1;
            }
        } else if let Ok(txt) = std::fs::read_to_string(&path) {
            total += state.engine.import_text(&txt, None);
        }
    }

    if total > 0 {
        state
            .engine
            .push_toast(format!("Импортировано серверов: {total}"), false);
    } else {
        state
            .engine
            .push_toast("Не удалось распознать конфигурации", true);
    }

    (
        StatusCode::OK,
        Json(ActionResp {
            ok: total > 0,
            message: Some(format!("Imported {total}")),
            imported: Some(total),
            visuals_changed: None,
        }),
    )
}

async fn create_manual_server(
    State(state): State<ServerState>,
    Json(req): Json<ManualServerReq>,
) -> (StatusCode, Json<ActionResp>) {
    match state.engine.create_manual_server(req) {
        Ok(srv) => {
            state
                .engine
                .push_toast(format!("Сервер «{}» добавлен", srv.name), false);
            ActionResp::ok_msg("Created")
        }
        Err(err) => ActionResp::err(StatusCode::BAD_REQUEST, err),
    }
}

async fn update_server(
    State(state): State<ServerState>,
    Path(id): Path<String>,
    Json(patch): Json<ServerUpdatePatch>,
) -> (StatusCode, Json<ActionResp>) {
    match state.engine.update_server(&id, patch) {
        Ok(srv) => {
            state
                .engine
                .push_toast(format!("Сервер «{}» обновлён", srv.name), false);
            ActionResp::ok_msg("Updated")
        }
        Err(err) => ActionResp::err(StatusCode::NOT_FOUND, err),
    }
}

#[derive(Serialize)]
struct FavoriteResp {
    ok: bool,
    favorite: bool,
}

async fn toggle_favorite(
    State(state): State<ServerState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<FavoriteResp>) {
    match state.engine.toggle_favorite(&id) {
        Ok(fav) => (StatusCode::OK, Json(FavoriteResp { ok: true, favorite: fav })),
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(FavoriteResp {
                ok: false,
                favorite: false,
            }),
        ),
    }
}

#[derive(Serialize)]
struct ServerUriResp {
    ok: bool,
    uri: Option<String>,
}

async fn get_server_uri(
    State(state): State<ServerState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<ServerUriResp>) {
    match state.engine.get_server_uri(&id) {
        Some(uri) => (StatusCode::OK, Json(ServerUriResp { ok: true, uri: Some(uri) })),
        None => (StatusCode::NOT_FOUND, Json(ServerUriResp { ok: false, uri: None })),
    }
}

async fn select_server(
    State(state): State<ServerState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<ActionResp>) {
    state.engine.select_server(&id);
    ActionResp::ok_msg("Selected")
}

async fn delete_server(
    State(state): State<ServerState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<ActionResp>) {
    state.engine.remove_server(&id);
    ActionResp::ok_msg("Deleted")
}

async fn export_server_config(
    State(state): State<ServerState>,
    Path(id): Path<String>,
) -> Response {
    let snap = state.engine.snapshot(None);
    let Some(srv) = snap.servers.iter().find(|s| s.id == id).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    if srv.transport.network=="xhttp" {
        return match crate::xray::outbound(&srv){
            Ok(ob)=>Json(serde_json::json!({"outbounds":[ob]})).into_response(),
            Err(e)=>(StatusCode::BAD_REQUEST,e).into_response(),
        }
    }
    let (json_cfg, _) = build_singbox_config(std::slice::from_ref(&srv), &srv, &cfg);
    Json(json_cfg).into_response()
}

#[derive(Deserialize)]
struct AddSubReq {
    url: String,
    name: Option<String>,
}

async fn add_subscription(
    State(state): State<ServerState>,
    Json(req): Json<AddSubReq>,
) -> (StatusCode, Json<ActionResp>) {
    match state
        .engine
        .add_or_refresh_subscription(req.url, req.name, None)
        .await
    {
        Ok(sub) => {
            state.engine.push_toast(
                format!("Подписка «{}»: {} серверов", sub.name, sub.server_count),
                false,
            );
            (
                StatusCode::OK,
                Json(ActionResp {
                    ok: true,
                    message: Some(format!("Added {}", sub.name)),
                    imported: Some(sub.server_count),
                    visuals_changed: None,
                }),
            )
        }
        Err(err) => {
            state.engine.push_toast(&err, true);
            ActionResp::err(StatusCode::BAD_REQUEST, err)
        }
    }
}

async fn refresh_subscription(
    State(state): State<ServerState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<ActionResp>) {
    let existing = {
        let snap = state.engine.snapshot(None);
        snap.subscriptions.into_iter().find(|s| s.id == id)
    };
    let Some(sub) = existing else {
        return ActionResp::err(StatusCode::NOT_FOUND, "Subscription not found");
    };
    match state
        .engine
        .add_or_refresh_subscription(sub.url, Some(sub.name), Some(sub.id))
        .await
    {
        Ok(updated) => {
            state.engine.push_toast(
                format!(
                    "Подписка «{}» обновлена ({} серверов)",
                    updated.name, updated.server_count
                ),
                false,
            );
            ActionResp::ok_msg("Refreshed")
        }
        Err(err) => {
            state.engine.push_toast(&err, true);
            ActionResp::err(StatusCode::BAD_REQUEST, err)
        }
    }
}

async fn delete_subscription(
    State(state): State<ServerState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<ActionResp>) {
    state.engine.remove_subscription(&id);
    ActionResp::ok_msg("Deleted")
}

async fn install_core(State(state): State<ServerState>) -> (StatusCode, Json<ActionResp>) {
    match state.engine.install_core().await {
        Ok(ver) => ActionResp::ok_msg(format!("Installed sing-box {ver}")),
        Err(err) => ActionResp::err(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

#[derive(Serialize)]
struct PickAppResp {
    ok: bool,
    name: Option<String>,
    path: Option<String>,
}

async fn pick_app_exe() -> Json<PickAppResp> {
    let picked = tokio::task::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("Выберите приложение (.exe)")
            .add_filter("Windows Executable", &["exe"])
            .pick_file()
    })
    .await
    .ok()
    .flatten();

    if let Some(p) = picked {
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string);
        return Json(PickAppResp {
            ok: true,
            name,
            path: Some(p.to_string_lossy().into_owned()),
        });
    }

    Json(PickAppResp {
        ok: false,
        name: None,
        path: None,
    })
}

async fn clear_logs(State(state): State<ServerState>) -> (StatusCode, Json<ActionResp>) {
    state.engine.clear_logs();
    ActionResp::ok_msg("Cleared")
}

async fn reset_bandwidth(State(state): State<ServerState>) -> (StatusCode, Json<ActionResp>) {
    state.bandwidth.reset();
    ActionResp::ok_msg("Reset")
}

#[derive(Deserialize)]
struct CopyTextReq {
    text: String,
}

async fn copy_text(Json(req): Json<CopyTextReq>) -> (StatusCode, Json<ActionResp>) {
    let res = tokio::task::spawn_blocking(move || {
        let mut cb = arboard::Clipboard::new().map_err(|e| e.to_string())?;
        cb.set_text(req.text).map_err(|e| e.to_string())
    })
    .await;
    match res {
        Ok(Ok(())) => ActionResp::ok_msg("Copied"),
        Ok(Err(e)) => ActionResp::err(StatusCode::BAD_REQUEST, e),
        Err(e) => ActionResp::err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn open_core_dir() -> (StatusCode, Json<ActionResp>) {
    let dir = crate::config::singbox_exe_path().parent().map(|p|p.to_owned()).unwrap_or_else(core_dir);
    let _ = std::fs::create_dir_all(&dir);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("explorer.exe")
            .arg(&dir)
            .creation_flags(0x0800_0000)
            .spawn();
    }
    ActionResp::ok_msg("Opened")
}

#[derive(Deserialize)]
struct OpenUrlReq {
    url: String,
}

async fn open_external_url(Json(req): Json<OpenUrlReq>) -> (StatusCode, Json<ActionResp>) {
    if !req.url.starts_with("https://") && !req.url.starts_with("http://") {
        return ActionResp::err(StatusCode::BAD_REQUEST, "Invalid URL");
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", &req.url])
            .creation_flags(0x0800_0000)
            .spawn();
    }
    ActionResp::ok_msg("Opened")
}

#[derive(Deserialize)]
struct CareAction {
    action:String,
    app:Option<String>,
    rate:Option<u32>
}

async fn care_action(State(state):State<ServerState>,headers:axum::http::HeaderMap,Json(req):Json<CareAction>)->Json<serde_json::Value>{
    use serde_json::{json,Value};
    use crate::care;
    let fail=||Json(Value::Null);
    if headers.get("origin").and_then(|v|v.to_str().ok())!=Some(format!("http://127.0.0.1:{}",state.port).as_str()){return fail()}
    if req.action=="history"{return Json(care::history())}
    if req.action=="qos" {
        let (Some(app),Some(rate))=(req.app,req.rate)else{return fail()};
        let ok=tokio::task::spawn_blocking(move||care::qos(app,rate)).await.unwrap_or(false);
        return Json(json!({"ok":ok}))
    }
    let snap=state.engine.snapshot(None);
    if req.action=="health"{
        let active=snap.active_server.as_ref().and_then(|s|s.subscription_id.as_ref());
        let url=snap.subscriptions.iter().find(|s|active.is_none_or(|a|a==&s.id)&&s.url.contains("/rkn-sub/")).map(|s|s.url.clone());
        let Some(url)=url else{return fail()};
        return Json(care::health(&url).await.unwrap_or_default())
    }
    if snap.vpn_status!=crate::models::VpnStatus::Connected{return fail()}
    let port=snap.config.mixed_port;
    let result=match req.action.as_str(){
        "game"=>tokio::time::timeout(std::time::Duration::from_secs(18),care::game(port)).await.ok().flatten(),
        "privacy"=>care::privacy(port).await,
        _=>None
    };
    let after=state.engine.snapshot(None);
    if after.connected_since!=snap.connected_since || after.active_route!=snap.active_route{return fail()}
    Json(result.unwrap_or_default())
}

#[derive(Deserialize)]
struct CatalogRequest {
    action:String,
    id:Option<String>,
    confirm:Option<bool>,
}

async fn catalog_action(State(state):State<ServerState>,headers:axum::http::HeaderMap,Json(req):Json<CatalogRequest>)->Json<serde_json::Value>{
    use crate::free;
    use serde_json::json;
    let error=|msg:&str|Json(json!({"failed":msg}));
    if headers.get("origin").and_then(|h|h.to_str().ok())!=Some(format!("http://127.0.0.1:{}",state.port).as_str()){
        return error("Запрос отклонён")
    }
    match req.action.as_str(){
        "status"=>{},
        "enable" if req.confirm==Some(true)=>{
            if !free::toggle(true){return error("Не удалось сохранить настройку")}
            free::schedule(true);
        }
        "disable"=>{
            if state.engine.is_public(){return error("Сначала отключите публичный сервер")}
            if !free::toggle(false){return error("Не удалось сохранить настройку")}
        }
        "refresh"=>free::schedule(true),
        "connect" if req.confirm==Some(true)=>{
            if let Err(e)=state.engine.connect_free(req.id.unwrap_or_default()).await{return error(&e)}
        }
        _=>return error("Нужно подтверждение")
    }
    Json(free::status())
}
