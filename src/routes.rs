use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::header::{
    ACCEPT_RANGES, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, COOKIE, RANGE, REFERRER_POLICY, SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::{self, Stream};
use serde::{Deserialize, Serialize};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;

use crate::state::{
    AddItemError, AppState, AuthOutcome, ClipItem, CopiedOutcome, MAX_FILE_BYTES, SseEvent,
    is_local_ip, now_ms,
};

const SESSION_COOKIE_NAME: &str = "ghostclip_session";
const INDEX_HTML: &str = include_str!("ui/index.html");

#[derive(Serialize)]
struct InfoResponse {
    authenticated: bool,
    is_local: bool,
    default_ttl_secs: u64,
    max_file_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    lan_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    qr_svg: Option<String>,
}

#[derive(Deserialize)]
struct AuthRequest {
    pin: String,
}

#[derive(Serialize)]
struct ErrorResponse {
    code: &'static str,
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_secs: Option<u64>,
}

#[derive(Deserialize)]
struct CreateItemRequest {
    content: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default = "default_true")]
    is_secret: bool,
    #[serde(default)]
    burn_after_read: bool,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct FileQuery {
    #[serde(default)]
    download: Option<String>,
}

#[derive(Serialize)]
struct ItemsResponse {
    items: Vec<ClipItem>,
    server_time_ms: u64,
}

#[derive(Serialize)]
struct ItemCreatedResponse {
    item: ClipItem,
}

#[derive(Serialize)]
struct CopiedResponse {
    burned: bool,
}

/// GhostClip の全ルートを構築する。
pub fn create_router(state: Arc<AppState>) -> Router {
    let upload_route = Router::new()
        .route("/api/files", post(upload_file_handler))
        .layer(DefaultBodyLimit::max(MAX_FILE_BYTES + 2 * 1024 * 1024));

    Router::new()
        .route("/", get(index_handler))
        .route("/api/info", get(info_handler))
        .route("/api/auth", post(auth_handler))
        .route(
            "/api/items",
            get(list_items_handler)
                .post(create_item_handler)
                .delete(clear_items_handler),
        )
        .route("/api/items/{id}", axum::routing::delete(delete_item_handler))
        .route("/api/items/{id}/copied", post(copied_item_handler))
        .route("/api/files/{id}", get(get_file_handler))
        .route("/api/events", get(events_handler))
        .merge(upload_route)
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

async fn security_headers_middleware(req: Request<Body>, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    res
}

async fn index_handler() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn info_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Json<InfoResponse> {
    let ip = addr.ip();
    let local = is_local_ip(ip);
    let token = extract_session_cookie(&headers);
    let authenticated = state.is_authorized(ip, token.as_deref()).await;

    let (lan_url, local_url, pin, qr_svg) = if local {
        (
            Some(state.lan_url.clone()),
            Some(state.local_url.clone()),
            Some(state.pin.clone()),
            Some(state.qr_svg.clone()),
        )
    } else {
        (None, None, None, None)
    };

    Json(InfoResponse {
        authenticated,
        is_local: local,
        default_ttl_secs: state.default_ttl_secs,
        max_file_bytes: MAX_FILE_BYTES,
        lan_url,
        local_url,
        pin,
        qr_svg,
    })
}

async fn auth_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(payload): Json<AuthRequest>,
) -> Response {
    match state.verify_pin(addr.ip(), &payload.pin).await {
        AuthOutcome::Success { token } => {
            let cookie = format!(
                "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Secure"
            );
            let mut res = (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response();
            if let Ok(val) = HeaderValue::from_str(&cookie) {
                res.headers_mut().insert(SET_COOKIE, val);
            }
            res
        }
        AuthOutcome::InvalidPin => (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                code: "invalid_pin",
                error: "PIN が正しくありません。".to_string(),
                retry_after_secs: None,
            }),
        )
            .into_response(),
        AuthOutcome::RateLimited { retry_after_secs } => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse {
                code: "rate_limited",
                error: format!(
                    "認証試行回数の上限に達しました。{retry_after_secs} 秒後に再試行してください。"
                ),
                retry_after_secs: Some(retry_after_secs),
            }),
        )
            .into_response(),
    }
}

async fn list_items_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !authorize(&state, addr.ip(), &headers).await {
        return unauthorized_response();
    }
    let items = state.list_items().await;
    Json(ItemsResponse {
        items,
        server_time_ms: now_ms(),
    })
    .into_response()
}

async fn create_item_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<CreateItemRequest>,
) -> Response {
    let ip = addr.ip();
    if !authorize(&state, ip, &headers).await {
        return unauthorized_response();
    }

    let sender = if is_local_ip(ip) {
        "PC".to_string()
    } else {
        "LAN".to_string()
    };

    match state
        .add_item(
            payload.content,
            payload.label,
            payload.is_secret,
            payload.burn_after_read,
            sender,
            payload.ttl_secs,
        )
        .await
    {
        Ok(item) => (StatusCode::CREATED, Json(ItemCreatedResponse { item })).into_response(),
        Err(AddItemError::EmptyContent) => (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                code: "empty_content",
                error: "空のテキストは送信できません。".to_string(),
                retry_after_secs: None,
            }),
        )
            .into_response(),
        Err(AddItemError::TooLarge) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(ErrorResponse {
                code: "too_large",
                error: "テキストサイズの上限（64 KB）を超えています。".to_string(),
                retry_after_secs: None,
            }),
        )
            .into_response(),
    }
}

async fn upload_file_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let ip = addr.ip();
    if !authorize(&state, ip, &headers).await {
        return unauthorized_response();
    }

    let mut file_bytes: Option<Vec<u8>> = None;
    let mut file_name: Option<String> = None;
    let mut mime_type: Option<String> = None;
    let mut label: Option<String> = None;
    let mut is_secret = false;
    let mut burn_after_read = false;
    let mut ttl_secs: Option<u64> = None;

    loop {
        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        code: "file_missing",
                        error: "ファイルの読み取りに失敗しました。".to_string(),
                        retry_after_secs: None,
                    }),
                )
                    .into_response();
            }
        };

        let field_name = field.name().unwrap_or("").to_string();
        match field_name.as_str() {
            "file" => {
                file_name = field.file_name().map(|s| s.to_string());
                mime_type = field.content_type().map(|s| s.to_string());

                let mut buf = Vec::new();
                let mut f = field;
                while let Ok(Some(chunk)) = f.chunk().await {
                    if buf.len().saturating_add(chunk.len()) > MAX_FILE_BYTES {
                        return (
                            StatusCode::PAYLOAD_TOO_LARGE,
                            Json(ErrorResponse {
                                code: "file_too_large",
                                error: "ファイルサイズの上限（100 MB）を超えています。".to_string(),
                                retry_after_secs: None,
                            }),
                        )
                            .into_response();
                    }
                    buf.extend_from_slice(&chunk);
                }
                file_bytes = Some(buf);
            }
            "label" => {
                if let Ok(text) = field.text().await {
                    label = Some(text);
                }
            }
            "is_secret" => {
                if let Ok(text) = field.text().await {
                    is_secret = matches!(text.trim(), "true" | "1" | "on");
                }
            }
            "burn_after_read" => {
                if let Ok(text) = field.text().await {
                    burn_after_read = matches!(text.trim(), "true" | "1" | "on");
                }
            }
            "ttl_secs" => {
                if let Ok(text) = field.text().await {
                    ttl_secs = text.trim().parse::<u64>().ok();
                }
            }
            _ => {}
        }
    }

    let Some(data) = file_bytes else {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                code: "file_missing",
                error: "ファイルが選択されていません。".to_string(),
                retry_after_secs: None,
            }),
        )
            .into_response();
    };

    let raw_name = file_name.unwrap_or_else(|| "file.bin".to_string());
    let resolved_mime = resolve_mime_type(mime_type.as_deref(), &raw_name);
    let sender = if is_local_ip(ip) {
        "PC".to_string()
    } else {
        "LAN".to_string()
    };

    match state
        .add_file_item(
            data,
            raw_name,
            resolved_mime,
            label,
            is_secret,
            burn_after_read,
            sender,
            ttl_secs,
        )
        .await
    {
        Ok(item) => (StatusCode::CREATED, Json(ItemCreatedResponse { item })).into_response(),
        Err(AddItemError::EmptyContent) => (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                code: "file_missing",
                error: "空のファイルは送信できません。".to_string(),
                retry_after_secs: None,
            }),
        )
            .into_response(),
        Err(AddItemError::TooLarge) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(ErrorResponse {
                code: "file_too_large",
                error: "ファイルサイズの上限（100 MB）を超えています。".to_string(),
                retry_after_secs: None,
            }),
        )
            .into_response(),
    }
}

async fn get_file_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<FileQuery>,
) -> Response {
    if !authorize(&state, addr.ip(), &headers).await {
        return unauthorized_response();
    }

    let is_download = matches!(query.download.as_deref(), Some("1") | Some("true"));
    let Some((stored, _burned)) = state.get_file(&id, is_download).await else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let total_len = stored.data.len();
    let safe_inline = !is_download && is_safe_inline_mime(&stored.mime_type);
    let response_mime = if safe_inline {
        stored.mime_type.as_str()
    } else if is_download {
        stored.mime_type.as_str()
    } else {
        // XSS 防止（SVG / HTML 等）のため安全なメディア以外は octet-stream 強制
        "application/octet-stream"
    };

    let disposition_kind = if safe_inline { "inline" } else { "attachment" };
    let disposition = build_content_disposition(disposition_kind, &stored.file_name);

    // 動画シーク等のための Range ヘッダ処理（単一バイトレンジ対応）
    if !is_download {
        if let Some(range_val) = headers.get(RANGE).and_then(|v| v.to_str().ok()) {
            match parse_single_range(range_val, total_len) {
                Some((start, end)) => {
                    let slice = stored.data[start..=end].to_vec();
                    let slice_len = slice.len();
                    let mut res = Response::new(Body::from(slice));
                    *res.status_mut() = StatusCode::PARTIAL_CONTENT;
                    let res_headers = res.headers_mut();
                    if let Ok(ct) = HeaderValue::from_str(response_mime) {
                        res_headers.insert(CONTENT_TYPE, ct);
                    }
                    res_headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                    if let Ok(cr) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total_len}")) {
                        res_headers.insert(CONTENT_RANGE, cr);
                    }
                    if let Ok(cl) = HeaderValue::from_str(&slice_len.to_string()) {
                        res_headers.insert(CONTENT_LENGTH, cl);
                    }
                    if let Ok(cd) = HeaderValue::from_str(&disposition) {
                        res_headers.insert(CONTENT_DISPOSITION, cd);
                    }
                    return res;
                }
                None => {
                    let mut res = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                    if let Ok(cr) = HeaderValue::from_str(&format!("bytes */{total_len}")) {
                        res.headers_mut().insert(CONTENT_RANGE, cr);
                    }
                    return res;
                }
            }
        }
    }

    let body_bytes = (*stored.data).clone();
    let mut res = Response::new(Body::from(body_bytes));
    *res.status_mut() = StatusCode::OK;
    let res_headers = res.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(response_mime) {
        res_headers.insert(CONTENT_TYPE, ct);
    }
    res_headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(cl) = HeaderValue::from_str(&total_len.to_string()) {
        res_headers.insert(CONTENT_LENGTH, cl);
    }
    if let Ok(cd) = HeaderValue::from_str(&disposition) {
        res_headers.insert(CONTENT_DISPOSITION, cd);
    }
    res
}

async fn copied_item_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorize(&state, addr.ip(), &headers).await {
        return unauthorized_response();
    }

    match state.mark_copied(&id).await {
        CopiedOutcome::NotFound => StatusCode::NOT_FOUND.into_response(),
        CopiedOutcome::Kept => Json(CopiedResponse { burned: false }).into_response(),
        CopiedOutcome::Burned => Json(CopiedResponse { burned: true }).into_response(),
    }
}

async fn delete_item_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorize(&state, addr.ip(), &headers).await {
        return unauthorized_response();
    }

    if state.remove_item(&id).await {
        (StatusCode::OK, Json(serde_json::json!({ "deleted": true }))).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn clear_items_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !authorize(&state, addr.ip(), &headers).await {
        return unauthorized_response();
    }

    state.clear_all().await;
    (StatusCode::OK, Json(serde_json::json!({ "cleared": true }))).into_response()
}

async fn events_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !authorize(&state, addr.ip(), &headers).await {
        return unauthorized_response();
    }

    let rx = state.subscribe();
    let snapshot = SseEvent::Snapshot {
        items: state.list_items().await,
        server_time_ms: now_ms(),
    };
    let initial = stream::once(async move { sse_event_from(&snapshot) });

    let state_for_lag = Arc::clone(&state);
    let updates = BroadcastStream::new(rx).then(move |item| {
        let state_ref = Arc::clone(&state_for_lag);
        async move {
            match item {
                Ok(ev) => sse_event_from(&ev),
                Err(BroadcastStreamRecvError::Lagged(_)) => {
                    let snap = SseEvent::Snapshot {
                        items: state_ref.list_items().await,
                        server_time_ms: now_ms(),
                    };
                    sse_event_from(&snap)
                }
            }
        }
    });

    let stream: std::pin::Pin<Box<dyn Stream<Item = Result<Event, Infallible>> + Send>> =
        Box::pin(initial.chain(updates));

    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping"))
        .into_response()
}

fn sse_event_from(ev: &SseEvent) -> Result<Event, Infallible> {
    let data = serde_json::to_string(ev).unwrap_or_else(|_| "{}".to_string());
    Ok(Event::default().data(data))
}

async fn authorize(state: &AppState, ip: IpAddr, headers: &HeaderMap) -> bool {
    let token = extract_session_cookie(headers);
    state.is_authorized(ip, token.as_deref()).await
}

fn unauthorized_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(ErrorResponse {
            code: "unauthorized",
            error: "認証が必要です。PIN を入力してください。".to_string(),
            retry_after_secs: None,
        }),
    )
        .into_response()
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for raw in headers.get_all(COOKIE).iter() {
        if let Ok(text) = raw.to_str() {
            for part in text.split(';') {
                let kv = part.trim();
                if let Some((name, value)) = kv.split_once('=') {
                    if name.trim() == SESSION_COOKIE_NAME {
                        let val = value.trim();
                        if !val.is_empty() {
                            return Some(val.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn resolve_mime_type(provided: Option<&str>, file_name: &str) -> String {
    if let Some(ct) = provided {
        let base = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        if !base.is_empty() && base != "application/octet-stream" {
            return base;
        }
    }

    let ext = file_name
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "pdf" => "application/pdf",
        "txt" | "log" | "md" => "text/plain",
        "json" => "application/json",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
    .to_string()
}

fn is_safe_inline_mime(mime: &str) -> bool {
    matches!(
        mime,
        "image/png"
            | "image/jpeg"
            | "image/gif"
            | "image/webp"
            | "video/mp4"
            | "video/webm"
            | "video/quicktime"
            | "audio/mpeg"
            | "audio/wav"
            | "audio/ogg"
    )
}

fn build_content_disposition(kind: &str, file_name: &str) -> String {
    let ascii_fallback: String = file_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let fallback = if ascii_fallback.is_empty() {
        "file.bin".to_string()
    } else {
        ascii_fallback
    };

    let mut encoded = String::new();
    for b in file_name.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            encoded.push(*b as char);
        } else {
            encoded.push_str(&format!("%{:02X}", b));
        }
    }

    format!("{kind}; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

fn parse_single_range(range_header: &str, total_len: usize) -> Option<(usize, usize)> {
    if total_len == 0 {
        return None;
    }
    let spec = range_header.strip_prefix("bytes=")?.trim();
    if spec.contains(',') {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    if start_s.is_empty() {
        // bytes=-<suffix>
        let suffix: usize = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix);
        return Some((start, total_len - 1));
    }

    let start: usize = start_s.parse().ok()?;
    if start >= total_len {
        return None;
    }
    let end = if end_s.is_empty() {
        total_len - 1
    } else {
        let parsed: usize = end_s.parse().ok()?;
        parsed.min(total_len - 1)
    };
    if start > end {
        return None;
    }
    Some((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use serde_json::Value;
    use std::net::{Ipv4Addr, SocketAddr};
    use tower::ServiceExt;

    fn make_state() -> Arc<AppState> {
        Arc::new(AppState::new(
            "654321".to_string(),
            "https://192.168.1.10:7443".to_string(),
            "https://127.0.0.1:7443".to_string(),
            "<svg></svg>".to_string(),
            300,
        ))
    }

    fn with_ip(mut req: Request<Body>, ip: Ipv4Addr) -> Request<Body> {
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((ip, 40000))));
        req
    }

    async fn json_body(res: Response) -> Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn lan_requires_pin_while_localhost_is_auto_authorized() {
        let state = make_state();
        let app = create_router(Arc::clone(&state));
        let lan_ip = Ipv4Addr::new(192, 168, 1, 88);
        let local_ip = Ipv4Addr::LOCALHOST;

        // LAN からの /api/info は pin を返さず authenticated: false
        let req = with_ip(
            Request::builder().uri("/api/info").body(Body::empty()).unwrap(),
            lan_ip,
        );
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        let info = json_body(res).await;
        assert_eq!(info["authenticated"], false);
        assert_eq!(info["is_local"], false);
        assert!(info.get("pin").is_none());

        // 未認証 LAN からの /api/items は 401
        let req = with_ip(
            Request::builder().uri("/api/items").body(Body::empty()).unwrap(),
            lan_ip,
        );
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // PIN 認証で Cookie を取得
        let req = with_ip(
            Request::builder()
                .method("POST")
                .uri("/api/auth")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"pin":"654321"}"#))
                .unwrap(),
            lan_ip,
        );
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let set_cookie = res
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        // Cookie 付きなら LAN からアイテム作成でき sender = "LAN"
        let req = with_ip(
            Request::builder()
                .method("POST")
                .uri("/api/items")
                .header("content-type", "application/json")
                .header(COOKIE, &cookie_pair)
                .body(Body::from(
                    r#"{"content":"quest-msg","is_secret":false,"burn_after_read":true}"#,
                ))
                .unwrap(),
            lan_ip,
        );
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let created = json_body(res).await;
        let item_id = created["item"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["item"]["sender"], "LAN");

        // localhost からは PIN なしで /api/info に pin が含まれ、/copied で burn できる
        let req = with_ip(
            Request::builder().uri("/api/info").body(Body::empty()).unwrap(),
            local_ip,
        );
        let res = app.clone().oneshot(req).await.unwrap();
        let local_info = json_body(res).await;
        assert_eq!(local_info["authenticated"], true);
        assert_eq!(local_info["is_local"], true);
        assert_eq!(local_info["pin"], "654321");

        let req = with_ip(
            Request::builder()
                .method("POST")
                .uri(format!("/api/items/{item_id}/copied"))
                .body(Body::empty())
                .unwrap(),
            local_ip,
        );
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let copied = json_body(res).await;
        assert_eq!(copied["burned"], true);

        // Burn 後は消えていること
        let req = with_ip(
            Request::builder().uri("/api/items").body(Body::empty()).unwrap(),
            local_ip,
        );
        let res = app.oneshot(req).await.unwrap();
        let list = json_body(res).await;
        assert_eq!(list["items"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn file_upload_range_preview_svg_safety_and_burn_download() {
        let state = make_state();
        let app = create_router(Arc::clone(&state));
        let local_ip = Ipv4Addr::LOCALHOST;

        // multipart で MP4 動画をアップロード（burn_after_read = true）
        let boundary = "----GhostClipTestBoundary";
        let mp4_bytes: Vec<u8> = b"0123456789ABCDEF".to_vec();
        let mut body = Vec::new();
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"burn_after_read\"\r\n\r\ntrue\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"clip.mp4\"\r\nContent-Type: video/mp4\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(&mp4_bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let req = with_ip(
            Request::builder()
                .method("POST")
                .uri("/api/files")
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(body))
                .unwrap(),
            local_ip,
        );
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let created = json_body(res).await;
        let file_id = created["item"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["item"]["kind"], "file");
        assert_eq!(created["item"]["file_name"], "clip.mp4");
        assert_eq!(created["item"]["file_size"], 16);

        // Range プレビュー（206 Partial Content、Burn されない）
        let req = with_ip(
            Request::builder()
                .uri(format!("/api/files/{file_id}"))
                .header(RANGE, "bytes=4-9")
                .body(Body::empty())
                .unwrap(),
            local_ip,
        );
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(res.headers().get(CONTENT_RANGE).unwrap(), "bytes 4-9/16");
        let part = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&part[..], b"456789");

        // ?download=1 で全バイト取得かつ Burn 削除される
        let req = with_ip(
            Request::builder()
                .uri(format!("/api/files/{file_id}?download=1"))
                .body(Body::empty())
                .unwrap(),
            local_ip,
        );
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(
            res.headers()
                .get(CONTENT_DISPOSITION)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("attachment;")
        );
        let full = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&full[..], &mp4_bytes[..]);

        // Burn 後は 404
        let req = with_ip(
            Request::builder()
                .uri(format!("/api/files/{file_id}"))
                .body(Body::empty())
                .unwrap(),
            local_ip,
        );
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // SVG は inline プレビューされず強制 attachment + octet-stream になる
        let svg_item = state
            .add_file_item(
                b"<svg><script>alert(1)</script></svg>".to_vec(),
                "icon.svg".to_string(),
                "image/svg+xml".to_string(),
                None,
                false,
                false,
                "PC".to_string(),
                None,
            )
            .await
            .unwrap();
        let req = with_ip(
            Request::builder()
                .uri(format!("/api/files/{}", svg_item.id))
                .body(Body::empty())
                .unwrap(),
            local_ip,
        );
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers().get(CONTENT_TYPE).unwrap(),
            "application/octet-stream"
        );
        assert!(
            res.headers()
                .get(CONTENT_DISPOSITION)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("attachment;")
        );
    }
}
