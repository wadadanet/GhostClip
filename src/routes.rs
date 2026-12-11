use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, Path, State};
use axum::http::header::{CACHE_CONTROL, COOKIE, REFERRER_POLICY, SET_COOKIE, X_CONTENT_TYPE_OPTIONS};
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
    AddItemError, AppState, AuthOutcome, ClipItem, CopiedOutcome, SseEvent, is_local_ip, now_ms,
};

const SESSION_COOKIE_NAME: &str = "ghostclip_session";
const INDEX_HTML: &str = include_str!("ui/index.html");

#[derive(Serialize)]
struct InfoResponse {
    authenticated: bool,
    is_local: bool,
    default_ttl_secs: u64,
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
    Router::new()
        .route("/", get(index_handler))
        .route("/api/info", get(info_handler))
        .route("/api/auth", post(auth_handler))
        .route("/api/items", get(list_items_handler).post(create_item_handler).delete(clear_items_handler))
        .route("/api/items/{id}", axum::routing::delete(delete_item_handler))
        .route("/api/items/{id}/copied", post(copied_item_handler))
        .route("/api/events", get(events_handler))
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

async fn security_headers_middleware(req: Request<axum::body::Body>, next: Next) -> Response {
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use serde_json::Value;
    use std::net::{Ipv4Addr, SocketAddr};
    use tower::ServiceExt;

    fn make_state() -> Arc<AppState> {
        Arc::new(AppState::new(
            "654321".to_string(),
            "https://192.168.1.10:8443".to_string(),
            "https://127.0.0.1:8443".to_string(),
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
}
