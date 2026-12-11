use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::RngExt;
use serde::Serialize;
use tokio::sync::{RwLock, broadcast};
use uuid::Uuid;

pub const MAX_ITEM_BYTES: usize = 64 * 1024;
pub const MAX_ITEMS: usize = 100;
pub const MAX_AUTH_FAILURES: u32 = 5;
pub const AUTH_LOCKOUT_SECS: u64 = 30;
pub const MIN_TTL_SECS: u64 = 10;
pub const MAX_TTL_SECS: u64 = 86_400;

/// メモリ上に保持されるクリップボードアイテム。
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ClipItem {
    pub id: String,
    pub content: String,
    pub label: Option<String>,
    pub is_secret: bool,
    pub burn_after_read: bool,
    pub sender: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub ttl_secs: u64,
}

/// SSE でクライアントへ配信するイベント。
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SseEvent {
    Snapshot {
        items: Vec<ClipItem>,
        server_time_ms: u64,
    },
    ItemAdded {
        item: ClipItem,
    },
    ItemRemoved {
        id: String,
        reason: String,
    },
    Cleared,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AddItemError {
    EmptyContent,
    TooLarge,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthOutcome {
    Success { token: String },
    InvalidPin,
    RateLimited { retry_after_secs: u64 },
}

#[derive(Debug, PartialEq, Eq)]
pub enum CopiedOutcome {
    NotFound,
    Kept,
    Burned,
}

pub struct AppState {
    pub pin: String,
    pub lan_url: String,
    pub local_url: String,
    pub qr_svg: String,
    pub default_ttl_secs: u64,
    items: RwLock<Vec<ClipItem>>,
    sessions: RwLock<HashSet<String>>,
    /// IP ごとの (連続失敗回数, 最終失敗/ロック基準時刻)
    auth_failures: RwLock<HashMap<IpAddr, (u32, Instant)>>,
    tx: broadcast::Sender<SseEvent>,
}

impl AppState {
    pub fn new(
        pin: String,
        lan_url: String,
        local_url: String,
        qr_svg: String,
        default_ttl_secs: u64,
    ) -> Self {
        let (tx, _) = broadcast::channel(128);
        Self {
            pin,
            lan_url,
            local_url,
            qr_svg,
            default_ttl_secs: clamp_ttl(default_ttl_secs),
            items: RwLock::new(Vec::new()),
            sessions: RwLock::new(HashSet::new()),
            auth_failures: RwLock::new(HashMap::new()),
            tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SseEvent> {
        self.tx.subscribe()
    }

    /// 現在の未期限切れアイテム一覧（新しい順）を返す。
    pub async fn list_items(&self) -> Vec<ClipItem> {
        let now = now_ms();
        let items = self.items.read().await;
        items
            .iter()
            .filter(|item| item.expires_at_ms > now)
            .cloned()
            .collect()
    }

    /// 新しいアイテムを先頭に追加し、SSE で通知する。
    pub async fn add_item(
        &self,
        content: String,
        label: Option<String>,
        is_secret: bool,
        burn_after_read: bool,
        sender: String,
        ttl_secs: Option<u64>,
    ) -> Result<ClipItem, AddItemError> {
        if content.trim().is_empty() {
            return Err(AddItemError::EmptyContent);
        }
        if content.len() > MAX_ITEM_BYTES {
            return Err(AddItemError::TooLarge);
        }

        let clean_label = label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(80).collect::<String>());

        let effective_ttl = clamp_ttl(ttl_secs.unwrap_or(self.default_ttl_secs));
        let created_at_ms = now_ms();
        let expires_at_ms = created_at_ms.saturating_add(effective_ttl.saturating_mul(1000));

        let item = ClipItem {
            id: Uuid::new_v4().to_string(),
            content,
            label: clean_label,
            is_secret,
            burn_after_read,
            sender,
            created_at_ms,
            expires_at_ms,
            ttl_secs: effective_ttl,
        };

        let mut evicted_ids = Vec::new();
        {
            let mut items = self.items.write().await;
            items.insert(0, item.clone());
            while items.len() > MAX_ITEMS {
                if let Some(removed) = items.pop() {
                    evicted_ids.push(removed.id);
                }
            }
        }

        let _ = self.tx.send(SseEvent::ItemAdded { item: item.clone() });
        for id in evicted_ids {
            let _ = self.tx.send(SseEvent::ItemRemoved {
                id,
                reason: "expired".to_string(),
            });
        }

        Ok(item)
    }

    /// 指定 ID のアイテムを削除する。存在した場合は `true` を返す。
    pub async fn remove_item(&self, id: &str) -> bool {
        let removed = {
            let mut items = self.items.write().await;
            if let Some(pos) = items.iter().position(|item| item.id == id) {
                items.remove(pos);
                true
            } else {
                false
            }
        };

        if removed {
            let _ = self.tx.send(SseEvent::ItemRemoved {
                id: id.to_string(),
                reason: "manual".to_string(),
            });
        }

        removed
    }

    /// コピー完了通知を処理し、`burn_after_read` が有効なら即座に削除する。
    pub async fn mark_copied(&self, id: &str) -> CopiedOutcome {
        let now = now_ms();
        let outcome = {
            let mut items = self.items.write().await;
            if let Some(pos) = items.iter().position(|item| item.id == id) {
                if items[pos].expires_at_ms <= now {
                    items.remove(pos);
                    return CopiedOutcome::NotFound;
                }
                if items[pos].burn_after_read {
                    items.remove(pos);
                    CopiedOutcome::Burned
                } else {
                    CopiedOutcome::Kept
                }
            } else {
                CopiedOutcome::NotFound
            }
        };

        if outcome == CopiedOutcome::Burned {
            let _ = self.tx.send(SseEvent::ItemRemoved {
                id: id.to_string(),
                reason: "burned".to_string(),
            });
        }

        outcome
    }

    /// すべてのアイテムを即時消去する。
    pub async fn clear_all(&self) {
        {
            let mut items = self.items.write().await;
            items.clear();
        }
        let _ = self.tx.send(SseEvent::Cleared);
    }

    /// TTL 期限切れアイテムを掃除し、削除された件数を返す。
    pub async fn purge_expired(&self) -> usize {
        self.purge_expired_at(now_ms()).await
    }

    pub async fn purge_expired_at(&self, now: u64) -> usize {
        let mut expired_ids = Vec::new();
        {
            let mut items = self.items.write().await;
            let mut idx = 0;
            while idx < items.len() {
                if items[idx].expires_at_ms <= now {
                    let removed = items.remove(idx);
                    expired_ids.push(removed.id);
                } else {
                    idx += 1;
                }
            }
        }

        let count = expired_ids.len();
        for id in expired_ids {
            let _ = self.tx.send(SseEvent::ItemRemoved {
                id,
                reason: "expired".to_string(),
            });
        }
        count
    }

    /// PIN を検証し、成功時にはセッション トークンを発行する。
    /// 同一 IP からの連続失敗にはレート制限を適用する。
    pub async fn verify_pin(&self, ip: IpAddr, candidate: &str) -> AuthOutcome {
        self.verify_pin_at(ip, candidate, Instant::now()).await
    }

    async fn verify_pin_at(&self, ip: IpAddr, candidate: &str, now: Instant) -> AuthOutcome {
        let canonical_ip = ip.to_canonical();
        let lockout_duration = Duration::from_secs(AUTH_LOCKOUT_SECS);

        {
            let mut failures = self.auth_failures.write().await;
            if let Some(&(count, last_at)) = failures.get(&canonical_ip) {
                if count >= MAX_AUTH_FAILURES {
                    let elapsed = now.saturating_duration_since(last_at);
                    if elapsed < lockout_duration {
                        let remaining = lockout_duration.saturating_sub(elapsed).as_secs().max(1);
                        return AuthOutcome::RateLimited {
                            retry_after_secs: remaining,
                        };
                    }
                    // ロック期間経過後はカウントをリセットする
                    failures.remove(&canonical_ip);
                }
            }
        }

        let trimmed = candidate.trim();
        if constant_time_eq(trimmed.as_bytes(), self.pin.as_bytes()) {
            {
                let mut failures = self.auth_failures.write().await;
                failures.remove(&canonical_ip);
            }
            let token = Uuid::new_v4().to_string();
            {
                let mut sessions = self.sessions.write().await;
                sessions.insert(token.clone());
            }
            return AuthOutcome::Success { token };
        }

        let mut failures = self.auth_failures.write().await;
        let entry = failures.entry(canonical_ip).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now;

        if entry.0 >= MAX_AUTH_FAILURES {
            AuthOutcome::RateLimited {
                retry_after_secs: AUTH_LOCKOUT_SECS,
            }
        } else {
            AuthOutcome::InvalidPin
        }
    }

    /// リクエスト元 IP またはセッショントークンから認可状態を判定する。
    /// `localhost` (loopback) からのアクセスは PIN 入力なしで自動許可する。
    pub async fn is_authorized(&self, ip: IpAddr, session_token: Option<&str>) -> bool {
        if is_local_ip(ip) {
            return true;
        }
        match session_token {
            Some(token) => {
                let sessions = self.sessions.read().await;
                sessions.contains(token)
            }
            None => false,
        }
    }
}

/// 指定桁数（4〜6 桁にクランプ）のランダムな数字 PIN を生成する。
pub fn generate_pin(length: usize) -> String {
    let len = length.clamp(4, 6);
    let mut rng = rand::rng();
    (0..len)
        .map(|_| char::from(b'0' + rng.random_range(0..10u8)))
        .collect()
}

pub fn is_local_ip(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn clamp_ttl(ttl_secs: u64) -> u64 {
    ttl_secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn test_state() -> AppState {
        AppState::new(
            "123456".to_string(),
            "https://192.168.1.10:8443".to_string(),
            "https://127.0.0.1:8443".to_string(),
            "<svg></svg>".to_string(),
            300,
        )
    }

    #[test]
    fn pin_generation_length_clamped() {
        assert_eq!(generate_pin(2).len(), 4);
        assert_eq!(generate_pin(4).len(), 4);
        assert_eq!(generate_pin(6).len(), 6);
        assert_eq!(generate_pin(9).len(), 6);
        assert!(generate_pin(6).chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn loopback_detection_handles_v4_v6_and_mapped() {
        assert!(is_local_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_local_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        assert!(is_local_ip(mapped));
        assert!(!is_local_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))));
    }

    #[tokio::test]
    async fn add_remove_and_burn_after_read() {
        let state = test_state();
        let mut rx = state.subscribe();

        let kept = state
            .add_item("hello".to_string(), Some("note".to_string()), false, false, "PC".to_string(), None)
            .await
            .expect("追加成功");
        let burn = state
            .add_item("secret-key".to_string(), None, true, true, "PC".to_string(), None)
            .await
            .expect("追加成功");

        assert_eq!(state.list_items().await.len(), 2);

        // 非 burn アイテムのコピーは削除されない
        assert_eq!(state.mark_copied(&kept.id).await, CopiedOutcome::Kept);
        assert_eq!(state.list_items().await.len(), 2);

        // burn_after_read アイテムのコピーは自動削除され SSE で burned が送られる
        assert_eq!(state.mark_copied(&burn.id).await, CopiedOutcome::Burned);
        assert_eq!(state.list_items().await.len(), 1);

        // 手動削除
        assert!(state.remove_item(&kept.id).await);
        assert!(!state.remove_item(&kept.id).await);
        assert!(state.list_items().await.is_empty());

        // イベント順序を確認
        assert!(matches!(rx.recv().await.unwrap(), SseEvent::ItemAdded { .. }));
        assert!(matches!(rx.recv().await.unwrap(), SseEvent::ItemAdded { .. }));
        match rx.recv().await.unwrap() {
            SseEvent::ItemRemoved { id, reason } => {
                assert_eq!(id, burn.id);
                assert_eq!(reason, "burned");
            }
            other => panic!("unexpected event: {:?}", other),
        }
        match rx.recv().await.unwrap() {
            SseEvent::ItemRemoved { id, reason } => {
                assert_eq!(id, kept.id);
                assert_eq!(reason, "manual");
            }
            other => panic!("unexpected event: {:?}", other),
        }
    }

    #[tokio::test]
    async fn ttl_purge_removes_expired_items() {
        let state = test_state();
        let item = state
            .add_item("ephemeral".to_string(), None, true, false, "PC".to_string(), Some(10))
            .await
            .expect("追加成功");

        assert_eq!(state.purge_expired_at(item.created_at_ms + 5_000).await, 0);
        assert_eq!(state.list_items().await.len(), 1);

        assert_eq!(state.purge_expired_at(item.expires_at_ms).await, 1);
        assert!(state.list_items().await.is_empty());
    }

    #[tokio::test]
    async fn pin_auth_and_rate_limiting() {
        let state = test_state();
        let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 55));
        let base = Instant::now();

        assert!(!state.is_authorized(lan_ip, None).await);
        assert!(state.is_authorized(IpAddr::V4(Ipv4Addr::LOCALHOST), None).await);

        for i in 0..4 {
            let res = state.verify_pin_at(lan_ip, "000000", base + Duration::from_secs(i)).await;
            assert_eq!(res, AuthOutcome::InvalidPin);
        }

        // 5 回目でロックされる
        let fifth = state.verify_pin_at(lan_ip, "000000", base + Duration::from_secs(4)).await;
        assert!(matches!(fifth, AuthOutcome::RateLimited { .. }));

        // ロック中は正しい PIN でも拒否される
        let during_lock = state.verify_pin_at(lan_ip, "123456", base + Duration::from_secs(10)).await;
        assert!(matches!(during_lock, AuthOutcome::RateLimited { .. }));

        // ロック期間経過後は正しい PIN で認証成功する
        let after_lock = state
            .verify_pin_at(lan_ip, "123456", base + Duration::from_secs(4 + AUTH_LOCKOUT_SECS))
            .await;
        match after_lock {
            AuthOutcome::Success { token } => {
                assert!(state.is_authorized(lan_ip, Some(&token)).await);
            }
            other => panic!("expected Success, got {:?}", other),
        }
    }
}
