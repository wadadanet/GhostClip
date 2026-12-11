use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::RngExt;
use serde::Serialize;
use tokio::sync::{RwLock, broadcast};
use uuid::Uuid;

pub const MAX_ITEM_BYTES: usize = 64 * 1024;
pub const MAX_FILE_BYTES: usize = 100 * 1024 * 1024;
pub const MAX_TOTAL_FILE_BYTES: usize = 250 * 1024 * 1024;
pub const MAX_ITEMS: usize = 100;
pub const MAX_AUTH_FAILURES: u32 = 5;
pub const AUTH_LOCKOUT_SECS: u64 = 30;
pub const MIN_TTL_SECS: u64 = 10;
pub const MAX_TTL_SECS: u64 = 86_400;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Text,
    File,
}

/// メモリ上に保持されるクリップボードアイテム（SSE / 一覧用の軽量メタデータ）。
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ClipItem {
    pub id: String,
    pub kind: ItemKind,
    pub content: String,
    pub label: Option<String>,
    pub is_secret: bool,
    pub burn_after_read: bool,
    pub sender: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub ttl_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_size: Option<usize>,
}

/// メモリ上に保持されるファイルバイナリ本体（Zero Persistence）。
#[derive(Debug, Clone)]
pub struct StoredFile {
    pub data: Arc<Vec<u8>>,
    pub file_name: String,
    pub mime_type: String,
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
    max_total_file_bytes: usize,
    items: RwLock<Vec<ClipItem>>,
    /// ファイル本体マップ（ロック順序は常に `items` -> `files`）
    files: RwLock<HashMap<String, StoredFile>>,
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
            max_total_file_bytes: MAX_TOTAL_FILE_BYTES,
            items: RwLock::new(Vec::new()),
            files: RwLock::new(HashMap::new()),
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

    /// 新しいテキストアイテムを先頭に追加し、SSE で通知する。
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

        let clean_label = sanitize_label(label);
        let effective_ttl = clamp_ttl(ttl_secs.unwrap_or(self.default_ttl_secs));
        let created_at_ms = now_ms();
        let expires_at_ms = created_at_ms.saturating_add(effective_ttl.saturating_mul(1000));

        let item = ClipItem {
            id: Uuid::new_v4().to_string(),
            kind: ItemKind::Text,
            content,
            label: clean_label,
            is_secret,
            burn_after_read,
            sender,
            created_at_ms,
            expires_at_ms,
            ttl_secs: effective_ttl,
            file_name: None,
            mime_type: None,
            file_size: None,
        };

        let mut evicted_ids = Vec::new();
        {
            let mut items = self.items.write().await;
            let mut files = self.files.write().await;
            items.insert(0, item.clone());
            while items.len() > MAX_ITEMS {
                if let Some(removed) = items.pop() {
                    files.remove(&removed.id);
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

    /// 新しいファイルアイテムをメモリ上へ追加し、SSE で通知する。
    /// 全体 RAM 上限を超える場合は最古のファイルアイテムを自動で押し出す。
    #[allow(clippy::too_many_arguments)]
    pub async fn add_file_item(
        &self,
        data: Vec<u8>,
        file_name: String,
        mime_type: String,
        label: Option<String>,
        is_secret: bool,
        burn_after_read: bool,
        sender: String,
        ttl_secs: Option<u64>,
    ) -> Result<ClipItem, AddItemError> {
        if data.is_empty() {
            return Err(AddItemError::EmptyContent);
        }
        if data.len() > MAX_FILE_BYTES || data.len() > self.max_total_file_bytes {
            return Err(AddItemError::TooLarge);
        }

        let clean_name = sanitize_file_name(&file_name);
        let clean_label = sanitize_label(label);
        let file_size = data.len();
        let effective_ttl = clamp_ttl(ttl_secs.unwrap_or(self.default_ttl_secs));
        let created_at_ms = now_ms();
        let expires_at_ms = created_at_ms.saturating_add(effective_ttl.saturating_mul(1000));
        let id = Uuid::new_v4().to_string();

        let item = ClipItem {
            id: id.clone(),
            kind: ItemKind::File,
            content: String::new(),
            label: clean_label,
            is_secret,
            burn_after_read,
            sender,
            created_at_ms,
            expires_at_ms,
            ttl_secs: effective_ttl,
            file_name: Some(clean_name.clone()),
            mime_type: Some(mime_type.clone()),
            file_size: Some(file_size),
        };

        let stored = StoredFile {
            data: Arc::new(data),
            file_name: clean_name,
            mime_type,
        };

        let mut evicted_ids = Vec::new();
        {
            let mut items = self.items.write().await;
            let mut files = self.files.write().await;

            // 合計 RAM 上限を超えないよう最古のファイルから押し出す
            let mut current_total: usize = files.values().map(|f| f.data.len()).sum();
            while current_total.saturating_add(file_size) > self.max_total_file_bytes {
                if let Some(pos) = items.iter().rposition(|i| i.kind == ItemKind::File) {
                    let removed = items.remove(pos);
                    if let Some(removed_file) = files.remove(&removed.id) {
                        current_total = current_total.saturating_sub(removed_file.data.len());
                    }
                    evicted_ids.push(removed.id);
                } else {
                    break;
                }
            }

            files.insert(id, stored);
            items.insert(0, item.clone());

            while items.len() > MAX_ITEMS {
                if let Some(removed) = items.pop() {
                    files.remove(&removed.id);
                    evicted_ids.push(removed.id);
                }
            }
        }

        let _ = self.tx.send(SseEvent::ItemAdded { item: item.clone() });
        for evicted in evicted_ids {
            let _ = self.tx.send(SseEvent::ItemRemoved {
                id: evicted,
                reason: "expired".to_string(),
            });
        }

        Ok(item)
    }

    /// 指定 ID のファイルを取得する。
    /// `consume_if_burn == true`（ダウンロード時）かつ `burn_after_read == true` の場合は
    /// 取得と同時にメモリから削除し SSE `burned` を配信する。
    pub async fn get_file(&self, id: &str, consume_if_burn: bool) -> Option<(StoredFile, bool)> {
        let now = now_ms();
        let (result, expired_removed, burned_id) = {
            let mut items = self.items.write().await;
            let mut files = self.files.write().await;

            let pos = items.iter().position(|item| item.id == id)?;
            if items[pos].expires_at_ms <= now {
                let removed = items.remove(pos);
                files.remove(&removed.id);
                (None, Some(removed.id), None)
            } else if consume_if_burn && items[pos].burn_after_read {
                let removed = items.remove(pos);
                let file = files.remove(&removed.id)?;
                (Some((file, true)), None, Some(removed.id))
            } else {
                let file = files.get(id)?.clone();
                (Some((file, false)), None, None)
            }
        };

        if let Some(exp_id) = expired_removed {
            let _ = self.tx.send(SseEvent::ItemRemoved {
                id: exp_id,
                reason: "expired".to_string(),
            });
        }
        if let Some(b_id) = burned_id {
            let _ = self.tx.send(SseEvent::ItemRemoved {
                id: b_id,
                reason: "burned".to_string(),
            });
        }

        result
    }

    /// 指定 ID のアイテムを削除する。存在した場合は `true` を返す。
    pub async fn remove_item(&self, id: &str) -> bool {
        let removed = {
            let mut items = self.items.write().await;
            let mut files = self.files.write().await;
            if let Some(pos) = items.iter().position(|item| item.id == id) {
                items.remove(pos);
                files.remove(id);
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
            let mut files = self.files.write().await;
            if let Some(pos) = items.iter().position(|item| item.id == id) {
                if items[pos].expires_at_ms <= now {
                    items.remove(pos);
                    files.remove(id);
                    return CopiedOutcome::NotFound;
                }
                if items[pos].burn_after_read {
                    items.remove(pos);
                    files.remove(id);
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

    /// すべてのアイテムおよびファイルバイナリを即時消去する。
    pub async fn clear_all(&self) {
        {
            let mut items = self.items.write().await;
            let mut files = self.files.write().await;
            items.clear();
            files.clear();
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
            let mut files = self.files.write().await;
            let mut idx = 0;
            while idx < items.len() {
                if items[idx].expires_at_ms <= now {
                    let removed = items.remove(idx);
                    files.remove(&removed.id);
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

fn sanitize_label(label: Option<String>) -> Option<String> {
    label
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(80).collect::<String>())
}

pub fn sanitize_file_name(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '"' | '<' | '>' | '|' | ':' | '*' | '?'))
        .take(120)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "file.bin".to_string()
    } else {
        cleaned
    }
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
            "https://192.168.1.10:7443".to_string(),
            "https://127.0.0.1:7443".to_string(),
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

    #[test]
    fn file_name_sanitization_strips_paths_and_controls() {
        assert_eq!(sanitize_file_name("../../evil/photo.png"), "photo.png");
        assert_eq!(sanitize_file_name(r"C:\Users\me\clip.mp4"), "clip.mp4");
        assert_eq!(sanitize_file_name("   "), "file.bin");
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
    async fn file_storage_eviction_and_burn_on_download() {
        let mut state = test_state();
        state.max_total_file_bytes = 10;

        let first = state
            .add_file_item(
                vec![1, 2, 3, 4, 5, 6],
                "first.png".to_string(),
                "image/png".to_string(),
                None,
                false,
                false,
                "PC".to_string(),
                None,
            )
            .await
            .expect("1件目追加成功");

        // 合計 12 > 10 のため first が押し出される
        let second = state
            .add_file_item(
                vec![7, 8, 9, 10, 11, 12],
                "second.mp4".to_string(),
                "video/mp4".to_string(),
                Some("clip".to_string()),
                false,
                true,
                "LAN".to_string(),
                None,
            )
            .await
            .expect("2件目追加成功");

        assert!(state.get_file(&first.id, false).await.is_none());

        // プレビュー取得（consume_if_burn = false）では消えない
        let (preview, burned) = state.get_file(&second.id, false).await.expect("プレビュー取得可");
        assert!(!burned);
        assert_eq!(preview.data.as_slice(), &[7, 8, 9, 10, 11, 12]);

        // ダウンロード取得（consume_if_burn = true）で Burn 削除される
        let (dl, burned) = state.get_file(&second.id, true).await.expect("ダウンロード取得可");
        assert!(burned);
        assert_eq!(dl.file_name, "second.mp4");
        assert!(state.get_file(&second.id, false).await.is_none());
        assert!(state.list_items().await.is_empty());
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
