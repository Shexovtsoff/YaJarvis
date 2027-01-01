//! Защищённый WebSocket-доступ для виртуальных колонок на порту панели (`wss://`).
//!
//! - Работает только поверх существующего TLS-слоя панели (`web/tls.rs`, `Extension<IsHttps>`):
//!   незашифрованные запросы отклоняются с `426 Upgrade Required`.
//! - Браузер подключается **без постоянного ключа в URL**: либо по cookie панели
//!   `jarvis_session_s`, либо через одноразовый `ticket` (60 с), который обменивается
//!   в теле `POST /api/virtual-speakers/ws-session` на `HttpOnly; SameSite=Strict; Secure`
//!   cookie `vs_session`.
//! - Новые устройства (Android, Windows, ESP32-S3) привязываются одноразовым кодом
//!   (QR-код или строка `yjvs://pair?...`), получают личный ключ (на диске хранится
//!   только SHA-256 хэш) и закрепляют SHA-256 отпечаток сертификата панели (`fp`).
//! - Отзыв (`revoke`, `rotate`, `revoke-all`) мгновенно разрывает открытый WebSocket
//!   кодом `4003 (revoked)` через `watch::Sender<bool>`.

use super::{App, bad, reply, tls};
use crate::settings::{rand_hex, write_atomic};
use axum::{
    Extension, Json,
    extract::{
        Path as AxumPath, State,
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;

pub const FILE_NAME: &str = "virtual-speakers.json";
pub const VS_COOKIE: &str = "vs_session";
pub const WS_PATH: &str = "/api/virtual-speakers/ws";
pub const CLOSE_REVOKED: u16 = 4003;
const PAIR_CODE_TTL: Duration = Duration::from_secs(120);
const TICKET_TTL: Duration = Duration::from_secs(60);
const VS_SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
const MAX_WS_MESSAGE: usize = 64 * 1024;
const MAX_NODES: usize = 32;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn sha256_bytes(raw: &str) -> [u8; 32] {
    Sha256::digest(raw.as_bytes()).into()
}

fn sha256_hex(raw: &str) -> String {
    hex::encode(sha256_bytes(raw))
}

fn ct_eq_hex(stored_hex: &str, presented_raw: &str) -> bool {
    let mut want = [0u8; 32];
    if hex::decode_to_slice(stored_hex, &mut want).is_err() {
        return false;
    }
    let got = sha256_bytes(presented_raw);
    want.iter().zip(got.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

fn token_hint(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    let skip = chars.len().saturating_sub(4);
    chars[skip..].iter().collect()
}

fn clean_name(raw: &str) -> String {
    let s: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(48)
        .collect();
    if s.is_empty() {
        "Виртуальная колонка".to_string()
    } else {
        s
    }
}

fn url_encode_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn origin_ok(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        // Не-браузерные клиенты (Android, Windows, ESP32-S3) обычно не шлют Origin.
        return true;
    };
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let host = host.trim();
    !host.is_empty() && origin.trim() == format!("https://{host}")
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let tok = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?
        .trim();
    (!tok.is_empty()).then_some(tok)
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(k, v)| (k == name).then_some(v.trim()))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeRecord {
    pub id: String,
    pub name: String,
    pub token_hash: String,
    pub token_hint: String,
    pub enabled: bool,
    pub allow_speaker: bool,
    pub allow_mic: bool,
    pub allow_media_in: bool,
    pub created_at: i64,
    #[serde(default)]
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Persisted {
    generation: u64,
    nodes: Vec<NodeRecord>,
}

struct PairCode {
    default_name: String,
    expires: Instant,
}

struct BrowserTicket {
    node_id: String,
    generation: u64,
    expires: Instant,
}

struct BrowserSession {
    node_id: String,
    generation: u64,
    expires: Instant,
}

struct Inner {
    persisted: Persisted,
    pair_codes: HashMap<[u8; 32], PairCode>,
    tickets: HashMap<[u8; 32], BrowserTicket>,
    sessions: HashMap<[u8; 32], BrowserSession>,
    peers: HashMap<String, watch::Sender<bool>>,
}

pub struct VirtualSpeakers {
    path: PathBuf,
    inner: RwLock<Inner>,
}

pub type SharedVs = Arc<VirtualSpeakers>;

impl VirtualSpeakers {
    pub fn open(data_dir: &Path) -> SharedVs {
        let path = data_dir.join(FILE_NAME);
        let persisted = fs::read(&path)
            .ok()
            .and_then(|raw| serde_json::from_slice::<Persisted>(&raw).ok())
            .unwrap_or_default();
        Arc::new(Self {
            path,
            inner: RwLock::new(Inner {
                persisted,
                pair_codes: HashMap::new(),
                tickets: HashMap::new(),
                sessions: HashMap::new(),
                peers: HashMap::new(),
            }),
        })
    }

    fn save_locked(&self, persisted: &Persisted) {
        let Ok(raw) = serde_json::to_vec_pretty(persisted) else {
            return;
        };
        if let Err(e) = write_atomic(&self.path, &raw, 0o600) {
            log::warn!("виртуальные колонки: не удалось сохранить {}: {e}", self.path.display());
        }
    }

    pub fn issue_pair_code(&self, default_name: &str) -> String {
        let code = rand_hex(16);
        let mut g = self.inner.write().unwrap();
        let now = Instant::now();
        g.pair_codes.retain(|_, p| p.expires > now);
        g.pair_codes.insert(
            sha256_bytes(&code),
            PairCode {
                default_name: clean_name(default_name),
                expires: now + PAIR_CODE_TTL,
            },
        );
        code
    }

    pub fn redeem_pair_code(&self, code: &str, name: &str) -> Result<(NodeRecord, String), &'static str> {
        let clean = code.trim();
        if clean.is_empty() {
            return Err("Не указан код привязки");
        }
        let mut g = self.inner.write().unwrap();
        let now = Instant::now();
        let Some(entry) = g.pair_codes.remove(&sha256_bytes(clean)) else {
            return Err("Код привязки недействителен или уже использован");
        };
        if entry.expires <= now {
            return Err("Срок действия кода привязки истёк");
        }
        if g.persisted.nodes.len() >= MAX_NODES {
            return Err("Достигнут лимит виртуальных колонок");
        }
        let final_name = if name.trim().is_empty() {
            entry.default_name
        } else {
            clean_name(name)
        };
        let token = rand_hex(32);
        let node = NodeRecord {
            id: format!("vs_{}", &rand_hex(6)),
            name: final_name,
            token_hash: sha256_hex(&token),
            token_hint: token_hint(&token),
            enabled: true,
            allow_speaker: true,
            allow_mic: true,
            allow_media_in: false,
            created_at: now_unix(),
            revoked_at: None,
        };
        g.persisted.nodes.push(node.clone());
        self.save_locked(&g.persisted);
        Ok((node, token))
    }

    pub fn issue_ticket(&self, node_id: &str) -> Result<String, &'static str> {
        let mut g = self.inner.write().unwrap();
        let exists = g.persisted.nodes.iter().any(|n| n.id == node_id && n.enabled);
        if !exists {
            return Err("Узел не найден или отозван");
        }
        let raw = rand_hex(32);
        let now = Instant::now();
        let generation = g.persisted.generation;
        g.tickets.retain(|_, t| t.expires > now);
        g.tickets.insert(
            sha256_bytes(&raw),
            BrowserTicket {
                node_id: node_id.to_string(),
                generation,
                expires: now + TICKET_TTL,
            },
        );
        Ok(raw)
    }

    pub fn exchange_ticket(&self, raw_ticket: &str) -> Result<(String, String), &'static str> {
        let clean = raw_ticket.trim();
        if clean.is_empty() {
            return Err("Пустой тикет");
        }
        let mut g = self.inner.write().unwrap();
        let now = Instant::now();
        let Some(ticket) = g.tickets.remove(&sha256_bytes(clean)) else {
            return Err("Тикет недействителен или уже использован");
        };
        if ticket.expires <= now || ticket.generation != g.persisted.generation {
            return Err("Тикет истёк или отозван");
        }
        let enabled = g
            .persisted
            .nodes
            .iter()
            .any(|n| n.id == ticket.node_id && n.enabled);
        if !enabled {
            return Err("Узел отозван");
        }
        let session_raw = rand_hex(32);
        let generation = g.persisted.generation;
        g.sessions.retain(|_, s| s.expires > now);
        g.sessions.insert(
            sha256_bytes(&session_raw),
            BrowserSession {
                node_id: ticket.node_id.clone(),
                generation,
                expires: now + VS_SESSION_TTL,
            },
        );
        Ok((ticket.node_id, session_raw))
    }

    pub fn auth_cookie(&self, raw_cookie: &str) -> Option<String> {
        let g = self.inner.read().unwrap();
        let now = Instant::now();
        let s = g.sessions.get(&sha256_bytes(raw_cookie))?;
        if s.expires <= now || s.generation != g.persisted.generation {
            return None;
        }
        g.persisted
            .nodes
            .iter()
            .any(|n| n.id == s.node_id && n.enabled)
            .then(|| s.node_id.clone())
    }

    pub fn auth_bearer(&self, raw_token: &str) -> Option<String> {
        let g = self.inner.read().unwrap();
        g.persisted
            .nodes
            .iter()
            .find(|n| n.enabled && ct_eq_hex(&n.token_hash, raw_token))
            .map(|n| n.id.clone())
    }

    pub fn revoke_node(&self, node_id: &str) -> Result<(), &'static str> {
        let mut g = self.inner.write().unwrap();
        let Some(node) = g.persisted.nodes.iter_mut().find(|n| n.id == node_id) else {
            return Err("Узел не найден");
        };
        node.enabled = false;
        node.revoked_at = Some(now_unix());
        g.tickets.retain(|_, t| t.node_id != node_id);
        g.sessions.retain(|_, s| s.node_id != node_id);
        if let Some(tx) = g.peers.remove(node_id) {
            let _ = tx.send(true);
        }
        self.save_locked(&g.persisted);
        Ok(())
    }

    pub fn rotate_node(&self, node_id: &str) -> Result<(String, String), &'static str> {
        let mut g = self.inner.write().unwrap();
        let Some(node) = g.persisted.nodes.iter_mut().find(|n| n.id == node_id) else {
            return Err("Узел не найден");
        };
        let next = rand_hex(32);
        let hint = token_hint(&next);
        node.token_hash = sha256_hex(&next);
        node.token_hint = hint.clone();
        node.enabled = true;
        node.revoked_at = None;
        g.tickets.retain(|_, t| t.node_id != node_id);
        g.sessions.retain(|_, s| s.node_id != node_id);
        if let Some(tx) = g.peers.remove(node_id) {
            let _ = tx.send(true);
        }
        self.save_locked(&g.persisted);
        Ok((next, hint))
    }

    pub fn revoke_all(&self) -> usize {
        let mut g = self.inner.write().unwrap();
        g.persisted.generation = g.persisted.generation.wrapping_add(1);
        g.pair_codes.clear();
        g.tickets.clear();
        g.sessions.clear();
        let count = g.peers.len();
        for (_, tx) in g.peers.drain() {
            let _ = tx.send(true);
        }
        self.save_locked(&g.persisted);
        count
    }

    pub fn register_peer(&self, node_id: &str) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        let mut g = self.inner.write().unwrap();
        if let Some(old) = g.peers.insert(node_id.to_string(), tx) {
            let _ = old.send(true);
        }
        rx
    }

    pub fn unregister_peer(&self, node_id: &str) {
        self.inner.write().unwrap().peers.remove(node_id);
    }

    pub fn list_nodes_json(&self) -> Value {
        let g = self.inner.read().unwrap();
        let items: Vec<Value> = g
            .persisted
            .nodes
            .iter()
            .map(|n| {
                json!({
                    "id": n.id,
                    "name": n.name,
                    "token_hint": n.token_hint,
                    "enabled": n.enabled,
                    "online": g.peers.contains_key(&n.id),
                    "allow_speaker": n.allow_speaker,
                    "allow_mic": n.allow_mic,
                    "allow_media_in": n.allow_media_in,
                    "created_at": n.created_at,
                    "revoked_at": n.revoked_at,
                })
            })
            .collect();
        json!({ "nodes": items, "generation": g.persisted.generation })
    }

    /// Формат совместим с `jarvis/core/src/web/virtual_outputs.rs` в `main` (PR #729).
    pub fn outputs_snapshot(&self) -> Value {
        let g = self.inner.read().unwrap();
        let outputs: Vec<Value> = g
            .persisted
            .nodes
            .iter()
            .filter(|n| n.enabled && g.peers.contains_key(&n.id))
            .take(64)
            .map(|n| {
                json!({
                    "kind": "node",
                    "group": "virtual",
                    "id": format!("node:{}", n.id),
                    "node_id": n.id,
                    "online": true,
                    "label": n.name,
                    "sub": "",
                    "icon": "pc",
                })
            })
            .collect();
        json!({
            "outputs": outputs,
            "active_node_ids": [],
            "active_local": true,
            "sync_buffer_ms": 260,
        })
    }
}

pub async fn list_nodes(State(app): State<App>) -> Response {
    reply(StatusCode::OK, app.virtual_speakers.list_nodes_json())
}

#[derive(Deserialize, Default)]
pub struct PairCodeReq {
    #[serde(default)]
    name: String,
}

/// Под `auth::require`: создаёт одноразовый код привязки (для QR-кода или вставки в ПК/ESP32).
pub async fn create_pair_code(
    State(app): State<App>,
    headers: HeaderMap,
    body: Option<Json<PairCodeReq>>,
) -> Response {
    let default_name = body.map(|Json(b)| b.name).unwrap_or_default();
    let code = app.virtual_speakers.issue_pair_code(&default_name);
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("yajarvis.local:8080")
        .trim()
        .to_string();
    let fp = app
        .tls
        .info(&app.store.with(|s| s.clone()), true)["fingerprint"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let pairing_string = format!(
        "yjvs://pair?host={}&fp={}&code={}",
        url_encode_simple(&host),
        url_encode_simple(&fp),
        url_encode_simple(&code),
    );
    reply(
        StatusCode::OK,
        json!({
            "code": code,
            "expires_in": PAIR_CODE_TTL.as_secs(),
            "host": host,
            "fp": fp,
            "qr_payload": { "v": 1, "host": host, "fp": fp, "code": code },
            "pairing_string": pairing_string,
        }),
    )
}

#[derive(Deserialize)]
pub struct PairRedeemReq {
    code: String,
    #[serde(default)]
    name: String,
}

/// Публичный TLS-эндпоинт: клиент обменивает одноразовый код на личный ключ узла.
pub async fn pair_redeem(
    State(app): State<App>,
    https_ext: Option<Extension<tls::IsHttps>>,
    Json(body): Json<PairRedeemReq>,
) -> Response {
    if !https_ext.is_some_and(|Extension(v)| v.0) {
        return reply(
            StatusCode::UPGRADE_REQUIRED,
            json!({ "error": "Привязка доступна только по https://" }),
        );
    }
    match app.virtual_speakers.redeem_pair_code(&body.code, &body.name) {
        Ok((node, token)) => {
            let fp = app
                .tls
                .info(&app.store.with(|s| s.clone()), true)["fingerprint"]
                .as_str()
                .unwrap_or("")
                .to_string();
            reply(
                StatusCode::OK,
                json!({
                    "node_id": node.id,
                    "name": node.name,
                    "token": token,
                    "token_hint": node.token_hint,
                    "fp": fp,
                    "ws_path": WS_PATH,
                }),
            )
        }
        Err(msg) => reply(StatusCode::UNAUTHORIZED, json!({ "error": msg })),
    }
}

/// Под `auth::require`: выдаёт одноразовый 60-секундный тикет для браузера.
pub async fn create_ticket(
    State(app): State<App>,
    AxumPath(node_id): AxumPath<String>,
) -> Response {
    match app.virtual_speakers.issue_ticket(&node_id) {
        Ok(ticket) => reply(
            StatusCode::OK,
            json!({ "ticket": ticket, "expires_in": TICKET_TTL.as_secs() }),
        ),
        Err(msg) => bad(msg),
    }
}

#[derive(Deserialize)]
pub struct ExchangeTicketReq {
    ticket: String,
}

/// Браузер обменивает одноразовый тикет (в теле POST, не в URL) на HttpOnly Secure cookie.
pub async fn exchange_ticket(
    State(app): State<App>,
    https_ext: Option<Extension<tls::IsHttps>>,
    headers: HeaderMap,
    Json(body): Json<ExchangeTicketReq>,
) -> Response {
    if !https_ext.is_some_and(|Extension(v)| v.0) {
        return reply(
            StatusCode::UPGRADE_REQUIRED,
            json!({ "error": "Используйте https://" }),
        );
    }
    if !origin_ok(&headers) {
        return reply(StatusCode::FORBIDDEN, json!({ "error": "Недопустимый Origin" }));
    }
    let Ok((node_id, session_raw)) = app.virtual_speakers.exchange_ticket(&body.ticket) else {
        return reply(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "Тикет недействителен или истёк" }),
        );
    };
    let cookie = format!(
        "{VS_COOKIE}={session_raw}; Path={WS_PATH}; Max-Age={}; HttpOnly; SameSite=Strict; Secure",
        VS_SESSION_TTL.as_secs()
    );
    let mut resp = reply(StatusCode::OK, json!({ "ok": true, "node_id": node_id }));
    resp.headers_mut()
        .append(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    resp
}

pub async fn revoke_node(
    State(app): State<App>,
    AxumPath(node_id): AxumPath<String>,
) -> Response {
    match app.virtual_speakers.revoke_node(&node_id) {
        Ok(()) => reply(StatusCode::OK, json!({ "ok": true, "revoked": node_id })),
        Err(msg) => bad(msg),
    }
}

pub async fn rotate_node(
    State(app): State<App>,
    AxumPath(node_id): AxumPath<String>,
) -> Response {
    match app.virtual_speakers.rotate_node(&node_id) {
        Ok((token, hint)) => reply(
            StatusCode::OK,
            json!({ "ok": true, "node_id": node_id, "token": token, "token_hint": hint }),
        ),
        Err(msg) => bad(msg),
    }
}

pub async fn revoke_all(State(app): State<App>) -> Response {
    let disconnected = app.virtual_speakers.revoke_all();
    reply(StatusCode::OK, json!({ "ok": true, "disconnected": disconnected }))
}

/// Защищённый `wss://` endpoint на порту панели (`:8080`).
/// Постоянный ключ в query-строке (`?token=...`) запрещён.
pub async fn ws_handler(
    State(app): State<App>,
    https_ext: Option<Extension<tls::IsHttps>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    ws: WebSocketUpgrade,
) -> Response {
    if !https_ext.is_some_and(|Extension(v)| v.0) {
        return reply(
            StatusCode::UPGRADE_REQUIRED,
            json!({ "error": "Виртуальные колонки требуют защищённого соединения wss://" }),
        );
    }
    if !origin_ok(&headers) {
        return reply(StatusCode::FORBIDDEN, json!({ "error": "Недопустимый Origin" }));
    }
    if uri.query().is_some_and(|q| q.split('&').any(|p| p.starts_with("token="))) {
        return reply(
            StatusCode::BAD_REQUEST,
            json!({ "error": "Передача постоянного ключа в URL запрещена; используйте cookie, тикет или заголовок Authorization" }),
        );
    }
    let authed = cookie_value(&headers, VS_COOKIE)
        .and_then(|c| app.virtual_speakers.auth_cookie(c))
        .or_else(|| bearer_token(&headers).and_then(|t| app.virtual_speakers.auth_bearer(t)))
        .or_else(|| super::auth::logged_in(&app, &headers, true).then(|| "panel-browser".to_string()));
    let Some(node_id) = authed else {
        return reply(StatusCode::UNAUTHORIZED, json!({ "error": "Требуется авторизация" }));
    };

    let cancel_rx = app.virtual_speakers.register_peer(&node_id);
    let vs = app.virtual_speakers.clone();
    ws.max_message_size(MAX_WS_MESSAGE)
        .on_upgrade(move |socket| run_peer(socket, node_id, cancel_rx, vs))
}

async fn run_peer(
    mut socket: WebSocket,
    node_id: String,
    mut cancel: watch::Receiver<bool>,
    vs: SharedVs,
) {
    let hello = json!({
        "type": "hello",
        "node_id": node_id,
        "audio_tap_active": crate::audio_tap::is_active(),
        "outputs": vs.outputs_snapshot(),
    })
    .to_string();
    if socket.send(Message::Text(hello.into())).await.is_err() {
        vs.unregister_peer(&node_id);
        return;
    }

    loop {
        tokio::select! {
            biased;
            res = cancel.changed() => {
                if res.is_err() || *cancel.borrow() {
                    let _ = socket
                        .send(Message::Close(Some(CloseFrame {
                            code: CLOSE_REVOKED,
                            reason: "revoked".into(),
                        })))
                        .await;
                    break;
                }
            }
            msg = socket.recv() => {
                let Some(Ok(msg)) = msg else { break };
                match msg {
                    Message::Text(txt) => {
                        if let Ok(v) = serde_json::from_str::<Value>(&txt)
                            && v["type"].as_str() == Some("ping")
                        {
                            let _ = socket.send(Message::Text(json!({"type":"pong"}).to_string().into())).await;
                        }
                    }
                    Message::Close(_) => break,
                    Message::Binary(_) | Message::Ping(_) | Message::Pong(_) => {}
                }
            }
        }
    }
    vs.unregister_peer(&node_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vs() -> (PathBuf, SharedVs) {
        let dir = std::env::temp_dir().join(format!("jarvis-vs-test-{}", rand_hex(6)));
        let _ = fs::create_dir_all(&dir);
        let vs = VirtualSpeakers::open(&dir);
        (dir, vs)
    }

    #[test]
    fn pair_code_is_single_use_and_stores_only_hash() {
        let (dir, vs) = temp_vs();
        let code = vs.issue_pair_code("Кухня");
        let (node, token) = vs.redeem_pair_code(&code, "ESP32 Кухня").expect("first redeem");
        assert_eq!(node.name, "ESP32 Кухня");
        assert!(vs.redeem_pair_code(&code, "").is_err(), "code must be single-use");
        assert_eq!(vs.auth_bearer(&token).as_deref(), Some(node.id.as_str()));
        let raw_file = fs::read_to_string(dir.join(FILE_NAME)).expect("persisted file");
        assert!(!raw_file.contains(&token), "raw token must never be written to disk");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn ticket_exchange_is_single_use_and_revocation_cancels_peer() {
        let (dir, vs) = temp_vs();
        let code = vs.issue_pair_code("Браузер");
        let (node, token) = vs.redeem_pair_code(&code, "").unwrap();
        let ticket = vs.issue_ticket(&node.id).unwrap();
        let (nid, cookie) = vs.exchange_ticket(&ticket).unwrap();
        assert_eq!(nid, node.id);
        assert!(vs.exchange_ticket(&ticket).is_err(), "ticket must be single-use");
        assert_eq!(vs.auth_cookie(&cookie).as_deref(), Some(node.id.as_str()));

        let cancel = vs.register_peer(&node.id);
        assert!(!*cancel.borrow());
        vs.revoke_node(&node.id).unwrap();
        assert!(*cancel.borrow(), "revoke must immediately signal active WS");
        assert!(vs.auth_cookie(&cookie).is_none());
        assert!(vs.auth_bearer(&token).is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rotate_and_revoke_all_invalidate_old_credentials() {
        let (dir, vs) = temp_vs();
        let c1 = vs.issue_pair_code("ПК");
        let (n1, t1) = vs.redeem_pair_code(&c1, "").unwrap();
        let rx1 = vs.register_peer(&n1.id);
        let (t2, _hint) = vs.rotate_node(&n1.id).unwrap();
        assert!(*rx1.borrow(), "rotate must disconnect old peer");
        assert!(vs.auth_bearer(&t1).is_none());
        assert_eq!(vs.auth_bearer(&t2).as_deref(), Some(n1.id.as_str()));

        let tk = vs.issue_ticket(&n1.id).unwrap();
        let (_, ck) = vs.exchange_ticket(&tk).unwrap();
        let rx2 = vs.register_peer(&n1.id);
        assert_eq!(vs.revoke_all(), 1);
        assert!(*rx2.borrow(), "revoke_all must disconnect every peer");
        assert!(vs.auth_cookie(&ck).is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn origin_check_blocks_cross_site_websocket() {
        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(header::HOST, HeaderValue::from_static("speaker.local:8080"));
        ok_headers.insert(header::ORIGIN, HeaderValue::from_static("https://speaker.local:8080"));
        assert!(origin_ok(&ok_headers));

        let mut evil = HeaderMap::new();
        evil.insert(header::HOST, HeaderValue::from_static("speaker.local:8080"));
        evil.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(!origin_ok(&evil));

        let mut native = HeaderMap::new();
        native.insert(header::HOST, HeaderValue::from_static("speaker.local:8080"));
        assert!(origin_ok(&native));
    }

    #[test]
    fn outputs_snapshot_matches_virtual_outputs_contract() {
        let (dir, vs) = temp_vs();
        let code = vs.issue_pair_code("Спальня");
        let (node, _) = vs.redeem_pair_code(&code, "").unwrap();
        assert_eq!(vs.outputs_snapshot()["outputs"].as_array().unwrap().len(), 0);
        assert_eq!(vs.outputs_snapshot()["active_local"], true);
        let _rx = vs.register_peer(&node.id);
        let snap = vs.outputs_snapshot();
        let arr = snap["outputs"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["kind"], "node");
        assert_eq!(arr[0]["group"], "virtual");
        assert_eq!(arr[0]["node_id"], node.id);
        assert_eq!(arr[0]["id"], format!("node:{}", node.id));
        assert_eq!(arr[0]["online"], true);
        assert_eq!(snap["active_node_ids"], json!([]));
        assert_eq!(snap["active_local"], true);
        let _ = fs::remove_dir_all(dir);
    }
}
