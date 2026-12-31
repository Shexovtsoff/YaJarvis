//! Универсальный перехват/подача PCM для сторонних Rust-плагинов (`api: 2`).
//!
//! Ядро не знает о протоколе клиента, авторизации, маршрутизации узлов или
//! синхронизации часов: плагин получает приватный UNIX-сокет (каталог `0700`)
//! и сам решает, куда отправлять аудио и откуда брать внешний микрофон.
//!
//! Формат бинарного кадра в обе стороны (16-байтный заголовок LE):
//! `[kind:u8][channels:u8][rate:u16_le][pcm_len:u32_le][at_us:i64_le][pcm_s16le]`
//!
//! - `core -> plugin`: `0x01` голос, `0x02` музыка (48 кГц стерео, `at_us` в мультируме),
//!   `0x03` системный звук; `0x81`/`0x82`/`0x83` — завершение соответствующего потока.
//! - `plugin -> core`: `0x10` внешний микрофон (моно s16le, до 32 КБ).
//!
//! При закрытии сессии или падении плагина маршруты автоматически возвращаются
//! на локальный динамик, а каталог сокета удаляется.

use crate::bluetooth::AudioRole;
use serde_json::Value;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

pub const PERMISSION: &str = "audio.tap";
pub const CAPABILITY_TAP: &str = "audio_tap";
pub const CAPABILITY_OUTPUTS: &str = "audio_outputs";

pub const HEADER_LEN: usize = 16;
pub const KIND_VOICE: u8 = 0x01;
pub const KIND_MUSIC: u8 = 0x02;
pub const KIND_CUE: u8 = 0x03;
pub const KIND_MIC: u8 = 0x10;
pub const KIND_STOP_VOICE: u8 = 0x81;
pub const KIND_STOP_MUSIC: u8 = 0x82;
pub const KIND_STOP_CUE: u8 = 0x83;
const MAX_PCM_BYTES: usize = 32 * 1024;
const QUEUE_CAP: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelRoute {
    /// Играть ли поток на локальном динамике / Bluetooth самой колонки.
    pub local: bool,
    /// Отправлять ли копию потока в сокет активного плагина.
    pub tap: bool,
}

impl Default for ChannelRoute {
    fn default() -> Self {
        Self { local: true, tap: false }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Routes {
    voice: ChannelRoute,
    cue: ChannelRoute,
    music: ChannelRoute,
}

#[cfg(unix)]
type Tx = std::sync::mpsc::SyncSender<Vec<u8>>;

struct State {
    active_id: u64,
    routes: Routes,
    voice_gen: u64,
    music_live: bool,
    #[cfg(unix)]
    tx: Option<Tx>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            active_id: 0,
            routes: Routes::default(),
            voice_gen: 0,
            music_live: false,
            #[cfg(unix)]
            tx: None,
        }
    }
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn state() -> &'static Mutex<State> {
    STATE.get_or_init(|| Mutex::new(State::default()))
}

fn lock_state() -> std::sync::MutexGuard<'static, State> {
    state().lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
pub(crate) static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Активна ли сейчас сессия внешнего аудио-плагина.
pub fn is_active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

pub fn voice_route(role: AudioRole) -> ChannelRoute {
    if !is_active() {
        return ChannelRoute::default();
    }
    let g = lock_state();
    match role {
        AudioRole::Cue | AudioRole::SystemSound => g.routes.cue,
        AudioRole::Voice | AudioRole::Music => g.routes.voice,
    }
}

pub fn music_route() -> ChannelRoute {
    if !is_active() {
        return ChannelRoute::default();
    }
    lock_state().routes.music
}

/// Обновить маршрутизацию каналов (`voice`, `cue`, `music`).
pub fn set_routes(session_id: u64, params: &Value) -> Result<Value, String> {
    let mut g = lock_state();
    if g.active_id != session_id {
        return Err("Сессия audio.tap не открыта".into());
    }
    fn apply(cur: &mut ChannelRoute, v: &Value) {
        if let Some(obj) = v.as_object() {
            if let Some(l) = obj.get("local").and_then(Value::as_bool) {
                cur.local = l;
            }
            if let Some(t) = obj.get("tap").and_then(Value::as_bool) {
                cur.tap = t;
            }
        }
    }
    if let Some(v) = params.get("voice") {
        apply(&mut g.routes.voice, v);
    }
    if let Some(v) = params.get("cue") {
        apply(&mut g.routes.cue, v);
    }
    if let Some(v) = params.get("music") {
        apply(&mut g.routes.music, v);
    }
    Ok(serde_json::json!({
        "voice": {"local": g.routes.voice.local, "tap": g.routes.voice.tap},
        "cue": {"local": g.routes.cue.local, "tap": g.routes.cue.tap},
        "music": {"local": g.routes.music.local, "tap": g.routes.music.tap},
    }))
}

pub fn encode_frame(kind: u8, channels: u8, rate: u16, at_us: i64, pcm: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(HEADER_LEN + pcm.len());
    buf.push(kind);
    buf.push(channels);
    buf.extend_from_slice(&rate.to_le_bytes());
    buf.extend_from_slice(&(pcm.len() as u32).to_le_bytes());
    buf.extend_from_slice(&at_us.to_le_bytes());
    buf.extend_from_slice(pcm);
    buf
}

fn try_send(frame: Vec<u8>) {
    #[cfg(unix)]
    if let Some(tx) = lock_state().tx.as_ref() {
        let _ = tx.try_send(frame);
    }
    #[cfg(not(unix))]
    let _ = frame;
}

pub fn begin_voice(role: AudioRole) -> u64 {
    if !voice_route(role).tap {
        return 0;
    }
    let mut g = lock_state();
    g.voice_gen = g.voice_gen.wrapping_add(1).max(1);
    g.voice_gen
}

pub fn send_voice_pcm(role: AudioRole, rate: usize, pcm: &[u8]) {
    if pcm.is_empty() || !voice_route(role).tap {
        return;
    }
    let kind = if matches!(role, AudioRole::Cue | AudioRole::SystemSound) { KIND_CUE } else { KIND_VOICE };
    try_send(encode_frame(kind, 1, rate.min(u16::MAX as usize) as u16, 0, pcm));
}

pub fn send_voice_stop(role: AudioRole, generation: u64) {
    if generation == 0 {
        return;
    }
    let should_send = {
        let mut g = lock_state();
        if g.voice_gen == generation {
            g.voice_gen = 0;
            true
        } else {
            false
        }
    };
    if should_send {
        let kind = if matches!(role, AudioRole::Cue | AudioRole::SystemSound) { KIND_STOP_CUE } else { KIND_STOP_VOICE };
        try_send(encode_frame(kind, 0, 0, 0, &[]));
    }
}

pub fn send_music_pcm(pcm: &[u8], at_us: i64) {
    if pcm.is_empty() || !music_route().tap {
        return;
    }
    lock_state().music_live = true;
    try_send(encode_frame(KIND_MUSIC, 2, 48000, at_us, pcm));
}

pub fn send_music_stop() {
    let was_live = {
        let mut g = lock_state();
        std::mem::replace(&mut g.music_live, false)
    };
    if was_live {
        try_send(encode_frame(KIND_STOP_MUSIC, 0, 0, 0, &[]));
    }
}

/// Управляемая сессия плагина. При `Drop` возвращает локальный вывод и удаляет сокет.
pub struct Session {
    id: u64,
    stopped: Arc<AtomicBool>,
    #[cfg(unix)]
    dir: std::path::PathBuf,
}

impl Session {
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let mut g = lock_state();
        if g.active_id == self.id {
            *g = State::default();
            ACTIVE.store(false, Ordering::Release);
        }
        #[cfg(unix)]
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(unix)]
pub fn open(
    plugin_id: &str,
    feed_mic: Arc<dyn Fn(Vec<i16>) + Send + Sync>,
) -> Result<(Session, String), String> {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let safe_id: String = plugin_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    let dir = std::path::PathBuf::from(format!(
        "/tmp/jarvisd/tap-{}-{id}-{}",
        safe_id,
        crate::settings::rand_hex(4)
    ));
    std::fs::create_dir_all(&dir).map_err(|e| format!("Не удалось создать каталог сокета: {e}"))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("Не удалось задать права 0700 на каталог сокета: {e}"))?;
    let sock_path = dir.join("tap.sock");
    let listener = UnixListener::bind(&sock_path)
        .map_err(|e| format!("Не удалось открыть UNIX-сокет: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("Не удалось перевести сокет в nonblocking: {e}"))?;

    let stopped = Arc::new(AtomicBool::new(false));
    {
        let mut g = lock_state();
        *g = State { active_id: id, ..State::default() };
        ACTIVE.store(true, Ordering::Release);
    }

    let stop_accept = stopped.clone();
    std::thread::Builder::new()
        .name("audio-tap".into())
        .spawn(move || {
            while !stop_accept.load(Ordering::Acquire) {
                let mut stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        continue;
                    }
                    Err(_) => break,
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
                let mut writer = match stream.try_clone() {
                    Ok(w) => w,
                    Err(_) => continue,
                };
                let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(QUEUE_CAP);
                {
                    let mut g = lock_state();
                    if g.active_id != id {
                        break;
                    }
                    g.tx = Some(tx);
                }
                let stop_w = stop_accept.clone();
                let w_handle = std::thread::spawn(move || {
                    for frame in rx {
                        if stop_w.load(Ordering::Acquire) || writer.write_all(&frame).is_err() {
                            break;
                        }
                    }
                });
                let mut hdr = [0u8; HEADER_LEN];
                while !stop_accept.load(Ordering::Acquire) {
                    match stream.read_exact(&mut hdr) {
                        Ok(()) => {
                            let kind = hdr[0];
                            let pcm_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                            if pcm_len > MAX_PCM_BYTES || pcm_len % 2 != 0 {
                                break;
                            }
                            let mut payload = vec![0u8; pcm_len];
                            if pcm_len > 0 && stream.read_exact(&mut payload).is_err() {
                                break;
                            }
                            if kind == KIND_MIC && !payload.is_empty() {
                                let samples = payload
                                    .chunks_exact(2)
                                    .map(|c| i16::from_le_bytes([c[0], c[1]]))
                                    .collect();
                                feed_mic(samples);
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
                {
                    let mut g = lock_state();
                    if g.active_id == id {
                        g.tx = None;
                        g.routes = Routes::default();
                    }
                }
                let _ = w_handle.join();
            }
        })
        .map_err(|e| {
            let _ = std::fs::remove_dir_all(&dir);
            let mut g = lock_state();
            if g.active_id == id {
                *g = State::default();
                ACTIVE.store(false, Ordering::Release);
            }
            format!("Не удалось запустить поток audio.tap: {e}")
        })?;

    Ok((
        Session { id, stopped, dir },
        sock_path.to_string_lossy().into_owned(),
    ))
}

#[cfg(not(unix))]
pub fn open(
    _plugin_id: &str,
    _feed_mic: Arc<dyn Fn(Vec<i16>) + Send + Sync>,
) -> Result<(Session, String), String> {
    Err("audio.tap поддерживается только на Unix/Linux".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn socket_roundtrip_routes_and_resets_on_drop() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let _guard = TEST_LOCK.lock().await;
        let seen = Arc::new(Mutex::new(Vec::<Vec<i16>>::new()));
        let seen_cb = seen.clone();
        let (session, path) = open("test-tap", Arc::new(move |pcm| seen_cb.lock().unwrap().push(pcm))).unwrap();
        assert!(is_active());
        assert_eq!(voice_route(AudioRole::Voice), ChannelRoute { local: true, tap: false });

        let mut client = UnixStream::connect(&path).unwrap();
        client.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;

        set_routes(session.id(), &serde_json::json!({"voice": {"local": false, "tap": true}})).unwrap();
        assert_eq!(voice_route(AudioRole::Voice), ChannelRoute { local: false, tap: true });

        let stream_gen = begin_voice(AudioRole::Voice);
        send_voice_pcm(AudioRole::Voice, 16000, &[1, 0, 2, 0]);
        send_voice_stop(AudioRole::Voice, 999); // stale generation ignored
        send_voice_stop(AudioRole::Voice, stream_gen);

        let mut hdr = [0u8; HEADER_LEN];
        client.read_exact(&mut hdr).unwrap();
        assert_eq!(hdr[0], KIND_VOICE);
        assert_eq!(u16::from_le_bytes([hdr[2], hdr[3]]), 16000);
        let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let mut body = vec![0u8; len];
        client.read_exact(&mut body).unwrap();
        assert_eq!(body, vec![1, 0, 2, 0]);

        client.read_exact(&mut hdr).unwrap();
        assert_eq!(hdr[0], KIND_STOP_VOICE);

        // Uplink mic frame
        client.write_all(&encode_frame(KIND_MIC, 1, 16000, 0, &[10, 0, 20, 0])).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(*seen.lock().unwrap(), vec![vec![10, 20]]);

        drop(session);
        assert!(!is_active());
        assert_eq!(voice_route(AudioRole::Voice), ChannelRoute { local: true, tap: false });
        assert!(!std::path::Path::new(&path).exists());
    }
}
