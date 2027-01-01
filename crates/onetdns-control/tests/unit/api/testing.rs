mod sample;

use std::fmt::{self, Write};
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use onetdns_core::memory::Budget;
use onetdns_core::test_sockets::deadline_connect;
use onetdns_core::{HttpsOrigin, MutexExt, SnapshotCell};
use onetdns_runtime::stream::{StreamListener, Streams};
use onetdns_runtime::Handler;

use crate::api::answer::status_code;
use crate::api::audit::AuditLog;
use crate::api::auth::{Auth, Refusal, Role};
use crate::api::caller::{Caller, ProxyPolicy};
use crate::api::connection::{control_streams, PlainControl};
use crate::api::failures::CONTROL_ERROR_COUNTS;
use crate::api::route::route;
use crate::api::serve::ControlServer;
use crate::api::AppState;
use crate::recording::{channel, PersistOpts, RecorderOpts};

pub(super) use sample::Sample;

pub(super) const ISSUED_TOKEN: &str = "000102030405060708090a0b0c0d0e0f";
pub(super) const ISSUED_ID: &str =
    "token:be45cb2605bf36bebde684841a28f0fd43c69850a3dce5fedba69928ee3a8991";

pub(super) fn written(write: impl FnOnce(&mut dyn Write) -> fmt::Result) -> String {
    let mut text = String::new();
    write(&mut text).unwrap();
    text
}

pub(super) struct NoQueries;

impl Handler for NoQueries {}

pub(super) struct Served {
    pub(super) server: Arc<ControlServer>,
    pub(super) listener: StreamListener,
}

pub(super) fn serve(st: &AppState) -> Served {
    static STREAMS: OnceLock<Streams> = OnceLock::new();
    let streams = STREAMS.get_or_init(|| control_streams().unwrap());
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = ControlServer::new(st.clone());
    let service = PlainControl::new(server.clone(), port);
    let listener = streams.listen(vec![socket], service).unwrap();
    Served { server, listener }
}

/// The server's comes from the machine, which every test would share.
pub(super) const TEST_REQUEST_BYTES: usize = 1024 * 1024;

pub(super) fn test_state(admin: &str, readonly: &str) -> AppState {
    let (_rec, stats) = channel(8, 100, 0, RecorderOpts::default(), PersistOpts::default());
    AppState {
        stats,
        auth: Arc::new(Auth::new(
            vec![admin.to_string().into()],
            vec![readonly.to_string().into()],
        )),
        audit: AuditLog::new(100),
        controls: Arc::new(Sample::default()),
        readiness: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        proxy: Arc::new(SnapshotCell::from_pointee(ProxyPolicy::default())),
        requests: Arc::new(Budget::new(TEST_REQUEST_BYTES)),
    }
}

pub(super) fn state_over(server: Sample) -> AppState {
    AppState {
        controls: Arc::new(server),
        ..test_state("adm", "ro")
    }
}

pub(super) fn raw_control_request(request: &[u8]) -> String {
    String::from_utf8(exchange_bytes(&test_state("adm", "ro"), request)).expect("텍스트 응답")
}

pub(super) fn call(st: &AppState, m: &str, p: &str, tok: &str, body: &str) -> (u16, String) {
    let auth = if tok.is_empty() {
        String::new()
    } else {
        format!("Bearer {tok}")
    };
    let answer = route(m, p, &auth, "", body, &Caller::direct(None), st);
    (
        status_code(answer.status),
        String::from_utf8(answer.body.to_vec()).expect("텍스트 응답"),
    )
}

pub(super) fn masked_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [1, 2, 3, 4];
    let mut frame = vec![0x80 | opcode, 0x80 | u8::try_from(payload.len()).unwrap()];
    frame.extend_from_slice(&mask);
    let masked = payload.iter().zip(mask.iter().cycle());
    frame.extend(masked.map(|(byte, key)| byte ^ key));
    frame
}

pub(super) fn proxied_policy() -> ProxyPolicy {
    ProxyPolicy {
        trusted: vec!["127.0.0.1/32".parse().unwrap()],
        origins: vec![HttpsOrigin::parse("https://admin.example.com").unwrap()],
        allow: Vec::new(),
    }
}

pub(super) fn exchange(st: &AppState, request: &str) -> String {
    String::from_utf8(exchange_bytes(st, request.as_bytes())).expect("텍스트 응답")
}

pub(super) fn exchange_bytes(st: &AppState, request: &[u8]) -> Vec<u8> {
    let mut served = serve(st);
    let mut client = deadline_connect(served.listener.addr());
    client.write_all(request).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    served.listener.drain();
    response
}

/// KDF slots are process-wide, so another test may hold them.
pub(super) fn eventually<T>(mut attempt: impl FnMut() -> Result<T, Refusal>) -> Result<T, Refusal> {
    loop {
        match attempt() {
            Err(Refusal::Busy) => std::thread::yield_now(),
            result => return result,
        }
    }
}

pub(super) fn login_eventually(
    auth: &Auth,
    name: &str,
    password: &str,
) -> Result<(String, Role, String), Refusal> {
    eventually(|| auth.login("local", name, password))
}

pub(super) fn hash_eventually(password: &str) -> String {
    loop {
        match crate::password::hash_password(password) {
            Err(crate::password::PasswordError::Busy) => std::thread::yield_now(),
            result => return result.expect("A test password satisfies the length rule"),
        }
    }
}

/// Waits between tries, since each one leaves a local port in TIME_WAIT.
pub(super) fn exchange_eventually(st: &AppState, request: &str) -> String {
    loop {
        let response = exchange(st, request);
        if !response.starts_with("HTTP/1.1 503") {
            return response;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

pub(super) fn production_source() -> String {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files: Vec<_> = std::fs::read_dir(src.join("api"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .collect();
    files.push(src.join("api.rs"));
    files.sort();
    files
        .iter()
        .map(|path| std::fs::read_to_string(path).unwrap().replace("\r\n", "\n"))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn control_error_count(stage: &str) -> u64 {
    CONTROL_ERROR_COUNTS
        .get_or_init(Mutex::default)
        .lock_recover()
        .get(stage)
        .copied()
        .unwrap_or(0)
}
