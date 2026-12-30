//! Fake Redis for tests, handling only GET, SETEX, and AUTH.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_core::MutexExt;

#[derive(Clone, Default)]
pub(crate) struct Behavior {
    /// Before every reply.
    pub(crate) delay: Duration,
    /// Username and password AUTH must carry; None accepts without authentication.
    pub(crate) credentials: Option<(Option<String>, String)>,
    pub(crate) tls: Option<Arc<onetdns_tls::ServerConfig>>,
    /// Close the connection after one reply.
    pub(crate) close_after_reply: bool,
    /// Data commands get no reply until this turns true.
    pub(crate) hold: Option<Arc<AtomicBool>>,
    /// Replies wait until this many commands have arrived and then go out together, so a
    /// client waiting for each reply before sending the next command never gets one.
    pub(crate) replies_after: usize,
}

/// Stops accepting when dropped.
pub(crate) struct FakeRedis {
    pub(crate) addr: SocketAddr,
    /// Tests read and write it directly.
    pub(crate) store: Arc<Mutex<HashMap<Vec<u8>, Vec<u8>>>>,
    pub(crate) connections: Arc<AtomicUsize>,
    /// Data commands handled; AUTH is not counted.
    pub(crate) commands: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
}

impl FakeRedis {
    pub(crate) fn start(behavior: Behavior) -> FakeRedis {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let store = Arc::new(Mutex::new(HashMap::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let commands = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        {
            let store = store.clone();
            let connections = connections.clone();
            let commands = commands.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = stream else {
                        continue;
                    };
                    connections.fetch_add(1, Ordering::AcqRel);
                    let store = store.clone();
                    let commands = commands.clone();
                    let behavior = behavior.clone();
                    std::thread::spawn(move || serve(stream, &store, &commands, &behavior));
                }
            });
        }
        FakeRedis {
            addr,
            store,
            connections,
            commands,
            stop,
        }
    }

    pub(crate) fn value(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.store.lock_recover().get(key).cloned()
    }

    pub(crate) fn keys(&self) -> Vec<Vec<u8>> {
        self.store.lock_recover().keys().cloned().collect()
    }

    /// What anyone able to write to Redis can do.
    pub(crate) fn insert(&self, key: Vec<u8>, value: Vec<u8>) {
        self.store.lock_recover().insert(key, value);
    }
}

impl Drop for FakeRedis {
    /// Connects once to wake the blocked accept.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
    }
}

fn serve(
    mut stream: TcpStream,
    store: &Mutex<HashMap<Vec<u8>, Vec<u8>>>,
    commands: &AtomicUsize,
    behavior: &Behavior,
) {
    match &behavior.tls {
        None => handle(&mut stream, store, commands, behavior),
        Some(config) => {
            let Ok(session) = onetdns_tls::server_handshake(&mut stream, config.clone()) else {
                return;
            };
            let mut tls = onetdns_tls::TlsStream::new(session, stream);
            handle(&mut tls, store, commands, behavior);
        }
    }
}

fn handle<S: Read + Write>(
    stream: &mut S,
    store: &Mutex<HashMap<Vec<u8>, Vec<u8>>>,
    commands: &AtomicUsize,
    behavior: &Behavior,
) {
    let mut authenticated = behavior.credentials.is_none();
    let mut owed = Vec::new();
    let mut owed_replies = 0;
    while let Some(args) = read_command(stream) {
        std::thread::sleep(behavior.delay);
        let name = args[0].to_ascii_uppercase();
        if let Some(release) = behavior.hold.as_ref().filter(|_| name != b"AUTH") {
            while !release.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        let reply = if name == b"AUTH" {
            let (username, password) = match args.as_slice() {
                [_, password] => (None, password.clone()),
                [_, username, password] => (Some(username.clone()), password.clone()),
                _ => (None, Vec::new()),
            };
            let accepted = behavior.credentials.as_ref().is_some_and(|(user, pass)| {
                user.as_ref().map(|user| user.as_bytes().to_vec()) == username
                    && pass.as_bytes() == password.as_slice()
            });
            authenticated |= accepted;
            if accepted {
                b"+OK\r\n".to_vec()
            } else {
                b"-WRONGPASS invalid username-password pair\r\n".to_vec()
            }
        } else if !authenticated {
            b"-NOAUTH Authentication required.\r\n".to_vec()
        } else {
            commands.fetch_add(1, Ordering::AcqRel);
            match (name.as_slice(), args.as_slice()) {
                (b"GET", [_, key]) => match store.lock_recover().get(key) {
                    Some(value) => {
                        let mut reply = format!("${}\r\n", value.len()).into_bytes();
                        reply.extend_from_slice(value);
                        reply.extend_from_slice(b"\r\n");
                        reply
                    }
                    None => b"$-1\r\n".to_vec(),
                },
                (b"SETEX", [_, key, _, value]) => {
                    store.lock_recover().insert(key.clone(), value.clone());
                    b"+OK\r\n".to_vec()
                }
                _ => b"-ERR unknown command\r\n".to_vec(),
            }
        };
        owed.extend_from_slice(&reply);
        owed_replies += 1;
        if owed_replies < behavior.replies_after {
            continue;
        }
        if stream.write_all(&owed).is_err() || behavior.close_after_reply {
            return;
        }
        owed.clear();
        owed_replies = 0;
    }
}

fn read_line<S: Read>(stream: &mut S) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).ok()?;
        if byte[0] == b'\n' && line.last() == Some(&b'\r') {
            line.pop();
            return Some(line);
        }
        line.push(byte[0]);
    }
}

fn read_command<S: Read>(stream: &mut S) -> Option<Vec<Vec<u8>>> {
    let header = read_line(stream)?;
    let count: usize = std::str::from_utf8(header.strip_prefix(b"*")?)
        .ok()?
        .parse()
        .ok()?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let length = read_line(stream)?;
        let length: usize = std::str::from_utf8(length.strip_prefix(b"$")?)
            .ok()?
            .parse()
            .ok()?;
        let mut value = vec![0u8; length + 2];
        stream.read_exact(&mut value).ok()?;
        value.truncate(length);
        args.push(value);
    }
    (!args.is_empty()).then_some(args)
}
