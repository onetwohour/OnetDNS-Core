use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_core::test_time::{wait_until, WAIT};
use onetdns_core::MutexExt;

use crate::cache::redis::{RedisClient, SHARED_KEY_PREFIX};

#[derive(Clone, Default)]
pub struct Behavior {
    pub delay: Duration,
    pub credentials: Option<(Option<String>, String)>,
    pub tls: Option<Arc<onetdns_tls::ServerConfig>>,
    pub replies_after: usize,
}

#[derive(Default)]
struct Served {
    behavior: Behavior,
    store: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
    commands: Arc<AtomicUsize>,
    held: AtomicBool,
    refusing: AtomicBool,
    stop: AtomicBool,
    sockets: Mutex<Vec<TcpStream>>,
}

pub struct FakeRedis {
    pub addr: SocketAddr,
    pub connections: Arc<AtomicUsize>,
    pub commands: Arc<AtomicUsize>,
    served: Arc<Served>,
}

impl FakeRedis {
    pub fn start(behavior: Behavior) -> FakeRedis {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let served = Arc::new(Served {
            behavior,
            ..Served::default()
        });
        {
            let connections = connections.clone();
            let served = served.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if served.stop.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = stream else {
                        continue;
                    };
                    connections.fetch_add(1, Ordering::AcqRel);
                    let socket = stream.try_clone().unwrap();
                    served.sockets.lock_recover().push(socket);
                    let served = served.clone();
                    std::thread::spawn(move || serve(stream, &served));
                }
            });
        }
        FakeRedis {
            addr,
            connections,
            commands: served.commands.clone(),
            served,
        }
    }

    pub fn value(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.served.store.lock_recover().get(key).cloned()
    }

    pub fn keys(&self) -> Vec<Vec<u8>> {
        self.served.store.lock_recover().keys().cloned().collect()
    }

    pub fn insert(&self, key: Vec<u8>, value: Vec<u8>) {
        self.served.store.lock_recover().insert(key, value);
    }

    pub fn hold(&self, held: bool) {
        self.served.held.store(held, Ordering::Release);
    }

    pub fn refuse(&self, refusing: bool) {
        self.served.refusing.store(refusing, Ordering::Release);
    }

    pub fn close_connections(&self) {
        for socket in self.served.sockets.lock_recover().drain(..) {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
}

impl Drop for FakeRedis {
    fn drop(&mut self) {
        self.served.stop.store(true, Ordering::Release);
        self.hold(false);
        let _ = TcpStream::connect(self.addr);
    }
}

fn serve(mut stream: TcpStream, served: &Served) {
    match &served.behavior.tls {
        None => handle(&mut stream, served),
        Some(config) => {
            let Ok(session) = onetdns_tls::server_handshake(&mut stream, config.clone()) else {
                return;
            };
            let mut tls = onetdns_tls::TlsStream::new(session, stream);
            handle(&mut tls, served);
        }
    }
}

fn handle<S: Read + Write>(stream: &mut S, served: &Served) {
    let Served {
        behavior, store, ..
    } = served;
    let mut authenticated = behavior.credentials.is_none();
    let mut owed = Vec::new();
    let mut owed_replies = 0;
    while let Some(args) = read_command(stream) {
        std::thread::sleep(behavior.delay);
        let name = args[0].to_ascii_uppercase();
        while name != b"AUTH" && served.held.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(1));
        }
        let reply = if served.refusing.load(Ordering::Acquire) {
            b"-LOADING Redis is loading the dataset in memory\r\n".to_vec()
        } else if name == b"AUTH" {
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
            if args.get(1).map(Vec::as_slice) != Some(SHARED_KEY_PREFIX.as_bytes()) {
                served.commands.fetch_add(1, Ordering::AcqRel);
            }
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
        if name == b"SETEX" && owed_replies < behavior.replies_after {
            continue;
        }
        if stream.write_all(&owed).is_err() {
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

impl RedisClient {
    pub fn wait_until_connected(&self) {
        self.set_patience(WAIT);
        wait_until("공유 캐시에 연결하지 못했습니다", || {
            !self.shared.state.lock_recover().idle.is_empty()
        });
    }

    pub fn wait_for_writes(&self) {
        wait_until("공유 캐시에 다 쓰지 못했습니다", || {
            self.shared.queued.held() == 0
        });
    }

    pub fn patience(&self) -> Duration {
        self.shared.patience()
    }

    pub fn set_patience(&self, patience: Duration) {
        let nanos = patience.as_nanos() as u64;
        self.shared
            .mean_resolve_nanos
            .store(nanos, Ordering::Relaxed);
    }

    pub fn failing(&self) -> bool {
        self.shared.state.lock_recover().reopen_at.is_some()
    }

    pub fn wait_until_failing(&self) {
        wait_until("실패를 알아차리지 못했습니다", || {
            self.failing()
        });
    }
}
