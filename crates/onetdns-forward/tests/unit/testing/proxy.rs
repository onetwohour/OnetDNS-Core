use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use super::reactor::Gated;

#[derive(Clone, Copy)]
pub(crate) enum Mode {
    Open,
    Password(&'static str, &'static str),
    Refuse(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) atyp: u8,
    pub(crate) host: String,
    pub(crate) port: u16,
}

pub(crate) struct TestProxy {
    pub(crate) addr: SocketAddr,
    pub(crate) requests: Arc<Mutex<Vec<Request>>>,
}

impl TestProxy {
    pub(crate) fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }
}

pub(crate) fn spawn(mode: Mode, names: &[(&str, IpAddr)]) -> TestProxy {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let names: Arc<HashMap<String, IpAddr>> = Arc::new(
        names
            .iter()
            .map(|(name, ip)| (name.to_string(), *ip))
            .collect(),
    );
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(client) = stream else { continue };
            let (names, seen) = (Arc::clone(&names), Arc::clone(&seen));
            thread::spawn(move || {
                let _ = serve(client, mode, &names, &seen);
            });
        }
    });
    TestProxy { addr, requests }
}

fn serve(
    mut client: TcpStream,
    mode: Mode,
    names: &HashMap<String, IpAddr>,
    seen: &Mutex<Vec<Request>>,
) -> io::Result<()> {
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting)?;
    let mut methods = vec![0u8; usize::from(greeting[1])];
    client.read_exact(&mut methods)?;
    let wanted = match mode {
        Mode::Password(..) => 0x02,
        _ => 0x00,
    };
    if greeting[0] != 5 || !methods.contains(&wanted) {
        return client.write_all(&[5, 0xff]);
    }
    client.write_all(&[5, wanted])?;
    if let Mode::Password(user, password) = mode {
        let mut head = [0u8; 2];
        client.read_exact(&mut head)?;
        let mut sent_user = vec![0u8; usize::from(head[1])];
        client.read_exact(&mut sent_user)?;
        let mut len = [0u8; 1];
        client.read_exact(&mut len)?;
        let mut sent_password = vec![0u8; usize::from(len[0])];
        client.read_exact(&mut sent_password)?;
        if head[0] != 1 || sent_user != user.as_bytes() || sent_password != password.as_bytes() {
            return client.write_all(&[1, 1]);
        }
        client.write_all(&[1, 0])?;
    }

    let mut head = [0u8; 4];
    client.read_exact(&mut head)?;
    let reply = |code: u8| [5, code, 0, 1, 0, 0, 0, 0, 0, 0];
    let host = match head[3] {
        1 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip)?;
            Ipv4Addr::from(ip).to_string()
        }
        4 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip)?;
            Ipv6Addr::from(ip).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len)?;
            let mut name = vec![0u8; usize::from(len[0])];
            client.read_exact(&mut name)?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => return client.write_all(&reply(8)),
    };
    let mut port = [0u8; 2];
    client.read_exact(&mut port)?;
    let port = u16::from_be_bytes(port);
    seen.lock().unwrap().push(Request {
        atyp: head[3],
        host: host.clone(),
        port,
    });
    if let Mode::Refuse(code) = mode {
        return client.write_all(&reply(code));
    }
    let ip = match host.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => match names.get(&host) {
            Some(ip) => *ip,
            None => return client.write_all(&reply(4)),
        },
    };
    let Ok(upstream) = TcpStream::connect((ip, port)) else {
        return client.write_all(&reply(5));
    };
    client.write_all(&reply(0))?;
    relay(client, upstream)
}

pub(crate) fn behind_a_gate(to: SocketAddr, gated: Gated) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for client in listener.incoming().map_while(Result::ok) {
            gated.wait();
            let upstream = TcpStream::connect(to).unwrap();
            thread::spawn(move || relay(client, upstream));
        }
    });
    addr
}

fn relay(client: TcpStream, upstream: TcpStream) -> io::Result<()> {
    let mut client_read = client.try_clone()?;
    let mut upstream_write = upstream.try_clone()?;
    let forward = thread::spawn(move || {
        let _ = io::copy(&mut client_read, &mut upstream_write);
        let _ = upstream_write.shutdown(Shutdown::Both);
    });
    let (mut upstream_read, mut client_write) = (upstream, client);
    let _ = io::copy(&mut upstream_read, &mut client_write);
    let _ = client_write.shutdown(Shutdown::Both);
    let _ = forward.join();
    Ok(())
}
