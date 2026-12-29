//! Loopback sockets for tests, with deadlines. Tests exchange real bytes with the code under test,
//! and without a deadline a defect that leaves both ends waiting hangs the test until the CI time
//! limit, with nothing to say which test or why.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Past it, a stalled peer fails the test instead of hanging it. It outlasts the slowest exchange
/// the tests make: a password check in a debug build on a busy machine.
const DEADLINE: Duration = Duration::from_secs(60);

/// A connection whose reads and writes fail past `DEADLINE`. A test that needs a shorter one sets
/// it again on the returned socket.
pub fn deadline_connect(addr: impl ToSocketAddrs) -> TcpStream {
    arm(TcpStream::connect(addr).expect("connecting to the test peer"))
}

/// The next connection, armed like `deadline_connect`'s. Panics when none comes within `DEADLINE`,
/// as when the peer failed before it connected.
pub fn deadline_accept(listener: &TcpListener) -> TcpStream {
    let waiting = crate::poll::readable(listener, DEADLINE).expect("waiting for the test peer");
    assert!(waiting, "the test peer did not connect");
    arm(listener.accept().expect("accepting the test peer").0)
}

/// A loopback peer for one connection: it sends `response` once the request starts arriving, and
/// reads the rest until the caller closes.
pub fn answer_once(response: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("binding the test peer");
    let addr = listener.local_addr().expect("the test peer's address");
    std::thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        let mut request = [0u8; 4096];
        if stream.read(&mut request).is_ok() {
            let _ = stream.write_all(response);
        }
        while stream.read(&mut request).is_ok_and(|read| read > 0) {}
    });
    addr
}

fn arm(stream: TcpStream) -> TcpStream {
    stream.set_read_timeout(Some(DEADLINE)).unwrap();
    stream.set_write_timeout(Some(DEADLINE)).unwrap();
    stream
}
