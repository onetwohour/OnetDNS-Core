//! Loopback sockets for tests, with deadlines. Tests exchange real bytes with the code under test,
//! and without a deadline a defect that leaves both ends waiting hangs the test until the CI time
//! limit, with nothing to say which test or why.

use std::net::{TcpListener, TcpStream, ToSocketAddrs};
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

fn arm(stream: TcpStream) -> TcpStream {
    stream.set_read_timeout(Some(DEADLINE)).unwrap();
    stream.set_write_timeout(Some(DEADLINE)).unwrap();
    stream
}
