use super::*;

#[test]
/// The supervisor polls its channel without waiting, and a successor watches its link for the
/// predecessor letting go.
fn a_nonblocking_read_does_not_wait_and_a_closed_peer_is_seen() {
    let (ours, theirs) = pair().unwrap();
    ours.set_nonblocking(true).unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(
        ours.read(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(!ours.peer_closed());
    theirs.write_all(b"ab").unwrap();
    drop(theirs);
    assert!(!ours.peer_closed(), "what it sent is still unread");
    assert_eq!(ours.read(&mut buf).unwrap(), 2);
    assert!(ours.try_clone().unwrap().peer_closed());
    assert_eq!(ours.read(&mut buf).unwrap(), 0);
}

#[test]
/// A deadline less than a millisecond away waits zero milliseconds, which Windows reports as
/// an operation still running rather than as a timeout.
fn a_wait_shorter_than_a_millisecond_times_out() {
    let (ours, _theirs) = pair().unwrap();
    ours.set_read_timeout(Some(Duration::from_micros(500)))
        .unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(
        ours.read(&mut buf).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}
