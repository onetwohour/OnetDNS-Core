use super::*;
use crate::conn::testing::{test_tls13_connection, NoIo};

#[test]
fn tls_stream_empty_io_is_side_effect_free() {
    let mut stream = TlsStream::new(test_tls13_connection(), NoIo);
    assert_eq!(stream.read(&mut []).unwrap(), 0);
    assert_eq!(stream.write(&[]).unwrap(), 0);
}

#[test]
fn a_failed_wait_keeps_its_reason() {
    struct Stalled;
    impl Read for Stalled {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::TimedOut.into())
        }
    }
    impl Write for Stalled {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut stream = TlsStream::new(test_tls13_connection(), Stalled);
    let read = stream.read(&mut [0; 1]).unwrap_err();
    assert_eq!(read.kind(), io::ErrorKind::TimedOut);
    let written = stream.write(b"x").unwrap_err();
    assert_eq!(written.kind(), io::ErrorKind::BrokenPipe);
}
