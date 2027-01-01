use super::*;

use crate::admission::{Socket, CONNECTION_BYTES};
use crate::memory::Share;
use crate::places::Room;

#[test]
fn connections_borrow_what_other_holders_leave() {
    use Holder::*;
    for holder in [
        SharedCacheWrites,
        Connections,
        ControlRequests,
        ControlConnections,
        UpstreamResponses,
        HandshakeMessages,
        QueryLogWrites,
        ClusterState,
    ] {
        let lender = Share::new(holder.budget().clone());
        let before = client_memory();
        assert!(lender.resize(0, CONNECTION_BYTES));
        assert_eq!(client_memory(), before - CONNECTION_BYTES, "{holder:?}");
    }
    let lent = client_memory() - OpenConnections.bytes();
    assert_eq!(lent, 9 * OpenConnections.bytes());

    let contents = clients().share();
    assert!(contents.resize(0, CONNECTION_BYTES));
    assert_eq!(
        client_memory() - OpenConnections.bytes(),
        lent - CONNECTION_BYTES
    );

    let managers = managers();
    let before = client_memory();
    let _place = managers.try_acquire(Socket::Own).unwrap();
    assert_eq!(client_memory(), before - 2 * CONNECTION_BYTES);
    assert!(Arc::ptr_eq(
        managers.share().budget(),
        ControlConnections.budget()
    ));

    let connections = (4 * EXCHANGE_BYTES).div_ceil(CONNECTION_BYTES);
    let _places: Vec<_> = (0..connections)
        .map(|_| clients().try_acquire(Socket::Shared).unwrap())
        .collect();
    let held = connections * CONNECTION_BYTES;
    let whole = Exchanges.with_lent(OpenConnections, held) / EXCHANGE_BYTES;
    let room = Room::of(&EXCHANGES);
    assert!(!room.fits(whole / 2 + 1));
    assert!(room.fits(whole / 2));
}

#[test]
fn exchanges_and_connections_never_take_each_others_part() {
    let part = Holder::Exchanges.bytes();
    let connections = Holder::OpenConnections;
    let alone = Holder::Exchanges.with_lent(connections, 0);
    assert!(alone > 2 * part);
    assert_eq!(
        Holder::Exchanges.with_lent(connections, connections.bytes()),
        alone - part
    );
    assert_eq!(Holder::Exchanges.with_lent(connections, usize::MAX), part);
}
