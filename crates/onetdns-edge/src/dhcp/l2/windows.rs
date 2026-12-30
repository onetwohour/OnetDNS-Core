use super::*;
use std::os::windows::io::{AsRawSocket, RawSocket};

const NO_ERROR: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_NO_DATA: u32 = 232;
const MIB_IPNET_TYPE_STATIC: u32 = 4;
const IPPROTO_IP: i32 = 0;
const IP_UNICAST_IF: i32 = 31;
const SOCKET_ERROR: i32 = -1;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct MibIpNetRow {
    index: u32,
    physical_length: u32,
    physical: [u8; 8],
    address: u32,
    kind: u32,
}

#[repr(C)]
struct MibIpNetTable {
    count: u32,
    rows: [MibIpNetRow; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibIpAddrRow {
    address: u32,
    index: u32,
    mask: u32,
    broadcast: u32,
    reassembly_size: u32,
    unused: u16,
    kind: u16,
}

#[repr(C)]
struct MibIpAddrTable {
    count: u32,
    rows: [MibIpAddrRow; 1],
}

#[link(name = "iphlpapi")]
#[allow(non_snake_case)]
unsafe extern "system" {
    fn GetIpNetTable(table: *mut MibIpNetTable, size: *mut u32, ordered: i32) -> u32;
    fn GetIpAddrTable(table: *mut MibIpAddrTable, size: *mut u32, ordered: i32) -> u32;
    fn CreateIpNetEntry(row: *const MibIpNetRow) -> u32;
    fn SetIpNetEntry(row: *const MibIpNetRow) -> u32;
    fn DeleteIpNetEntry(row: *const MibIpNetRow) -> u32;
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn getsockopt(
        socket: RawSocket,
        level: i32,
        option: i32,
        value: *mut i8,
        length: *mut i32,
    ) -> i32;
    fn setsockopt(socket: RawSocket, level: i32, option: i32, value: *const i8, length: i32)
        -> i32;
    fn WSAGetLastError() -> i32;
}

fn error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX))
}

fn socket_error() -> io::Error {
    // SAFETY: WSAGetLastError only returns the calling thread's error code.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

/// Copies an IP Helper count-plus-rows table into an owned vector, with bounds checks.
fn table_rows<Row: Copy>(
    mut read: impl FnMut(*mut std::ffi::c_void, *mut u32) -> u32,
) -> io::Result<Vec<Row>> {
    let mut size = 0u32;
    let first = read(std::ptr::null_mut(), &mut size);
    if first == ERROR_NO_DATA {
        return Ok(Vec::new());
    }
    if first != ERROR_INSUFFICIENT_BUFFER && first != NO_ERROR {
        return Err(error(first));
    }
    let row_offset = std::mem::size_of::<u32>().div_ceil(std::mem::align_of::<Row>())
        * std::mem::align_of::<Row>();
    for _ in 0..3 {
        let bytes = usize::try_from(size)
            .ok()
            .filter(|value| *value >= row_offset)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Windows IP Helper table size is invalid",
                )
            })?;
        let words = bytes.div_ceil(std::mem::size_of::<usize>());
        let mut storage = vec![0usize; words];
        let table = storage.as_mut_ptr().cast::<std::ffi::c_void>();
        let mut actual = size;
        let result = read(table, &mut actual);
        if result == ERROR_NO_DATA {
            return Ok(Vec::new());
        }
        if result == ERROR_INSUFFICIENT_BUFFER {
            size = actual;
            continue;
        }
        if result != NO_ERROR {
            return Err(error(result));
        }
        // SAFETY: After the API succeeds, at least the 4-byte count is initialized.
        let count = unsafe { *table.cast::<u32>() as usize };
        let required = count
            .checked_mul(std::mem::size_of::<Row>())
            .and_then(|value| value.checked_add(row_offset))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Windows IP Helper table has too many entries",
                )
            })?;
        if required > usize::try_from(actual).unwrap_or(0)
            || required > storage.len() * std::mem::size_of::<usize>()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows IP Helper table is truncated",
            ));
        }
        let rows = (table as *const u8).wrapping_add(row_offset).cast::<Row>();
        let mut output = Vec::with_capacity(count);
        for item in 0..count {
            // SAFETY: The checked range above covers all `count` rows.
            output.push(unsafe { *rows.add(item) });
        }
        return Ok(output);
    }
    Err(io::Error::new(
        io::ErrorKind::Interrupted,
        "Windows IP Helper table kept growing while being read",
    ))
}

fn existing(index: u32, address: u32) -> io::Result<Option<MibIpNetRow>> {
    table_rows::<MibIpNetRow>(|table, size| {
        // SAFETY: table_rows guarantees the buffer's lifetime and size.
        unsafe { GetIpNetTable(table.cast(), size, 0) }
    })
    .map(|rows| {
        rows.into_iter()
            .find(|row| row.index == index && row.address == address)
    })
}

fn interface_for(server_ip: Ipv4Addr) -> io::Result<u32> {
    let address = u32::from_ne_bytes(server_ip.octets());
    table_rows::<MibIpAddrRow>(|table, size| {
        // SAFETY: table_rows guarantees the buffer's lifetime and size.
        unsafe { GetIpAddrTable(table.cast(), size, 0) }
    })?
    .into_iter()
    .find(|row| row.address == address)
    .map(|row| row.index)
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("DHCP server address {server_ip} is not on any local interface"),
        )
    })
}

struct NeighborGuard {
    temporary: MibIpNetRow,
    previous: Option<MibIpNetRow>,
}

impl Drop for NeighborGuard {
    fn drop(&mut self) {
        let current = match existing(self.temporary.index, self.temporary.address) {
            Ok(current) => current,
            Err(error) => {
                onetdns_core::warn!(
                    event = "dhcp4.neighbor_restore_check_failed",
                    ip = %Ipv4Addr::from(self.temporary.address.to_ne_bytes()),
                    interface = self.temporary.index,
                    %error,
                    "Could not check who owns the Windows ARP entry after an initial DHCP unicast; leaving it alone"
                );
                return;
            }
        };
        if !current.is_some_and(|row| {
            let length = usize::try_from(row.physical_length).unwrap_or(usize::MAX);
            row.index == self.temporary.index
                && row.address == self.temporary.address
                && row.kind == self.temporary.kind
                && row.physical_length == self.temporary.physical_length
                && length <= row.physical.len()
                && row.physical[..length] == self.temporary.physical[..length]
        }) {
            return;
        }
        // SAFETY: Both functions only read a fully initialized MIB_IPNETROW.
        let result = unsafe {
            match self.previous {
                Some(previous) => SetIpNetEntry(&raw const previous),
                None => DeleteIpNetEntry(&raw const self.temporary),
            }
        };
        if result != NO_ERROR {
            onetdns_core::warn!(
                event = "dhcp4.neighbor_restore_failed",
                ip = %Ipv4Addr::from(self.temporary.address.to_ne_bytes()),
                interface = self.temporary.index,
                error = %error(result),
                "Could not restore the Windows ARP entry after an initial DHCP unicast"
            );
        }
    }
}

struct InterfaceGuard {
    socket: RawSocket,
    previous: u32,
}

impl Drop for InterfaceGuard {
    fn drop(&mut self) {
        let previous = self.previous.to_be();
        // SAFETY: The raw socket does not outlive the UdpSocket, and the option is a 4-byte
        // DWORD.
        if unsafe {
            setsockopt(
                self.socket,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&raw const previous).cast(),
                i32::try_from(std::mem::size_of::<u32>()).expect("The size of DWORD fits in i32"),
            )
        } == SOCKET_ERROR
        {
            onetdns_core::warn!(
                event = "dhcp4.interface_restore_failed",
                interface = self.previous,
                error = %socket_error(),
                "Could not restore the Windows outgoing interface after an initial DHCP unicast"
            );
        }
    }
}

fn current_interface(socket: RawSocket) -> io::Result<u32> {
    let mut previous = 0u32;
    let mut length =
        i32::try_from(std::mem::size_of::<u32>()).expect("The size of DWORD fits in i32");
    // SAFETY: `previous` and `length` are valid output buffers for a 4-byte socket option.
    if unsafe {
        getsockopt(
            socket,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&raw mut previous).cast(),
            &mut length,
        )
    } == SOCKET_ERROR
    {
        return Err(socket_error());
    }
    if length != i32::try_from(std::mem::size_of::<u32>()).expect("The size of DWORD fits in i32") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows IP_UNICAST_IF value has an invalid size",
        ));
    }
    Ok(previous)
}

fn select_interface(socket: &UdpSocket, index: u32) -> io::Result<InterfaceGuard> {
    if index == 0 || index > 0x00ff_ffff {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows IPv4 interface index does not fit in 24 bits",
        ));
    }
    let socket = socket.as_raw_socket();
    let previous = current_interface(socket)?;
    let network_index = index.to_be();
    // SAFETY: `network_index` is the network-byte-order DWORD the API requires.
    if unsafe {
        setsockopt(
            socket,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&raw const network_index).cast(),
            i32::try_from(std::mem::size_of::<u32>()).expect("The size of DWORD fits in i32"),
        )
    } == SOCKET_ERROR
    {
        return Err(socket_error());
    }
    Ok(InterfaceGuard { socket, previous })
}

fn pin(index: u32, target_ip: Ipv4Addr, target_mac: [u8; 6]) -> io::Result<NeighborGuard> {
    let address = u32::from_ne_bytes(target_ip.octets());
    let previous = existing(index, address)?;
    let mut physical = [0u8; 8];
    physical[..6].copy_from_slice(&target_mac);
    let temporary = MibIpNetRow {
        index,
        physical_length: 6,
        physical,
        address,
        kind: MIB_IPNET_TYPE_STATIC,
    };
    // SAFETY: `temporary` is a MIB_IPNETROW with every field the API requires filled in.
    let result = unsafe {
        if previous.is_some() {
            SetIpNetEntry(&raw const temporary)
        } else {
            CreateIpNetEntry(&raw const temporary)
        }
    };
    if result != NO_ERROR {
        return Err(error(result));
    }
    Ok(NeighborGuard {
        temporary,
        previous,
    })
}

pub(super) fn send(
    socket: &UdpSocket,
    server_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
    target_mac: [u8; 6],
    payload: &[u8],
) -> io::Result<()> {
    let interface = interface_for(server_ip)?;
    let _neighbor = pin(interface, target_ip, target_mac)?;
    let _interface = select_interface(socket, interface)?;
    let sent = socket.send_to(payload, (target_ip, 68))?;
    if sent != payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "DHCP UDP reply was only partly sent",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/unit/dhcp/l2/windows.rs"]
mod tests;
