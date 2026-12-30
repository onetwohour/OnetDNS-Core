//! Device vendors by hardware address. IEEE assigns blocks of 24 (MA-L), 28 (MA-M) and 36 (MA-S)
//! leading bits, and a block inside a wider one belongs to its own vendor.

use std::collections::HashMap;
use std::path::Path;

use onetdns_core::fs::read_text_limited;

const MAX_VENDOR_DB_FILE: u64 = 16 * 1024 * 1024;
const MAX_VENDOR_ENTRIES: usize = 200_000;

/// Common vendors are known without a file.
const BUILTIN_OUI: &[(u32, &str)] = &[
    (0x00_0C_29, "VMware"),
    (0x00_50_56, "VMware"),
    (0x00_1C_14, "VMware"),
    (0x08_00_27, "VirtualBox"),
    (0x52_54_00, "QEMU/KVM"),
    (0x00_15_5D, "Microsoft (Hyper-V)"),
    (0x00_50_F2, "Microsoft"),
    (0xB8_27_EB, "Raspberry Pi"),
    (0xDC_A632, "Raspberry Pi"),
    (0xE4_5F_01, "Raspberry Pi"),
    (0x00_00_0C, "Cisco"),
    (0x00_14_51, "Apple"),
    (0x00_17_F2, "Apple"),
    (0x3C_07_54, "Apple"),
    (0x00_A0_C9, "Intel"),
    (0x00_1B_21, "Intel"),
    (0x00_23_D7, "Samsung"),
    (0x24_0A_C4, "Espressif"),
    (0xA4_CF_12, "Espressif"),
    (0xFC_A1_83, "Amazon"),
    (0x00_E0_FC, "Huawei"),
    (0x28_6C_07, "Xiaomi"),
    (0x00_18_8B, "Dell"),
    (0x00_30_6E, "HP"),
    (0x04_18_D6, "Ubiquiti"),
    (0x2C_30_33, "Netgear"),
    (0x00_E0_4C, "Realtek"),
    (0x3C_5A_B4, "Google"),
    (0x50_C7_BF, "TP-Link"),
];

pub struct VendorDb {
    /// Keyed by `Block::key`.
    blocks: HashMap<u64, Box<str>>,
    /// The block lengths present, longest first, so a lookup finds the narrowest block.
    lengths: Vec<u32>,
}

impl VendorDb {
    pub fn builtin() -> Self {
        let mut db = VendorDb {
            blocks: HashMap::new(),
            lengths: Vec::new(),
        };
        for &(oui, name) in BUILTIN_OUI {
            db.insert(Block::oui(u64::from(oui)), name);
        }
        db
    }

    /// Built-in entries plus the file's; built-in only when the file cannot be read.
    pub fn load(path: Option<&str>) -> Self {
        let mut db = Self::builtin();
        let Some(p) = path else { return db };
        match read_text_limited(Path::new(p), MAX_VENDOR_DB_FILE) {
            Ok(text) => {
                let n = db.read(&text);
                onetdns_core::info!(event = "mac.vendor_db_loaded", path = %p, entries = n, "Loaded the MAC vendor database");
            }
            Err(e) => {
                onetdns_core::warn!(event = "mac.vendor_db_fallback", path = %p, error = %e, "Could not read the MAC vendor database; using the built-in list")
            }
        }
        db
    }

    /// Adds the blocks the text names and returns how many.
    fn read(&mut self, text: &str) -> usize {
        let mut n = 0;
        for (block, name) in Blocks::new(text).take(MAX_VENDOR_ENTRIES) {
            self.insert(block, name);
            n += 1;
        }
        n
    }

    fn insert(&mut self, block: Block, name: &str) {
        if !self.lengths.contains(&block.bits) {
            self.lengths.push(block.bits);
            self.lengths.sort_unstable_by(|a, b| b.cmp(a));
        }
        self.blocks.insert(block.key(), name.into());
    }

    /// Whether `mac` is one a phone or computer made up for privacy: locally administered, and in
    /// no block this database names, as a virtual machine's may be.
    pub fn is_random(&self, mac: [u8; 6]) -> bool {
        onetdns_core::mac::locally_administered(mac) && self.lookup(mac).is_none()
    }

    pub fn lookup(&self, mac: [u8; 6]) -> Option<&str> {
        let [a, b, c, d, e, f] = mac;
        let address = u64::from_be_bytes([0, 0, a, b, c, d, e, f]);
        self.lengths.iter().find_map(|&bits| {
            let block = Block {
                prefix: address >> (48 - bits),
                bits,
            };
            self.blocks.get(&block.key()).map(|name| &**name)
        })
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }
}

/// The leading `bits` of a 48-bit hardware address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Block {
    prefix: u64,
    bits: u32,
}

impl Block {
    /// IEEE assigns no block wider than 24 bits, and a 48-bit block is one address.
    fn new(prefix: u64, bits: u32) -> Option<Self> {
        (24..=48).contains(&bits).then_some(Block { prefix, bits })
    }

    fn oui(oui: u64) -> Self {
        Block {
            prefix: oui,
            bits: 24,
        }
    }

    /// The length sits above the 48 address bits, so blocks of every length share one map.
    fn key(self) -> u64 {
        (u64::from(self.bits) << 48) | self.prefix
    }
}

/// The blocks a vendor file names, in order: from IEEE's registry text (`oui.txt`, `mam.txt`,
/// `oui36.txt`), Wireshark's `manuf`, or lines of a prefix and a name.
struct Blocks<'a> {
    lines: std::str::Lines<'a>,
    /// The OUI of an IEEE `(hex)` line, until its `(base 16)` line tells whether the vendor has
    /// all of it or a range inside it.
    parent: Option<(u64, &'a str)>,
}

impl<'a> Blocks<'a> {
    fn new(text: &'a str) -> Self {
        Blocks {
            lines: text.lines(),
            parent: None,
        }
    }
}

impl<'a> Iterator for Blocks<'a> {
    type Item = (Block, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        for line in self.lines.by_ref() {
            // IEEE indents the address under each entry.
            if line.starts_with(|c: char| c.is_whitespace() || c == '#') {
                continue;
            }
            let (token, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            let rest = rest.trim();
            let found = if let Some(name) = rest.strip_prefix("(hex)") {
                let Some(parent) = oui(token) else { continue };
                // A parent that no `(base 16)` line narrowed is all the vendor's.
                self.parent
                    .replace((parent, name.trim()))
                    .map(|(oui, name)| (Block::oui(oui), name))
            } else if let Some(name) = rest.strip_prefix("(base 16)") {
                narrow(self.parent.take(), token).map(|block| (block, name.trim()))
            } else {
                listed(token, rest)
            };
            if let Some(found) = found.filter(|(_, name)| !name.is_empty()) {
                return Some(found);
            }
        }
        self.parent
            .take()
            .map(|(oui, name)| (Block::oui(oui), name))
            .filter(|(_, name)| !name.is_empty())
    }
}

/// An IEEE `(base 16)` line: the whole OUI, or a range under the parent whose fixed leading
/// digits extend it.
fn narrow(parent: Option<(u64, &str)>, token: &str) -> Option<Block> {
    let Some((low, high)) = token.split_once('-') else {
        return oui(token).map(Block::oui);
    };
    let ((parent, _), low, high) = (parent?, oui(low)?, oui(high)?);
    let free = (low ^ high).checked_ilog2().map_or(0, |bit| bit / 4 + 1);
    let mask = (1 << (4 * free)) - 1;
    if low & mask != 0 || high & mask != mask {
        return None;
    }
    Block::new(
        (parent << (24 - 4 * free)) | (low >> (4 * free)),
        48 - 4 * free,
    )
}

/// A Wireshark `manuf` line, `00:1B:C5:00:00:00/36<TAB>Converg<TAB>Converging Systems Inc.`, or
/// a prefix and a name.
fn listed<'a>(token: &str, rest: &'a str) -> Option<(Block, &'a str)> {
    let (digits, bits) = match token.split_once('/') {
        Some((digits, bits)) => (digits, Some(bits.parse().ok()?)),
        None => (token, None),
    };
    let (value, count) = hex(digits)?;
    let bits = bits.unwrap_or(4 * count);
    let block = Block::new(value >> (4 * count).checked_sub(bits)?, bits)?;
    // manuf gives a short name, then the full one.
    Some((block, rest.rsplit('\t').next()?.trim()))
}

/// Six hex digits, as IEEE writes an OUI.
fn oui(token: &str) -> Option<u64> {
    match hex(token)? {
        (oui, 6) => Some(oui),
        _ => None,
    }
}

/// Hex digits with any colons, hyphens or dots between them: the value and how many digits.
fn hex(token: &str) -> Option<(u64, u32)> {
    let (mut value, mut count) = (0u64, 0);
    for c in token.chars() {
        match c.to_digit(16) {
            Some(digit) if count < 12 => {
                value = (value << 4) | u64::from(digit);
                count += 1;
            }
            None if matches!(c, ':' | '-' | '.') => {}
            _ => return None,
        }
    }
    Some((value, count))
}

#[cfg(test)]
#[path = "../../../tests/unit/os/mac/vendors.rs"]
mod tests;
