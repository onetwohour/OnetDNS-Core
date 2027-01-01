use std::path::Path;

use onetdns_core::fs::{atomic_write_private, read_regular_text};
use zeroize::Zeroizing;

/// Clients trust the public key derived from it, so a corrupt file is never replaced.
pub(super) fn load_or_create(
    config_path: Option<&Path>,
    file_name: &str,
    key: &str,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let folder = config_path.and_then(Path::parent).ok_or_else(|| {
        format!("There is no configuration file path to store the {key} key, so its listener does not start; this keeps the key from changing on restart")
    })?;
    let path = folder.join(file_name);
    match read_regular_text(&path) {
        Ok(text) => {
            let text = Zeroizing::new(text);
            return read(&text).ok_or_else(|| {
                format!(
                    "{key} key file is corrupted ({}); it is not replaced automatically so that clients that trust the current public key keep working. Delete it to make a new key",
                    path.display()
                )
            });
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "Could not read the {key} key file ({}): {error}",
                path.display()
            ))
        }
    }
    create(&path).map_err(|error| {
        format!(
            "Could not save the {key} key to a file ({}): {error}. Its listener does not start because the key could not be kept across restarts",
            path.display()
        )
    })
}

fn read(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(onetdns_core::from_hex(text.trim())?);
    let mut seed = Zeroizing::new([0; 32]);
    (bytes.len() == seed.len()).then(|| seed.copy_from_slice(&bytes))?;
    Some(seed)
}

fn create(path: &Path) -> std::io::Result<Zeroizing<[u8; 32]>> {
    let mut seed = Zeroizing::new([0; 32]);
    onetdns_core::fill_random(&mut *seed);
    // Sized up front: growing would leave a copy of the key in freed memory.
    let mut hex = Zeroizing::new(String::with_capacity(2 * seed.len()));
    onetdns_core::push_hex(&mut hex, &*seed);
    atomic_write_private(path, hex.as_bytes())?;
    Ok(seed)
}

#[cfg(test)]
#[path = "../../tests/unit/transport/key_file.rs"]
mod tests;
