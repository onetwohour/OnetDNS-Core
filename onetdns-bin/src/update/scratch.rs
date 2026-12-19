//! Install paths for update tests.

use std::path::Path;

use super::install::Install;

/// The install path in `dir`. No files are created.
pub(super) fn install_in(dir: &Path) -> Install {
    let name = if cfg!(windows) {
        "OnetDNS.exe"
    } else {
        "OnetDNS"
    };
    Install::at(dir.join(name)).expect("설치 경로")
}
