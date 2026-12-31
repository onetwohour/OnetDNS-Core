use std::path::Path;

use super::install::Install;

pub(super) fn install_in(dir: &Path) -> Install {
    let name = if cfg!(windows) {
        "OnetDNS.exe"
    } else {
        "OnetDNS"
    };
    Install::at(dir.join(name)).expect("설치 경로")
}
