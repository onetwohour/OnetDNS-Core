use super::*;
use crate::update::testing::install_in;

pub(in crate::update) const NEW: &[u8] = b"new executable";
pub(in crate::update) const OLD: &[u8] = b"old executable";

pub(super) fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

pub(super) fn installed_in(scratch: &std::path::Path) -> &'static Install {
    Box::leak(Box::new(install_in(scratch)))
}

pub(in crate::update) fn swapped(scratch: &std::path::Path, state: State) -> &'static Install {
    let install = installed_in(scratch);
    std::fs::write(install.path(), NEW).expect("설치 경로");
    std::fs::write(install.previous(), OLD).expect(".previous");
    let record = Record {
        state,
        from: VERSION.to_string(),
        to: VERSION.to_string(),
        from_sha256: sha256(OLD),
        to_sha256: sha256(NEW),
        reason: (state == State::Reverted).then(|| "earlier".to_string()),
    };
    std::fs::write(install.record_path(), record.encode()).expect("기록");
    install
}

pub(in crate::update) fn start(install: &'static Install) -> Startup {
    process(install, &mut || panic!("잠금을 기다릴 일이 없습니다"))
}

pub(crate) fn on_trial(scratch: &std::path::Path) -> Trial {
    match start(swapped(scratch, State::Pending)) {
        Startup::Trial(trial) => trial,
        _ => panic!("시험을 시작해야 합니다"),
    }
}

pub(in crate::update) fn stored(install: &Install) -> Option<Record> {
    install
        .read_record()
        .expect("기록 읽기")
        .and_then(|text| Record::parse(&text))
}
