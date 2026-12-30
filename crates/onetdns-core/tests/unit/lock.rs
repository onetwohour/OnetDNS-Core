use super::*;
use crate::test_scratch::ScratchDir;

#[test]
fn one_holder_at_a_time() {
    let dir = ScratchDir::new();
    let path = dir.join("held");
    let held = FileLock::try_new(&path)
        .unwrap()
        .expect("아무도 쥐지 않은 잠금을 쥐지 못했다");
    assert!(
        FileLock::try_new(&path).unwrap().is_none(),
        "쥔 잠금을 또 쥐었다"
    );
    drop(held);
    assert!(
        FileLock::try_new(&path).unwrap().is_some(),
        "놓은 잠금을 쥐지 못했다"
    );
}

#[test]
fn other_handles_neither_hold_the_lock_nor_are_kept_out() {
    let dir = ScratchDir::new();
    let path = dir.join("shared");
    let _other = File::create(&path).unwrap();
    let _held = FileLock::try_new(&path)
        .unwrap()
        .expect("다른 핸들이 연 파일의 잠금을 쥐지 못했다");
    File::open(&path).expect("잠금을 쥔 동안 다른 핸들이 파일을 열지 못했다");
}

#[cfg(unix)]
#[test]
/// A duplicate handle to the same open file stands in for a child that inherited it.
fn a_released_lock_ignores_inherited_handles() {
    let dir = ScratchDir::new();
    let path = dir.join("inherited");
    let held = FileLock::try_new(&path).unwrap().unwrap();
    let inherited = held._file.try_clone().unwrap();
    drop(held);
    assert!(
        FileLock::try_new(&path).unwrap().is_some(),
        "물려받은 핸들이 남아 놓은 잠금을 쥐지 못했다"
    );
    drop(inherited);
}
