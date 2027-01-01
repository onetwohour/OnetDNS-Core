use super::*;

#[test]
fn the_directory_goes_even_when_the_test_fails() {
    let kept = std::panic::catch_unwind(|| {
        let scratch = ScratchDir::new();
        std::fs::write(scratch.join("file"), b"x").unwrap();
        let path = scratch.to_path_buf();
        std::panic::panic_any(path);
    })
    .unwrap_err();
    let path = kept.downcast::<PathBuf>().unwrap();
    assert!(!path.try_exists().unwrap(), "{}", path.display());
}
