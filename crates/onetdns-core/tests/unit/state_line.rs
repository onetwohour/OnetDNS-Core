use super::options;

#[test]
fn options_skip_names_they_do_not_know() {
    fn read(line: &str) -> Option<[Option<&str>; 2]> {
        options(line.split_whitespace(), ["hostname", "boot"])
    }
    assert_eq!(read(""), Some([None, None]));
    assert_eq!(read("hostname=tv"), Some([Some("tv"), None]));
    assert_eq!(
        read("later=1 boot=pxe.0 hostname=a=b"),
        Some([Some("a=b"), Some("pxe.0")])
    );
    assert_eq!(read("hostname="), Some([Some(""), None]));
    assert_eq!(read("later=1 later=2"), Some([None, None]));
    assert_eq!(read("tv"), None, "a value without a name");
    for twice in ["hostname=a hostname=b", "hostname=a hostname=a"] {
        assert_eq!(read(twice), None, "a name given twice");
    }
    assert_eq!(options("x=1".split_whitespace(), []), Some([]));
    assert_eq!(options("x".split_whitespace(), []), None);
}
