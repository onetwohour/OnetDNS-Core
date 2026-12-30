use super::*;
use onetdns_proto::Name;

#[test]
fn trace_lines_escape_control_characters_from_remote_names() {
    let remote = Name::from_labels(vec![b"a\nforged\x1b[2J".to_vec(), b"test".to_vec()]).unwrap();
    let line = escaped_trace(format_args!("name={remote}"));
    assert_eq!(line, "name=a\\010forged\\027[2J.test.");
}
