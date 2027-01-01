use super::*;

#[test]
fn updates_refuse_query_and_meta_types() {
    for meta in [0, 41, 128, 250, 252, 0xFFFF] {
        assert!(prohibited_update_type(RecordType(meta)), "{meta}");
    }
    for data in [1, 52, 255, 0xFF00] {
        assert!(!prohibited_update_type(RecordType(data)), "{data}");
    }
}
