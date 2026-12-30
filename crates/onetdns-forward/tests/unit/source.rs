use super::*;

#[test]
fn noting_a_label_reuses_the_thread_buffer() {
    note_response_source("tls://dns.example");
    let first = take_response_source();
    let Some(ResponseSource::Label(label)) = &first else {
        panic!("레이블이 기록되지 않았다");
    };
    let buffer = label.as_ptr();
    drop(first);
    note_response_source("udp");
    let Some(ResponseSource::Label(label)) = take_response_source() else {
        panic!("레이블이 기록되지 않았다");
    };
    assert_eq!(&*label, "udp");
    assert_eq!(
        label.as_ptr(),
        buffer,
        "두 번째 기록이 버퍼를 새로 할당했다"
    );
}
