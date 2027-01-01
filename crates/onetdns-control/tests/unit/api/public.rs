use super::*;

use crate::api::testing::raw_control_request;

#[test]
fn the_tab_icon_is_served_without_authentication() {
    let response = raw_control_request(b"GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "탭 아이콘이 인증을 요구함: {}",
        response.lines().next().unwrap_or_default()
    );
    assert!(
        response.contains("content-type: image/svg+xml"),
        "탭 아이콘 형식이 잘못됨: {response}"
    );
}

#[test]
fn acme_challenge_answers_any_host_but_other_paths_do_not() {
    set_acme_http01("hosttoken", "hosttoken.thumb");
    let answer = raw_control_request(
        b"GET /.well-known/acme-challenge/hosttoken HTTP/1.1\r\nHost: a1.example\r\n\r\n",
    );
    clear_acme_http01("hosttoken");
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
    assert!(answer.ends_with("hosttoken.thumb"), "{answer}");
    let other = raw_control_request(b"GET /v1/auth HTTP/1.1\r\nHost: a1.example\r\n\r\n");
    assert!(
        other.starts_with("HTTP/1.1 421 Misdirected Request"),
        "{other}"
    );
}
