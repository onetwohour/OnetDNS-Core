use super::*;
use std::net::Ipv4Addr;

use crate::answers;
use crate::testing::{answer_for, query};

#[test]
fn an_answer_an_http_cache_held_expires_that_much_sooner() {
    let request = query("cached.test");
    let mut answer = answer_for(&request, Ipv4Addr::new(192, 0, 2, 1));
    answer.answers[0].ttl = 300;
    let reply = Reply::Dns {
        message: answer.try_encode().unwrap(),
        age: 100,
    };
    let Ok(Ok(read)) = reply.read("DoH3", |answer| {
        answers(&request.questions[0], answer, None)
    }) else {
        panic!("맞는 답을 받지 않았습니다");
    };
    assert_eq!(read.answers[0].ttl, 200);
}
