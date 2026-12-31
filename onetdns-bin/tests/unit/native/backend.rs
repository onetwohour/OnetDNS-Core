use super::*;
use onetdns_proto::Name;

#[test]
fn a_forwarded_answer_carries_the_id_of_its_request_and_claims_nothing() {
    let request = Message::query(7, Name::from_str("www.example").unwrap(), ApRt::A);
    let mut answer = request.clone();
    answer.header.id = 8;
    answer.header.response = true;
    answer.header.authentic_data = true;
    answer.header.authoritative = true;
    let header = forwarded_answer(&request, answer).header;
    assert_eq!(header.id, 7);
    assert!(!header.authentic_data && !header.authoritative);
}
