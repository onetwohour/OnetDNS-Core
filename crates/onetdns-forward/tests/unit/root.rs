use super::*;

#[test]
/// The OPT TTL holds the extended rcode and flags, not a lifetime.
fn the_age_an_http_cache_gave_comes_off_every_ttl_but_opt() {
    use onetdns_proto::{Edns, Name, RData, Record};
    let name = Name::from_str("www.example").unwrap();
    let mut answer = Message::query(0, name.clone(), RecordType::A);
    answer.answers.push(Record::new(
        name.clone(),
        600,
        RData::A([192, 0, 2, 1].into()),
    ));
    answer.authorities.push(Record::new(
        name.clone(),
        100,
        RData::A([192, 0, 2, 2].into()),
    ));
    let edns = Edns {
        dnssec_ok: true,
        ..Edns::default()
    };
    answer.additionals.push(edns.try_to_record().unwrap());
    let opt_ttl = answer.additionals[0].ttl;
    age_answer(&mut answer, 250);
    assert_eq!(
        (answer.answers[0].ttl, answer.authorities[0].ttl),
        (350, 0),
        "HTTP 캐시가 들고 있던 시간을 TTL 에서 빼지 않았습니다"
    );
    assert_eq!(answer.additionals[0].ttl, opt_ttl);
}
