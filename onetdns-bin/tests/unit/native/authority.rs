use super::tsig::unsigned_tsig_error_response;
use super::*;
use crate::native::response::edns_error_resp;
use crate::native::testing::{ctx, q, shaped_server};

use onetdns_proto::{Edns, Message, ResponseCode};
use onetdns_runtime::Handler;

#[test]
/// RFC 6891: with an OPT in the request the response carries one too. Dropping it makes the
/// peer assume no EDNS and fall back to 512 bytes for every later query.
fn protocol_error_responses_echo_the_request_opt() {
    let server = shaped_server(true);

    let with_edns = |mut request: Message| {
        let mut edns = Edns::default();
        edns.udp_payload = 1232;
        request.additionals.push(edns.try_to_record().unwrap());
        request
    };

    let mut not_implemented = with_edns(q("opcode.example"));
    not_implemented.header.opcode = 2;
    let mut zero_questions = with_edns(q("qdcount.example"));
    zero_questions.questions.clear();
    let mut bad_update = with_edns(q("update.example"));
    bad_update.header.opcode = 5;
    let mut bad_notify = with_edns(q("notify.example"));
    bad_notify.header.opcode = 4;

    for (label, request, rcode) in [
        ("opcode 2", not_implemented, ResponseCode::NotImp.0),
        ("QDCOUNT 0", zero_questions, ResponseCode::FormErr.0),
        ("UPDATE zone question", bad_update, ResponseCode::FormErr.0),
        ("NOTIFY zone question", bad_notify, ResponseCode::FormErr.0),
    ] {
        let response = server.handle(&request, &ctx()).expect("오류 응답");
        assert_eq!(response.header.rcode, rcode, "{label}");
        assert!(
            response.opt().is_some(),
            "{label}: 요청 OPT를 그대로 돌려줘야 합니다"
        );
    }

    let mut plain = q("opcode.example");
    plain.header.opcode = 2;
    let response = server.handle(&plain, &ctx()).expect("EDNS 없는 오류 응답");
    assert!(
        response.opt().is_none(),
        "요청에 OPT가 없으면 응답에도 넣지 않습니다"
    );

    // TSIG errors follow the same rule, and the OPT must precede the TSIG for the signature to
    // cover it.
    let key =
        onetdns_dnssec::tsig::TsigKey::new(ApName::from_str("probe-key").unwrap(), vec![7u8; 32])
            .expect("테스트용 TSIG 키");
    let mut signed = with_edns(q("tsig.example"));
    onetdns_dnssec::tsig::sign_message(&mut signed, &key, 1_700_000_000, None).expect("요청 서명");
    let request_tsig = onetdns_dnssec::tsig::request_data(&signed).expect("요청 TSIG");
    let unsigned_error = unsigned_tsig_error_response(
        edns_error_resp(
            &signed,
            ResponseCode(9),
            crate::native::EdnsBuffer::default(),
        ),
        &request_tsig,
        onetdns_dnssec::tsig::UnsignedTsigError::BadKey,
    );
    assert!(
        unsigned_error.opt().is_some(),
        "TSIG BADKEY 응답도 요청 OPT를 그대로 돌려줘야 합니다"
    );
    let types: Vec<u16> = unsigned_error
        .additionals
        .iter()
        .map(|record| record.rtype.0)
        .collect();
    assert_eq!(types, vec![41, 250], "OPT가 TSIG보다 앞이어야 합니다");
}
