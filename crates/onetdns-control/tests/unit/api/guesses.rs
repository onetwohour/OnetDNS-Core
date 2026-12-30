use super::*;

impl PasswordGuesses {
    /// Through the lookup a claim makes, so a replaced password reads as starting over.
    pub(crate) fn failures(&self, name: &[u8; 32], password: &[u8; 32]) -> u8 {
        self.0.lock_recover().account(name, password).failures
    }
}

const ALICE: [u8; 32] = [0xa1; 32];
const PASSWORD: [u8; 32] = [0xb2; 32];
const HOME: [u8; 32] = [0xc3; 32];
const ELSEWHERE: [u8; 32] = [0xd4; 32];

fn claim(guesses: &PasswordGuesses, network: &[u8; 32]) -> Turn {
    guesses.claim(&ALICE, Some(&PASSWORD), network)
}

fn fail(guesses: &PasswordGuesses, network: &[u8; 32], count: u8) {
    for _ in 0..count {
        assert_eq!(claim(guesses, network), Turn::Go, "한도 전에 잠겼습니다");
    }
}

fn sign_in(guesses: &PasswordGuesses, network: &[u8; 32]) {
    sign_in_remembering(guesses, network, usize::MAX);
}

fn sign_in_remembering(guesses: &PasswordGuesses, network: &[u8; 32], most: usize) {
    assert_eq!(claim(guesses, network), Turn::Go);
    guesses.succeeded(&ALICE, &PASSWORD, network, most);
}

#[test]
fn a_hundred_wrong_passwords_in_a_row_lock_the_password_until_it_is_replaced() {
    let guesses = PasswordGuesses::default();
    sign_in(&guesses, &HOME);
    fail(&guesses, &HOME, MAX_FAILURES);
    assert_eq!(claim(&guesses, &HOME), Turn::Locked);
    assert_eq!(claim(&guesses, &ELSEWHERE), Turn::Locked);
    assert_eq!(
        guesses.claim(&ALICE, Some(&[0xe5; 32]), &ELSEWHERE),
        Turn::Go,
        "새 비밀번호는 실패를 처음부터 세야 합니다"
    );
}

#[test]
fn only_a_network_that_signed_in_makes_the_last_attempt() {
    let guesses = PasswordGuesses::default();
    sign_in(&guesses, &HOME);
    fail(&guesses, &ELSEWHERE, MAX_FAILURES - 1);
    assert_eq!(
        claim(&guesses, &ELSEWHERE),
        Turn::Locked,
        "로그인한 적 없는 네트워크가 마지막 시도를 했습니다"
    );
    assert_eq!(
        claim(&guesses, &HOME),
        Turn::Go,
        "다른 곳의 실패 때문에 로그인한 적 있는 네트워크가 막혔습니다"
    );
    assert_eq!(
        claim(&guesses, &HOME),
        Turn::Locked,
        "로그인한 적 있는 네트워크의 실패도 같은 한도로 세야 합니다"
    );
}

#[test]
fn a_correct_password_forgets_the_wrong_ones() {
    let guesses = PasswordGuesses::default();
    sign_in(&guesses, &HOME);
    fail(&guesses, &ELSEWHERE, MAX_FAILURES - 1);
    sign_in(&guesses, &HOME);
    fail(&guesses, &ELSEWHERE, MAX_FAILURES - 1);
}

#[test]
fn a_name_that_is_not_an_account_answers_like_one() {
    let account = PasswordGuesses::default();
    sign_in(&account, &HOME);
    let stranger = PasswordGuesses::default();
    for _ in 0..=MAX_FAILURES {
        assert_eq!(
            stranger.claim(&ALICE, None, &ELSEWHERE),
            claim(&account, &ELSEWHERE),
            "계정이 없는 이름도 계정과 같은 답을 받아야 합니다"
        );
    }
}

#[test]
fn invented_names_stay_bounded_and_the_most_tried_one_stays() {
    let guesses = PasswordGuesses::default();
    let target = [0xff; 32];
    for _ in 0..2 {
        assert_eq!(guesses.claim(&target, None, &ELSEWHERE), Turn::Go);
    }
    for i in 0..2 * MAX_STRANGERS as u64 {
        let mut name = [0; 32];
        name[..8].copy_from_slice(&i.to_le_bytes());
        assert_eq!(guesses.claim(&name, None, &ELSEWHERE), Turn::Go);
    }
    let tables = guesses.0.lock_recover();
    assert_eq!(tables.strangers.len(), MAX_STRANGERS);
    assert_eq!(
        tables.strangers[&target].failures, 2,
        "실패가 많은 이름이 지어낸 이름에 밀려났습니다"
    );
}

#[test]
fn handed_over_guesses_keep_the_lock_the_count_and_the_networks() {
    const BOB: [u8; 32] = [0xb0; 32];
    const STRANGER: [u8; 32] = [0xee; 32];
    let before = PasswordGuesses::default();
    sign_in(&before, &HOME);
    fail(&before, &ELSEWHERE, MAX_FAILURES - 1);
    before.0.lock_recover().account(&BOB, &PASSWORD).failures = MAX_FAILURES;
    assert_eq!(before.claim(&STRANGER, None, &ELSEWHERE), Turn::Go);

    let after = PasswordGuesses::default();
    after.adopt(&before.export()).unwrap();
    assert_eq!(
        claim(&after, &ELSEWHERE),
        Turn::Locked,
        "넘겨받은 실패 횟수에 이어서 세야 합니다"
    );
    assert_eq!(
        claim(&after, &HOME),
        Turn::Go,
        "로그인한 적 있는 네트워크도 넘겨받아야 합니다"
    );
    assert_eq!(
        after.claim(&BOB, Some(&PASSWORD), &HOME),
        Turn::Locked,
        "잠긴 비밀번호는 프로세스가 바뀌어도 잠겨 있어야 합니다"
    );
    assert_eq!(
        after.0.lock_recover().strangers[&STRANGER].failures,
        1,
        "계정이 없는 이름의 기록도 넘겨받아야 합니다"
    );
}

#[test]
fn a_handed_over_state_that_deviates_is_rejected_whole() {
    let account = |failures: u8| {
        let mut out = String::from("{");
        push_digest(&mut out, "name", &ALICE);
        out.push(',');
        push_digest(&mut out, "password", &PASSWORD);
        let _ = write!(out, ",\"failures\":{failures},\"networks\":[]}}");
        out
    };
    let state =
        |accounts: &[String]| format!("{{\"accounts\":[{}],\"strangers\":[]}}", accounts.join(","));
    let guesses = PasswordGuesses::default();
    for (deviation, state) in [
        (
            "실패 횟수가 한도를 넘음",
            state(&[account(MAX_FAILURES + 1)]),
        ),
        (
            "두 번째 항목만 어긋남",
            state(&[account(1), account(1).replace("a1", "A1")]),
        ),
        (
            "계정이 없는 이름이 너무 많음",
            format!(
                "{{\"accounts\":[],\"strangers\":[{}]}}",
                vec![account(1).replace(",\"password\"", ",\"p\""); MAX_STRANGERS + 1].join(",")
            ),
        ),
    ] {
        assert!(guesses.adopt(state.as_bytes()).is_err(), "{deviation}");
    }
    assert!(
        guesses.0.lock_recover().accounts.is_empty(),
        "거절한 상태의 일부를 들였습니다"
    );
    let extended = account(1).replace("\"networks\"", "\"later\":true,\"networks\"");
    guesses.adopt(state(&[extended]).as_bytes()).unwrap();
    assert_eq!(
        guesses.failures(&ALICE, &PASSWORD),
        1,
        "나중 릴리스가 더한 키는 건너뛰고 나머지를 읽어야 합니다"
    );
}

#[test]
fn an_account_remembers_the_networks_it_signed_in_from_last() {
    let guesses = PasswordGuesses::default();
    for network in [0, 1, 0, 2, 2] {
        sign_in_remembering(&guesses, &[network; 32], 2);
    }
    fail(&guesses, &ELSEWHERE, MAX_FAILURES - 1);
    assert_eq!(
        claim(&guesses, &[1; 32]),
        Turn::Locked,
        "가장 오래 전에 로그인한 네트워크를 잊어야 합니다"
    );
    assert_eq!(
        claim(&guesses, &[0; 32]),
        Turn::Go,
        "최근에 로그인한 네트워크는 기억해야 합니다"
    );
}
