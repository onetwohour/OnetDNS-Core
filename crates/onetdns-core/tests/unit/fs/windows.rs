use super::*;

const USER: &str = "S-1-5-21-1-2-3-1001";
const OTHER: &str = "S-1-5-21-1-2-3-1002";

fn accounts(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|account| account.to_string()).collect()
}

#[test]
fn a_private_acl_names_the_accounts_before_the_fixed_rules() {
    assert_eq!(
        private_sddl(&accounts(&[USER])),
        format!("D:P(A;;FA;;;{USER})(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)")
    );
}

#[test]
fn an_elevated_user_stays_listed_when_administrators_own_the_file() {
    assert_eq!(
        kept_accounts(USER, Some("BA"), Some("BA"), None),
        accounts(&[USER])
    );
}

#[test]
fn a_service_keeps_the_previous_owner_and_the_folder_owner() {
    assert_eq!(
        kept_accounts("SY", Some(OTHER), Some(USER), None),
        accounts(&[USER, OTHER])
    );
}

#[test]
fn only_a_service_lets_the_folder_owner_stand_in() {
    assert_eq!(
        kept_accounts(USER, Some(OTHER), None, None),
        accounts(&[USER])
    );
}

#[test]
fn a_second_service_write_keeps_the_account_named_by_the_first() {
    let rules = format!("D:P(A;;FA;;;{USER})(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)");
    assert_eq!(
        kept_accounts("SY", None, Some("SY"), Some(&rules)),
        accounts(&[USER])
    );
}

#[test]
fn groups_and_partial_rights_are_not_kept() {
    let rules = format!("D:P(A;;FA;;;WD)(A;;FR;;;{USER})(D;;FA;;;{OTHER})");
    assert!(kept_accounts("SY", None, Some("BU"), Some(&rules)).is_empty());
}

#[test]
fn the_current_account_can_be_read() {
    let account = current_user().unwrap();
    assert!(
        !account.is_empty() && !account.starts_with("O:"),
        "{account}"
    );
}
