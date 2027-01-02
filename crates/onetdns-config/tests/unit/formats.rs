use super::*;

const DIGITS: &str = "0123456789";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";

fn taken(accepts: impl Fn(char) -> bool) -> String {
    (0..=127).map(char::from).filter(|&c| accepts(c)).collect()
}

#[test]
fn a_dns_label_holds_letters_digits_hyphens_and_underscores() {
    let labels = taken(|c| valid_dns_name(&c.to_string()));
    assert_eq!(labels, format!("-{DIGITS}{UPPER}_{LOWER}"));
}

#[test]
fn a_path_is_advertised_only_where_a_uri_template_keeps_it() {
    let kept = taken(|c| advertisable_doh_path(&format!("/{c}")));
    assert_eq!(kept, format!("!$&()*+,-./{DIGITS}:;=@{UPPER}_{LOWER}~"));
    for (before, after) in [("/%0", ""), ("/%", "0")] {
        let hex = taken(|c| advertisable_doh_path(&format!("{before}{c}{after}")));
        assert_eq!(hex, format!("{DIGITS}ABCDEFabcdef"));
    }
}

#[test]
fn a_base64_secret_keeps_to_the_alphabet_and_pads_its_end() {
    let digits = taken(|c| valid_base64_secret(&format!("{c}AAA"), 0));
    assert_eq!(digits, format!("+/{DIGITS}{UPPER}{LOWER}"));
    for (secret, decoded) in [("AAAA", 3), ("AAA=", 2), ("AA==", 1)] {
        assert!(valid_base64_secret(secret, decoded), "{secret}");
        assert!(!valid_base64_secret(secret, decoded + 1), "{secret}");
    }
    for refused in ["", "AAA", "A===", "AA=A", "=AAA", "AAAA===="] {
        assert!(!valid_base64_secret(refused, 0), "{refused}");
    }
}
