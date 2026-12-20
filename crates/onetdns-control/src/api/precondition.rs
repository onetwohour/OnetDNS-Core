//! Conditional changes: a change that carries `If-Match` runs only while the saved config file still
//! has a tag it names (RFC 9110).

use super::auth::credential_fingerprint;

/// The `ETag` of the config file text. It is keyed, so it gives away nothing of the secrets in the
/// file, and the key carries over to the process taking over, so the tag does too.
pub fn config_etag(text: &str) -> String {
    credential_fingerprint("config", &[text])
}

/// An `If-Match` field.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum IfMatch {
    /// `*`: any saved file.
    Any,
    /// The strong tags listed. A weak tag never matches in this comparison, so it is left out.
    Tags(Vec<String>),
}

impl IfMatch {
    /// `None` when the field is malformed.
    pub(super) fn parse(field: &str) -> Option<Self> {
        let separators = [' ', '\t', ','];
        if field.trim_matches(separators) == "*" {
            return Some(Self::Any);
        }
        let mut tags = Vec::new();
        let mut rest = field.trim_start_matches(separators);
        while !rest.is_empty() {
            let (weak, quoted) = match rest.strip_prefix("W/") {
                Some(quoted) => (true, quoted),
                None => (false, rest),
            };
            let (tag, after) = quoted.strip_prefix('"')?.split_once('"')?;
            if !after.is_empty() && !after.starts_with(separators) {
                return None;
            }
            if !weak {
                tags.push(tag.to_string());
            }
            rest = after.trim_start_matches(separators);
        }
        Some(Self::Tags(tags))
    }

    /// Whether the saved file, tagged `current`, meets the condition. `None` is no readable file.
    pub(super) fn holds(&self, current: Option<&str>) -> bool {
        match (self, current) {
            (_, None) => false,
            (Self::Any, Some(_)) => true,
            (Self::Tags(tags), Some(current)) => tags.iter().any(|tag| tag == current),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use crate::api::controls::{Controls, SavedConfig};
    use crate::api::testing::{exchange, test_state};
    use crate::api::AppState;

    /// A server whose config file is `file`. Applying a fragment appends it.
    fn server(file: &Arc<Mutex<String>>) -> AppState {
        let mut controls = Controls::noop();
        let read = file.clone();
        controls.config_desired = Box::new(move || SavedConfig {
            json: "{}".to_string(),
            etag: Some(config_etag(&read.lock().unwrap())),
        });
        let read = file.clone();
        controls.config_etag = Box::new(move || Some(config_etag(&read.lock().unwrap())));
        let write = file.clone();
        controls.config_apply = Box::new(move |fragment: &str| {
            write.lock().unwrap().push_str(fragment);
            Ok("{\"applied\":true}".to_string())
        });
        AppState {
            controls: Arc::new(controls),
            ..test_state("adm", "ro")
        }
    }

    fn send(st: &AppState, line: &str, headers: &str, body: &str) -> String {
        exchange(
            st,
            &format!(
                "{line} HTTP/1.1\r\nHost: 127.0.0.1\r\n{headers}Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            ),
        )
    }

    fn etag(response: &str) -> String {
        let field = "\r\nETag: \"";
        let tag = &response[response.find(field).expect(response) + field.len()..];
        tag[..tag.find('"').unwrap()].to_string()
    }

    #[test]
    fn a_change_made_from_a_stale_read_is_refused() {
        let file = Arc::new(Mutex::new("mode = \"personal\"\n".to_string()));
        let st = server(&file);
        let admin = "Authorization: Bearer adm\r\n";
        let read = || send(&st, "GET /v1/config", admin, "");
        let apply = |condition: &str| {
            let headers = format!("{admin}Content-Type: text/plain\r\n{condition}");
            send(&st, "POST /v1/config/apply", &headers, "cache_size = 1\n")
        };

        let first = etag(&read());
        assert!(apply(&format!("If-Match: \"{first}\"\r\n")).starts_with("HTTP/1.1 200"));
        let saved = file.lock().unwrap().clone();
        let stale = apply(&format!("If-Match: \"{first}\"\r\n"));
        assert!(stale.starts_with("HTTP/1.1 412"), "{stale}");
        assert_eq!(
            *file.lock().unwrap(),
            saved,
            "낡은 태그로 보낸 변경이 저장됐습니다"
        );
        assert!(
            st.audit.json().contains("\"status\":412"),
            "412 가 감사 로그에 없습니다"
        );

        let now = etag(&read());
        assert_ne!(now, first);
        assert!(apply(&format!("If-Match: W/\"{now}\"\r\n")).starts_with("HTTP/1.1 412"));
        assert!(apply(&format!("If-Match: \"x\", \"{now}\"\r\n")).starts_with("HTTP/1.1 200"));
        assert!(apply("If-Match: *\r\n").starts_with("HTTP/1.1 200"));
        assert!(apply("").starts_with("HTTP/1.1 200"));
        assert!(apply("If-Match: unquoted\r\n").starts_with("HTTP/1.1 400"));
    }

    #[test]
    /// Comparing tags before authentication would tell anyone whether a guessed tag is current.
    fn only_an_allowed_change_has_its_tag_compared() {
        let file = Arc::new(Mutex::new(String::new()));
        let st = server(&file);
        let current = format!("If-Match: \"{}\"\r\n", config_etag(""));
        for (who, refused) in [("", "401"), ("Authorization: Bearer ro\r\n", "403")] {
            let headers = format!("{who}Content-Type: text/plain\r\n{current}");
            let answer = send(&st, "POST /v1/config/apply", &headers, "cache_size = 1\n");
            assert!(
                answer.starts_with(&format!("HTTP/1.1 {refused}")),
                "{answer}"
            );
        }
        assert!(file.lock().unwrap().is_empty());

        let read = send(
            &st,
            "GET /v1/config",
            "Authorization: Bearer ro\r\nIf-Match: \"x\"\r\n",
            "",
        );
        assert!(
            read.starts_with("HTTP/1.1 200"),
            "읽기는 If-Match 를 보지 않습니다: {read}"
        );
    }

    #[test]
    /// Adding a list saves under its own lock after the download, so no tag compared before it holds.
    fn a_change_saved_outside_the_change_lock_cannot_be_conditional() {
        let st = server(&Arc::new(Mutex::new(String::new())));
        let headers =
            "Authorization: Bearer adm\r\nContent-Type: application/json\r\nIf-Match: *\r\n";
        let answer = send(&st, "POST /v1/filter/subscriptions", headers, "{}");
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
        assert!(answer.contains("If-Match"), "{answer}");
    }

    #[test]
    fn if_match_reads_strong_tags_and_drops_weak_ones() {
        let tags =
            |list: &[&str]| Some(IfMatch::Tags(list.iter().map(|t| t.to_string()).collect()));
        assert_eq!(IfMatch::parse("*"), Some(IfMatch::Any));
        assert_eq!(IfMatch::parse(" * "), Some(IfMatch::Any));
        assert_eq!(IfMatch::parse(r#""a""#), tags(&["a"]));
        assert_eq!(IfMatch::parse(r#""a", W/"b" ,"c""#), tags(&["a", "c"]));
        assert_eq!(IfMatch::parse(r#"W/"a""#), tags(&[]));
        assert_eq!(IfMatch::parse(""), tags(&[]));
        for malformed in [
            r#"a"#,
            r#""a"#,
            r#""a"b"#,
            r#"*, "a""#,
            r#""a", *"#,
            r#"w/"a""#,
        ] {
            assert_eq!(IfMatch::parse(malformed), None, "{malformed}");
        }
    }

    #[test]
    fn if_match_holds_only_for_a_saved_file_it_names() {
        let named = IfMatch::parse(r#""old", "now""#).unwrap();
        assert!(named.holds(Some("now")));
        assert!(!named.holds(Some("newer")));
        assert!(!named.holds(None));
        assert!(IfMatch::Any.holds(Some("now")));
        assert!(!IfMatch::Any.holds(None));
        assert!(!IfMatch::parse(r#"W/"now""#).unwrap().holds(Some("now")));
    }

    #[test]
    fn the_tag_changes_with_the_text_and_needs_no_quoting() {
        let tag = config_etag("password_hash = \"x\"\n");
        assert_eq!(tag, config_etag("password_hash = \"x\"\n"));
        assert_ne!(tag, config_etag("password_hash = \"y\"\n"));
        assert!(tag.starts_with("config-"), "{tag}");
        assert!(!tag.contains('"') && !tag.contains(','), "{tag}");
    }
}
