use super::*;
use crate::loader::{load_parts, FilterSources, Subscription};
use onetdns_core::test_scratch::ScratchDir;

#[test]
fn invalid_utf8_file_is_rejected_before_any_rule_is_applied() {
    let dir = ScratchDir::new();
    let path = dir.join("filter-invalid-utf8.list");
    std::fs::write(&path, b"||partial.example^\n\xff\n").unwrap();
    let sources = FilterSources {
        blocklists: &[path],
        ..FilterSources::default()
    };
    assert!(load_parts(&sources, usize::MAX, None, &|| false).is_err());
}

#[test]
fn a_list_is_read_up_to_its_limit_and_refused_past_it() {
    let list = "||first.example^\n||second.example^";
    let read = |max: usize| {
        let mut lines = Vec::new();
        read_list_within(list.as_bytes(), max as u64, |line| {
            lines.push(line.to_string())
        })
        .map(|()| lines)
    };
    assert_eq!(
        read(list.len()).unwrap(),
        ["||first.example^\n", "||second.example^"]
    );
    let error = read(list.len() - 1).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn configured_filter_files_cannot_fail_open() {
    let dir = ScratchDir::new();
    let missing = dir.join("filter-missing.list");
    let files = std::slice::from_ref(&missing);
    let subscribed = |is_rpz| Subscription {
        name: "https://lists.example/missing.txt",
        path: &missing,
        is_rpz,
    };
    for sources in [
        FilterSources {
            blocklists: files,
            ..FilterSources::default()
        },
        FilterSources {
            allowlists: files,
            ..FilterSources::default()
        },
        FilterSources {
            rpz_files: files,
            ..FilterSources::default()
        },
        FilterSources {
            subscriptions: &[subscribed(false)],
            ..FilterSources::default()
        },
        FilterSources {
            subscriptions: &[subscribed(true)],
            ..FilterSources::default()
        },
    ] {
        let failed = load_parts(&sources, usize::MAX, None, &|| false).unwrap_err();
        assert_eq!(failed.error.kind(), io::ErrorKind::NotFound, "{failed:?}");
        assert_eq!(failed.subscription, None, "{failed:?}");
    }
}

#[test]
fn a_subscription_whose_text_is_unusable_is_named() {
    let dir = ScratchDir::new();
    let [good, bad] = [&b"good.example CNAME .\n"[..], b"\xff\n"].map(|text| {
        let path = dir.join(format!("{}.txt", text.len()));
        std::fs::write(&path, text).unwrap();
        path
    });
    for is_rpz in [false, true] {
        let subscriptions = [&good, &bad].map(|path| Subscription {
            name: "https://lists.example/list.txt",
            path,
            is_rpz,
        });
        let sources = FilterSources {
            subscriptions: &subscriptions,
            ..FilterSources::default()
        };
        let failed = load_parts(&sources, usize::MAX, None, &|| false).unwrap_err();
        assert_eq!(failed.subscription, Some(1), "{failed:?}");
    }
    let sources = FilterSources {
        rpz_files: &[bad],
        ..FilterSources::default()
    };
    let failed = load_parts(&sources, usize::MAX, None, &|| false).unwrap_err();
    assert_eq!(failed.subscription, None, "운영자의 파일은 빼지 않습니다");
}
