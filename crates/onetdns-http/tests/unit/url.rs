use super::*;

#[test]
fn url_parse_variants() {
    let u = parse_url("http://127.0.0.1:8080/v1/stats").unwrap();
    assert!(matches!(u.scheme, Scheme::Http));
    assert_eq!(u.host, "127.0.0.1");
    assert_eq!(u.port, 8080);
    assert_eq!(u.path, "/v1/stats");

    let u = parse_url("https://example.com/list.txt").unwrap();
    assert!(matches!(u.scheme, Scheme::Https));
    assert_eq!(u.port, 443);

    let u = parse_url("http://host").unwrap();
    assert_eq!(u.path, "/");
    assert_eq!(u.port, 80);

    assert!(parse_url("ftp://x").is_err());
}

#[test]
fn redirect_absolute_and_root() {
    assert_eq!(
        resolve_redirect("https://a.test/x", "https://b.test/y").unwrap(),
        "https://b.test/y"
    );
    assert_eq!(
        resolve_redirect("https://a.test/x/y", "/z").unwrap(),
        "https://a.test/z"
    );
}

#[test]
fn redirect_scheme_relative() {
    assert_eq!(
        resolve_redirect("https://a.test/x", "//cdn.test/p").unwrap(),
        "https://cdn.test/p"
    );
}

#[test]
fn redirect_path_relative() {
    assert_eq!(
        resolve_redirect("https://a.test/dir/page", "next").unwrap(),
        "https://a.test/dir/next"
    );
    assert_eq!(
        resolve_redirect("https://a.test/dir/sub/page", "../other").unwrap(),
        "https://a.test/dir/other"
    );
    assert_eq!(
        resolve_redirect("https://a.test/dir/page", "./same").unwrap(),
        "https://a.test/dir/same"
    );
    assert_eq!(
        resolve_redirect("https://a.test/a/b/c", "../../top").unwrap(),
        "https://a.test/top"
    );
}

#[test]
fn redirect_query_only() {
    assert_eq!(
        resolve_redirect("https://a.test/search?old=1", "?new=2").unwrap(),
        "https://a.test/search?new=2"
    );
}

#[test]
fn redirect_empty_errors() {
    assert!(resolve_redirect("https://a.test/x", "   ").is_err());
}

#[test]
fn normalize_dot_segments() {
    assert_eq!(normalize_path("/a/b/../c"), "/a/c");
    assert_eq!(normalize_path("/a/./b/"), "/a/b/");
    assert_eq!(normalize_path("/../.."), "/");
    assert_eq!(normalize_path("/a/b/c?q=1"), "/a/b/c?q=1");
}
