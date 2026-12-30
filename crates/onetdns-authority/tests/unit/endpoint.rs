use super::*;

#[test]
/// Resolving it would loop at startup.
fn plaintext_sql_endpoint_never_uses_hostname_dns() {
    assert_eq!(
        loopback_socket_addr("localhost", 3306, "SQL").unwrap(),
        "127.0.0.1:3306".parse().unwrap()
    );
    assert_eq!(
        loopback_socket_addr("::1", 5432, "SQL").unwrap(),
        "[::1]:5432".parse().unwrap()
    );
    assert!(loopback_socket_addr("db.example", 5432, "SQL").is_err());
    assert!(loopback_socket_addr("192.0.2.10", 5432, "SQL").is_err());
}

#[test]
/// Otherwise a password could not hold a '/', a user name a ':', or either a '%' meant as is.
fn url_credentials_and_database_are_percent_decoded() {
    const FORM: UrlForm = UrlForm {
        schemes: ["mysql", "mariadb"],
        port: 3306,
        user: "root",
        database: "",
    };
    let url = DbUrl::parse(
        "mysql://d%3Ans:a%2Fb%25c%zz@127.0.0.1:3307/zone%20db?ssl=0",
        &FORM,
    )
    .unwrap();
    assert_eq!(url.user, "d:ns");
    assert_eq!(url.password.as_str(), "a/b%c%zz");
    assert_eq!((url.host.as_str(), url.port), ("127.0.0.1", 3307));
    assert_eq!(url.database, "zone db");

    let bare = DbUrl::parse("mariadb://localhost", &FORM).unwrap();
    assert_eq!(
        (bare.user.as_str(), bare.password.as_str(), bare.port),
        ("root", "", 3306)
    );
    assert_eq!(bare.database, "");
    assert!(DbUrl::parse("postgres://localhost", &FORM).is_none());
}

#[test]
fn sql_authority_parser_handles_bracketed_ipv6() {
    assert_eq!(
        split_host_port("[::1]:6543", 5432),
        Some(("::1".to_string(), 6543))
    );
    assert_eq!(
        split_host_port("[::1]", 5432),
        Some(("::1".to_string(), 5432))
    );
    assert!(split_host_port("[::1]junk", 5432).is_none());
    assert!(split_host_port("localhost:0", 5432).is_none());
}
