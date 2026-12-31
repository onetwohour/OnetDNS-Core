mod reference;

use super::*;
use onetdns_core::json;

use crate::api::testing::{call, production_source, test_state};

#[test]
fn longest_path_is_the_longest_in_the_document() {
    let spec = json::parse(SPEC).unwrap();
    let paths = fields(spec.get("paths"));
    let longest = paths.iter().map(|(path, _)| path.len()).max();
    assert_eq!(longest, Some(LONGEST_PATH));
}

#[test]
fn openapi_is_public() {
    let st = test_state("adm", "ro");
    let (code, body) = call(&st, "GET", "/openapi.json", "", "");
    assert_eq!(code, 200);
    assert!(body.contains("\"openapi\""));
    assert!(body.contains("/v1/backup"));
}

#[test]
fn openapi_covers_all_control_routes() {
    use std::collections::BTreeSet;

    let mut implemented = BTreeSet::new();
    for line in production_source().lines() {
        let read = line.trim_start().strip_prefix("\"/");
        if let Some((path, _)) = read.and_then(|line| line.split_once("\" =>")) {
            implemented.insert(("get".to_string(), format!("/{path}")));
        }
        for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
            let marker = format!("(\"{method}\", \"");
            let Some(start) = line.find(&marker) else {
                continue;
            };
            let rest = &line[start + marker.len()..];
            let Some(end) = rest.find('"') else {
                continue;
            };
            let path = &rest[..end];
            if path.starts_with('/') {
                implemented.insert((method.to_ascii_lowercase(), path.to_string()));
            }
        }
    }
    for (method, path) in [
        ("get", "/v1/stats/history/{range}"),
        ("get", "/v1/jobs/{id}"),
        ("get", "/v1/zones/{origin}"),
        ("put", "/v1/zones/{origin}"),
        ("delete", "/v1/zones/{origin}"),
        ("get", "/v1/zones/{origin}/dnssec"),
        ("post", "/v1/zones/{origin}/records"),
        ("delete", "/v1/zones/{origin}/records"),
    ] {
        implemented.insert((method.to_string(), path.to_string()));
    }

    let parsed = json::parse(openapi_json()).expect("OpenAPI JSON must parse");
    let paths = match parsed.get("paths") {
        Some(json::Json::Obj(paths)) => paths,
        _ => panic!("OpenAPI paths object missing"),
    };
    let mut documented = BTreeSet::new();
    for (path, item) in paths {
        let json::Json::Obj(methods) = item else {
            panic!("OpenAPI path item must be an object");
        };
        for (method, _) in methods {
            if matches!(&**method, "get" | "post" | "put" | "patch" | "delete") {
                documented.insert((method.to_string(), path.to_string()));
            }
        }
    }
    assert_eq!(implemented, documented);
}

#[test]
fn password_fields_state_the_minimum_the_server_enforces() {
    let parsed = json::parse(openapi_json()).expect("OpenAPI JSON must parse");
    for (path, field) in [("/v1/setup", "password"), ("/v1/password", "new_password")] {
        let min = [
            "paths",
            path,
            "post",
            "requestBody",
            "content",
            "application/json",
            "schema",
            "properties",
            field,
            "minLength",
        ]
        .iter()
        .try_fold(&parsed, |value, key| value.get(key))
        .and_then(json::Json::as_u64);
        let enforced = crate::password::MIN_PASSWORD_CHARS as u64;
        assert_eq!(min, Some(enforced), "{path} {field}");
    }
}

#[test]
fn every_body_that_lists_its_fields_closes_them() {
    let parsed = json::parse(openapi_json()).expect("OpenAPI JSON must parse");
    let mut listed = 0;
    for (path, item) in fields(parsed.get("paths")) {
        for (method, operation) in fields(Some(item)) {
            let content = ["requestBody", "content"]
                .iter()
                .try_fold(operation, |value, key| value.get(key));
            for (media, body) in fields(content) {
                let schema = body.get("schema");
                if fields(schema.and_then(|schema| schema.get("properties"))).is_empty() {
                    continue;
                }
                listed += 1;
                assert_eq!(
                    schema.and_then(|schema| schema.get("additionalProperties")),
                    Some(&Json::Bool(false)),
                    "{method} {path} {media}"
                );
            }
        }
    }
    let closed = operations()
        .iter()
        .filter(|operation| operation.closed.is_some());
    assert_eq!(closed.count(), listed);
}

#[test]
fn a_body_holds_only_the_fields_its_operation_lists() {
    for (method, path, body, unlisted) in [
        ("POST", "/v1/upstreams/test", r#"{"addr":"1.1.1.1"}"#, None),
        (
            "POST",
            "/v1/upstreams/test",
            r#"{"addr":"1.1.1.1","weight":2}"#,
            Some("weight"),
        ),
        (
            "POST",
            "/v1/cluster/propose",
            r#"{"op":"set","patch":{}}"#,
            Some("op"),
        ),
        (
            "POST",
            "/v1/cluster/voters",
            r#"{"add":4,"force":true}"#,
            Some("force"),
        ),
        (
            "DELETE",
            "/v1/zones/a.example/records",
            r#"{"name":"a","ttl":1}"#,
            Some("ttl"),
        ),
        ("DELETE", "/v1/zones//records", r#"{"ttl":1}"#, None),
        ("DELETE", "/v1/zones/a/b/records", r#"{"ttl":1}"#, None),
        ("POST", "/v1/config/set", r#"{"cache_size":1}"#, None),
        ("POST", "/v1/upstreams/test", "{", None),
    ] {
        assert_eq!(
            unlisted_field(method, path, body).as_deref(),
            unlisted,
            "{method} {path} {body}"
        );
    }
}
