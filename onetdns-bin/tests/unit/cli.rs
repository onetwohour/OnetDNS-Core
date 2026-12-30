use super::*;

#[test]
fn management_commands_require_cli_prefix() {
    for command in [
        "query", "cert", "stats", "reload", "top", "block", "allow", "check", "services", "passwd",
        "update",
    ] {
        assert!(parse_argv(&[command.to_string()]).is_err(), "{command}");
    }
    assert!(matches!(
        parse_argv(&[
            "--cli".to_string(),
            "query".to_string(),
            "example.test".to_string()
        ]),
        Ok(Command::Query { .. })
    ));
}

#[test]
fn licenses_needs_no_cli_prefix() {
    let parse =
        |argv: &[&str]| parse_argv(&argv.iter().map(|arg| arg.to_string()).collect::<Vec<_>>());
    assert!(matches!(parse(&["licenses"]), Ok(Command::Licenses)));
    assert!(matches!(
        parse(&["--cli", "licenses"]),
        Ok(Command::Licenses)
    ));
    assert!(parse(&["licenses", "--config", "x.toml"]).is_err());
}

#[test]
// Help and `COMMAND_FLAGS` must agree, or typing what the help says gets an error.
fn every_documented_option_is_accepted() {
    // Selects a subcommand, so no command's list holds it.
    const NOT_A_COMMAND_FLAG: &[&str] = &["--cli"];
    let accepted: Vec<&str> = COMMAND_FLAGS
        .iter()
        .flat_map(|(_, flags)| flags.iter().copied())
        .chain(NOT_A_COMMAND_FLAG.iter().copied())
        .collect();

    let mut documented: Vec<String> = Vec::new();
    let mut rest = HELP;
    while let Some(at) = rest.find("--") {
        rest = &rest[at..];
        let end = rest
            .find(|c: char| !(c.is_ascii_lowercase() || c == '-'))
            .unwrap_or(rest.len());
        let (flag, tail) = rest.split_at(end);
        rest = tail;
        if flag.len() > 2 && !documented.iter().any(|seen| seen == flag) {
            documented.push(flag.to_string());
        }
    }
    assert!(
        documented.len() > 5,
        "도움말에서 옵션을 읽어내지 못했습니다: {documented:?}"
    );

    for flag in &documented {
        assert!(
            accepted.contains(&flag.as_str()),
            "도움말은 {flag} 를 안내하는데 어느 명령도 받지 않습니다"
        );
    }
}

#[test]
fn update_forms_parse() {
    fn parse(args: &[&str]) -> Result<Command, String> {
        let mut argv = vec!["--cli".to_string(), "update".to_string()];
        argv.extend(args.iter().map(|arg| (*arg).to_string()));
        parse_argv(&argv)
    }

    assert!(matches!(
        parse(&[]),
        Ok(Command::Update {
            action: UpdateAction::Check,
            config: None
        })
    ));
    let Ok(Command::Update {
        action: UpdateAction::Apply { version },
        config,
    }) = parse(&["apply", "0.2.0-beta.1", "--config", "/etc/onetdns.toml"])
    else {
        panic!("버전을 준 apply");
    };
    assert_eq!(version.as_deref(), Some("0.2.0-beta.1"));
    assert_eq!(
        config.as_deref(),
        Some(std::path::Path::new("/etc/onetdns.toml"))
    );
    assert!(matches!(
        parse(&["--config=/etc/onetdns.toml", "apply"]),
        Ok(Command::Update {
            action: UpdateAction::Apply { version: None },
            config: Some(_)
        })
    ));
    assert!(matches!(
        parse(&["rollback"]),
        Ok(Command::Update {
            action: UpdateAction::Rollback,
            ..
        })
    ));
    for wrong in [
        &["install"][..],
        &["apply", "1.0.0", "2.0.0"],
        &["rollback", "1.0.0"],
        &["apply", "--version", "1.0.0"],
    ] {
        assert!(parse(wrong).is_err(), "{wrong:?}");
    }
}

#[test]
fn unknown_options_are_rejected_instead_of_ignored() {
    let unknown = parse_argv(&[
        "--cli".to_string(),
        "query".to_string(),
        "example.test".to_string(),
        "--server".to_string(),
        "127.0.0.1:15353".to_string(),
    ]);
    let Err(message) = unknown else {
        panic!("모르는 옵션은 거부되어야 합니다");
    };
    assert!(
        message.contains("--server"),
        "어느 옵션이 문제인지 알려야 합니다: {message}"
    );

    assert!(
        parse_argv(&["--no-wbe".to_string()]).is_err(),
        "서버로 시작하는 길에서도 오타를 잡아야 합니다"
    );

    assert!(
        matches!(
            parse_argv(&[
                "--cli".to_string(),
                "query".to_string(),
                "example.test".to_string(),
                "--type=AAAA".to_string(),
            ]),
            Ok(Command::Query { .. })
        ),
        "아는 옵션은 붙여 쓴 형태도 받아야 합니다"
    );

    assert!(
        matches!(
            parse_argv(&["--no-web".to_string(), "--no-supervisor".to_string()]),
            Ok(Command::Run { .. })
        ),
        "아는 옵션만 주면 서버로 떠야 합니다"
    );
}

#[test]
/// Options are long, so a name that starts with one dash is a name; `--` ends the options.
fn a_name_may_start_with_a_dash() {
    let query = |args: &[&str]| {
        let mut argv = vec!["--cli".to_string(), "query".to_string()];
        argv.extend(args.iter().map(|arg| (*arg).to_string()));
        match parse_argv(&argv) {
            Ok(Command::Query { name, qtype, .. }) => (name, qtype),
            _ => panic!("{args:?}"),
        }
    };
    assert_eq!(
        query(&["-x.example", "--type", "A"]),
        ("-x.example".to_string(), Some("A".to_string()))
    );
    assert_eq!(
        query(&["--type=TXT", "--", "--x.example"]),
        ("--x.example".to_string(), Some("TXT".to_string()))
    );
    assert_eq!(query(&["--", "--type"]), ("--type".to_string(), None));
}

#[test]
fn a_value_flag_without_its_value_is_rejected() {
    let argv = |args: &[&str]| {
        args.iter()
            .map(|arg| (*arg).to_string())
            .collect::<Vec<_>>()
    };
    for args in [
        &["--cli", "check", "--config"][..],
        &["--cli", "check", "--config="],
        &["--config"],
        &["--cli", "passwd", "--name"],
    ] {
        let Err(message) = parse_argv(&argv(args)) else {
            panic!("값이 없는 옵션을 받았습니다: {args:?}");
        };
        assert!(message.contains("needs a value"), "{args:?}: {message}");
    }
    assert!(
        matches!(
            parse_argv(&argv(&["--cli", "check", "--config", "a.toml"])),
            Ok(Command::Check { config: Some(_) })
        ),
        "값을 준 옵션은 받아야 합니다"
    );
}
