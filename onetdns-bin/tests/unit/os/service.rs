use std::os::windows::ffi::OsStringExt;

use super::*;

#[test]
fn service_command_quotes_paths_without_changing_arguments() {
    let command = service_command(
        OsStr::new(r"C:\Program Files\OnetDNS\onetdns.exe"),
        &[
            OsString::from("service"),
            OsString::from("run"),
            OsString::from("--config"),
            OsString::from(r"C:\DNS config\prod.toml"),
        ],
    )
    .unwrap();
    assert_eq!(command.last(), Some(&0));
    assert_eq!(
        OsString::from_wide(&command[..command.len() - 1]),
        OsString::from(
            r#""C:\Program Files\OnetDNS\onetdns.exe" service run --config "C:\DNS config\prod.toml""#
        )
    );
}

#[test]
fn service_command_escapes_quotes_and_trailing_slashes() {
    assert_eq!(
        OsString::from_wide(&escape_argument(OsStr::new(r#"hello \\"quote\\""#)).unwrap()),
        OsString::from(r#""hello \\\\\"quote\\\\\"""#)
    );
    assert_eq!(
        OsString::from_wide(&escape_argument(OsStr::new(r"C:\path with space\")).unwrap()),
        OsString::from(r#""C:\path with space\\""#)
    );
}

#[test]
fn elevated_parameters_are_quoted_and_nul_terminated() {
    let line = command_parameters(&[
        OsString::from("service"),
        OsString::from("install"),
        OsString::from("--config"),
        OsString::from(r"C:\Users\A B\OnetDNS.toml"),
    ])
    .unwrap();
    assert_eq!(line.last(), Some(&0));
    assert_eq!(
        OsString::from_wide(&line[..line.len() - 1]),
        OsString::from(r#"service install --config "C:\Users\A B\OnetDNS.toml""#)
    );
}

#[test]
fn the_elevation_of_this_process_can_be_read() {
    is_elevated().expect("token elevation");
}

#[test]
/// The recovery action starts only a service that stopped with a code.
fn a_service_superseded_by_the_installed_version_stops_with_the_update_code() {
    assert_eq!(stop_code(&Ok(Ended::Stopped)), None);
    assert_eq!(stop_code(&Ok(Ended::Superseded)), Some(75));
    assert_eq!(stop_code(&Err(crate::anyhow!("failed"))), Some(1));
}

#[test]
fn shell_execute_info_matches_shellapi_h() {
    let expected = if std::mem::size_of::<usize>() == 8 {
        112
    } else {
        60
    };
    assert_eq!(std::mem::size_of::<win32::ShellExecuteInfoW>(), expected);
}

#[test]
fn service_command_rejects_embedded_nul() {
    let error = escape_argument(OsStr::new("bad\0argument")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn win32_service_abi_layout_matches_winsvc_h() {
    let word = std::mem::size_of::<usize>();
    assert_eq!(std::mem::size_of::<win32::ServiceStatus>(), 7 * 4);
    assert_eq!(std::mem::align_of::<win32::ServiceStatus>(), 4);
    assert_eq!(std::mem::size_of::<win32::ServiceTableEntryW>(), 2 * word);
    assert_eq!(std::mem::size_of::<win32::ScAction>(), 2 * 4);
    assert_eq!(
        std::mem::size_of::<win32::ServiceFailureActionsW>(),
        5 * word
    );
    assert_eq!(
        std::mem::offset_of!(win32::ServiceFailureActionsW, cActions),
        3 * word
    );
    assert_eq!(
        std::mem::offset_of!(win32::ServiceFailureActionsW, lpsaActions),
        4 * word
    );
    assert_eq!(std::mem::size_of::<win32::ServiceFailureActionsFlag>(), 4);
}
