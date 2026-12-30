use super::*;
use crate::supervisor::channel::LINK;

#[link(name = "kernel32")]
extern "system" {
    fn IsProcessInJob(process: win32::HANDLE, job: win32::HANDLE, result: *mut i32) -> i32;
}

impl From<std::process::Child> for Process {
    fn from(child: std::process::Child) -> Self {
        let id = child.id();
        Process {
            handle: child.into(),
            id,
            stop_event: inheritable_event().unwrap(),
        }
    }
}

fn this_process() -> Process {
    let mut handle = 0;
    // SAFETY: Duplicates this process's pseudo handle into a real one.
    assert_ne!(
        unsafe {
            win32::DuplicateHandle(
                win32::GetCurrentProcess(),
                win32::GetCurrentProcess(),
                win32::GetCurrentProcess(),
                &raw mut handle,
                0,
                0,
                win32::DUPLICATE_SAME_ACCESS,
            )
        },
        0
    );
    Process {
        // SAFETY: Just duplicated.
        handle: unsafe { owned(handle) },
        id: std::process::id(),
        stop_event: inheritable_event().unwrap(),
    }
}

#[test]
/// The duplicated handle and the peer's PID ride in the payload; the receiver passes sockets
/// to that PID.
fn a_link_arrives_as_a_handle_in_the_receiving_process() {
    let us = this_process();
    let (ours, theirs) = wire::pair().unwrap();
    let link = with_stream(LINK, theirs, &us, &us).unwrap();
    assert_eq!((link.payload.len(), link.fds.len()), (8, 0));
    let taken = take_stream(link).unwrap();
    wire::send(&ours, &Frame::new(LINK)).unwrap();
    let frame = wire::recv(
        &taken,
        std::time::Instant::now() + Duration::from_secs(5),
        &|| false,
    )
    .unwrap();
    assert_eq!(frame.kind, LINK);
    assert!(take_stream(Frame::new(LINK)).is_err());
    assert!(adopt("0").is_err());
    assert!(adopt("x").is_err());
}

#[test]
/// The installed version runs in a supervisor's place this way, also where there is no standard
/// handle to pass on.
fn a_child_runs_in_the_job_with_or_without_handles_to_inherit() {
    let image = std::env::current_exe().unwrap();
    let args = ["--list", "--quiet", "--exact", "no test has this name"].map(OsString::from);
    for standard in [standard_handles(), [None, None, None]] {
        let (process, _) = start(&image, &image, &args, &[], &standard, &[]).unwrap();
        let mut in_job = 0;
        // SAFETY: Both handles are open, and `in_job` is valid for writing.
        let checked = unsafe { IsProcessInJob(raw(&process), job().unwrap(), &raw mut in_job) };
        assert!(
            checked != 0 && in_job != 0,
            "잡 밖에서 돌면 이 프로세스와 함께 끝나지 않습니다"
        );
        assert!(wait(&process).unwrap().success());
    }
}

#[test]
/// The C runtime splits the line back into the same arguments.
fn arguments_survive_the_command_line() {
    let quoted = |arg: &str| {
        let mut line = Vec::new();
        push_quoted(&mut line, OsStr::new(arg));
        String::from_utf16(&line).unwrap()
    };
    assert_eq!(quoted("run"), "run");
    assert_eq!(quoted(""), "\"\"");
    assert_eq!(
        quoted(r"C:\Program Files\OnetDNS\OnetDNS.toml"),
        r#""C:\Program Files\OnetDNS\OnetDNS.toml""#
    );
    assert_eq!(quoted(r"C:\dir with space\"), r#""C:\dir with space\\""#);
    assert_eq!(quoted(r#"say "hi""#), r#""say \"hi\"""#);
    assert_eq!(quoted(r#"a\"b c"#), r#""a\\\"b c""#);
}

#[test]
fn the_environment_block_is_sorted_and_doubly_terminated() {
    let block = environment_block(&[
        ("ONETDNS_TEST_B", "2".into()),
        ("onetdns_test_a", "1".into()),
    ]);
    assert_eq!(&block[block.len() - 2..], [0, 0]);
    let text = String::from_utf16(&block).unwrap();
    let names: Vec<String> = text
        .split('\0')
        .filter(|entry| !entry.is_empty())
        .map(|entry| entry.split('=').next().unwrap().to_ascii_uppercase())
        .collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted);
    assert!(text.contains("onetdns_test_a=1\0"));
    assert!(text.contains("ONETDNS_TEST_B=2\0"));
}
