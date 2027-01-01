use crate::memory::Share;

const CHILD: &str = "ONETDNS_TEST_CHILD";

/// For a test that takes what the whole process shares, such as every descriptor.
pub fn run_alone(name: &str) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed"),
        "the test failed in its own process:\n{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn in_child() -> bool {
    std::env::var_os(CHILD).is_some()
}

pub fn settings_that_take_all_the_memory() -> Share {
    assert!(
        in_child(),
        "only a process of its own may use up the memory"
    );
    let budget = crate::memory::settings();
    let taken = Share::new(budget.clone());
    assert!(taken.resize(0, budget.unused()));
    taken
}
