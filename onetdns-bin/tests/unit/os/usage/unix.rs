use super::*;

#[test]
#[cfg(target_os = "linux")]
fn memory_figures_are_read_in_kib() {
    let meminfo = "MemTotal:       16318500 kB\nMemAvailable:    9841224 kB\n";
    assert_eq!(kib(meminfo, "MemAvailable:"), Some(9_841_224));
    assert_eq!(kib(meminfo, "MemFree:"), None);
    assert_eq!(kib("VmRSS:\t  51200 kB\n", "VmRSS:"), Some(51_200));
    assert_eq!(kib("VmRSS:\t  51200 MB\n", "VmRSS:"), None);
}
