use super::*;
use crate::test_scratch::ScratchDir;

#[test]
fn the_lowest_limit_on_the_way_up_holds() {
    let mounts = ScratchDir::new();
    let limit = |dir: &str, file: &str, text: &str| {
        let dir = mounts.join(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(file), text).unwrap();
    };
    limit("a", "memory.max", "4096\n");
    limit("a/b", "memory.max", "max\n");
    limit("a/b/c", "memory.max", "8192\n");
    limit("memory/v1", "memory.limit_in_bytes", "2048\n");

    assert_eq!(
        lowest("0::/a/b/c\n", &mounts),
        Some(4096),
        "위 그룹의 한도도 이 프로세스를 묶는다"
    );
    assert_eq!(
        lowest("0::/a/b\n", &mounts),
        Some(4096),
        "max 는 한도가 아니다"
    );
    assert_eq!(
        lowest("9:memory,blkio:/v1\n0::/a\n", &mounts),
        Some(2048),
        "버전 1 메모리 그룹도 읽는다"
    );
    assert_eq!(
        lowest("3:cpu,cpuacct:/a\n0::/elsewhere\n", &mounts),
        None,
        "메모리 컨트롤러가 없거나 한도가 없는 그룹은 묶지 않는다"
    );
}
