use super::*;

#[test]
fn catches_panic_and_runs_next_request() {
    assert_eq!(catch_request(|| 7), Ok(7));
    assert_eq!(
        catch_request(|| panic!("malicious request")),
        Err(RequestPanicked)
    );
    assert_eq!(catch_request(|| 9), Ok(9));
}

#[test]
fn nested_boundaries_restore_depth_after_unwind() {
    let result = catch_request(|| catch_request(|| panic!("nested")));
    assert_eq!(result, Ok(Err(RequestPanicked)));
    assert_eq!(catch_request(|| 11), Ok(11));
}
