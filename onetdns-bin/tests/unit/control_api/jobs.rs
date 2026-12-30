use super::*;

#[test]
fn job_registry_lifecycle() {
    let reg = JobRegistry::new(4);
    let id = reg.create("refresh-lists").unwrap();

    assert!(reg.get_json(id).unwrap().contains("\"status\":\"running\""));

    reg.finish(id, true, "block=10".to_string());
    let j = reg.get_json(id).unwrap();
    assert!(j.contains("\"status\":\"done\""));
    assert!(j.contains("block=10"));

    assert!(reg.list_json().contains(&format!("\"id\":{id}")));
    assert!(reg.get_json(9999).is_none());

    for _ in 0..10 {
        let x = reg.create("x").unwrap();
        reg.finish(x, true, String::new());
    }
    assert!(reg.list_json().matches("\"id\":").count() <= 4);

    let full = JobRegistry::new(2);
    assert!(full.create("a").is_some());
    assert!(full.create("b").is_some());
    assert!(full.create("c").is_none());
}

#[test]
fn a_successor_keeps_the_jobs_and_fails_the_running_ones() {
    let running = JobRegistry::new(4);
    let done = running.create("refresh-lists").unwrap();
    running.finish(done, true, "block=10".to_string());
    let unfinished = running.create("update-check").unwrap();

    let successor = JobRegistry::new(4);
    successor.adopt(&running.export()).unwrap();
    let kept = successor.get_json(done).unwrap();
    assert!(kept.contains("\"status\":\"done\"") && kept.contains("block=10"));
    let stopped = successor.get_json(unfinished).unwrap();
    assert!(stopped.contains("\"status\":\"failed\"") && stopped.contains(JOB_INTERRUPTED));
    assert!(successor.create("x").unwrap() > unfinished);
}

const HANDED: &str = r#"{"next":3,"jobs":[{"id":2,"kind":"x","status":"done","created":1,"finished":2,"result":""}]}"#;

#[test]
fn handed_over_jobs_with_a_malformed_value_are_rejected_whole() {
    assert_eq!(decode_jobs(HANDED).unwrap().1.len(), 1);
    for broken in [
        "[]".to_string(),
        HANDED.replace(r#""next":3"#, r#""next":2"#),
        HANDED.replace(r#""next":3,"#, ""),
        HANDED
            .replace(r#""jobs":["#, r#""jobs":{"a":["#)
            .replace("]}", "]}}"),
        HANDED.replace(r#""status":"done""#, r#""status":1"#),
        HANDED.replace(r#""finished":2"#, r#""finished":"2""#),
        HANDED.replace(r#""id":2"#, r#""id":-2"#),
    ] {
        assert!(decode_jobs(&broken).is_err(), "{broken}");
    }
}

#[test]
/// What a later version adds: keys, and statuses this version cannot show.
fn handed_over_jobs_skip_what_this_version_does_not_know() {
    let read = |state: &str| {
        let (next, jobs) = decode_jobs(state).unwrap();
        (next, jobs.iter().map(|job| job.id).collect::<Vec<_>>())
    };
    assert_eq!(read(HANDED), (3, vec![2]));
    assert_eq!(
        read(&HANDED.replace(r#"{"next""#, r#"{"new":[],"next""#)),
        (3, vec![2])
    );
    assert_eq!(
        read(&HANDED.replace(r#""kind""#, r#""new":{},"kind""#)),
        (3, vec![2])
    );
    let paused = HANDED.replace(
        r#""jobs":["#,
        r#""jobs":[{"id":1,"kind":"y","status":"paused","created":1,"finished":null,"result":""},"#,
    );
    assert_eq!(read(&paused), (3, vec![2]));
}
