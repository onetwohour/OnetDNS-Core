//! Progress of the management API's long-running jobs, kept across generations and handed over to
//! a successor process.

use std::sync::Arc;

use onetdns_control::ApiResponse;
use onetdns_core::MutexExt;

use super::subscriptions::error_response;
use super::ControlDeps;
use crate::threads::track_service_thread;

impl ControlDeps {
    /// Runs `work` on its own thread; the response carries the job id.
    pub(super) fn start_job(
        self: &Arc<Self>,
        kind: &'static str,
        work: impl FnOnce(&Self) -> Result<(), String> + Send + 'static,
    ) -> ApiResponse {
        match self.run_job(kind, work) {
            Ok(id) => (
                "200 OK",
                "application/json",
                format!("{{\"id\":{id},\"status\":\"running\"}}"),
            ),
            Err(error) => error_response("503 Service Unavailable", &error),
        }
    }

    pub(super) fn run_job(
        self: &Arc<Self>,
        kind: &'static str,
        work: impl FnOnce(&Self) -> Result<(), String> + Send + 'static,
    ) -> Result<u64, String> {
        let id = self.jobs.create(kind).ok_or("Too many jobs are running")?;
        let deps = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name(format!("{kind}-{id}"))
            .spawn(move || match work(&deps) {
                Ok(()) => deps.jobs.finish(id, true, String::new()),
                Err(error) => deps.jobs.finish(id, false, error),
            });
        match spawned {
            Ok(thread) => {
                track_service_thread(&self.service_threads, thread);
                Ok(id)
            }
            Err(error) => {
                let message = format!("Could not start the job thread: {error}");
                self.jobs.finish(id, false, message.clone());
                Err(message)
            }
        }
    }
}

/// Progress of long-running jobs.
pub(crate) struct JobRegistry {
    jobs: std::sync::Mutex<std::collections::HashMap<u64, Job>>,
    next: std::sync::atomic::AtomicU64,
    cap: usize,
}

#[derive(Clone)]
struct Job {
    id: u64,
    kind: String,
    /// One of `STATUSES`.
    status: &'static str,
    created: u64,
    /// `None` while running.
    finished: Option<u64>,
    result: String,
}

/// Jobs kept; the oldest finished one goes first when full.
const JOB_HISTORY: usize = 64;

const STATUSES: [&str; 3] = ["running", "done", "failed"];

/// Result of a job that was running when its process handed over to a successor.
const JOB_INTERRUPTED: &str = "Stopped when the service moved to a new process";

impl Default for JobRegistry {
    fn default() -> Self {
        JobRegistry::new(JOB_HISTORY)
    }
}

impl JobRegistry {
    fn new(cap: usize) -> Self {
        JobRegistry {
            jobs: std::sync::Mutex::new(std::collections::HashMap::new()),
            next: std::sync::atomic::AtomicU64::new(1),
            cap: cap.max(1),
        }
    }

    /// `None` when one is already running.
    pub(crate) fn create(&self, kind: &str) -> Option<u64> {
        use std::sync::atomic::Ordering;
        let mut g = self.jobs.lock_recover();
        if g.len() >= self.cap {
            if let Some(&oldest) = g
                .iter()
                .filter(|(_, j)| j.status != "running")
                .map(|(k, _)| k)
                .min()
            {
                g.remove(&oldest);
            } else {
                return None;
            }
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        g.insert(
            id,
            Job {
                id,
                kind: kind.to_string(),
                status: "running",
                created: onetdns_core::unix_now(),
                finished: None,
                result: String::new(),
            },
        );
        Some(id)
    }

    pub(crate) fn finish(&self, id: u64, ok: bool, result: String) {
        if let Some(j) = self.jobs.lock_recover().get_mut(&id) {
            j.status = if ok { "done" } else { "failed" };
            j.finished = Some(onetdns_core::unix_now());
            j.result = result;
        }
    }

    fn job_json(j: &Job) -> String {
        format!(
            "{{\"id\":{},\"kind\":{},\"status\":\"{}\",\"created\":{},\"finished\":{},\"result\":{}}}",
            j.id,
            onetdns_core::json::escape(&j.kind),
            j.status,
            j.created,
            j.finished.map(|f| f.to_string()).unwrap_or_else(|| "null".to_string()),
            onetdns_core::json::escape(&j.result)
        )
    }

    pub(crate) fn list_json(&self) -> String {
        let g = self.jobs.lock_recover();
        let mut items: Vec<&Job> = g.values().collect();
        items.sort_by_key(|j| std::cmp::Reverse(j.id));
        format!(
            "[{}]",
            items
                .iter()
                .map(|j| Self::job_json(j))
                .collect::<Vec<_>>()
                .join(",")
        )
    }

    pub(crate) fn get_json(&self, id: u64) -> Option<String> {
        self.jobs.lock_recover().get(&id).map(Self::job_json)
    }

    /// The jobs and the next ID, for a successor process.
    pub(crate) fn export(&self) -> String {
        use std::sync::atomic::Ordering;
        let g = self.jobs.lock_recover();
        let mut items: Vec<&Job> = g.values().collect();
        items.sort_by_key(|j| j.id);
        format!(
            "{{\"next\":{},\"jobs\":[{}]}}",
            self.next.load(Ordering::Relaxed),
            items
                .iter()
                .map(|j| Self::job_json(j))
                .collect::<Vec<_>>()
                .join(",")
        )
    }

    /// Takes over a predecessor's jobs. The ones it was running stopped with it.
    pub(crate) fn adopt(&self, state: &str) -> Result<(), String> {
        use std::sync::atomic::Ordering;
        let (next, jobs) = decode_jobs(state)?;
        let now = onetdns_core::unix_now();
        let mut g = self.jobs.lock_recover();
        for mut job in jobs {
            if job.status == "running" {
                job.status = "failed";
                job.finished = Some(now);
                job.result = JOB_INTERRUPTED.to_string();
            }
            g.entry(job.id).or_insert(job);
        }
        while g.len() > self.cap {
            let Some(&oldest) = g.keys().min() else {
                break;
            };
            g.remove(&oldest);
        }
        self.next.fetch_max(next, Ordering::Relaxed);
        Ok(())
    }
}

/// `JobRegistry::export`'s format. Keys this version does not know are skipped, and so is a job in
/// a status it does not know; a malformed value it knows rejects the whole state.
fn decode_jobs(state: &str) -> Result<(u64, Vec<Job>), String> {
    use onetdns_core::json::{self, Json};
    let top = json::parse(state)?;
    if !matches!(top, Json::Obj(_)) {
        return Err("The jobs must be an object".to_string());
    }
    let next = top
        .get("next")
        .and_then(Json::as_u64)
        .ok_or("The next job ID must be an integer")?;
    let entries = top
        .get("jobs")
        .and_then(Json::as_array)
        .ok_or("The jobs must be an array")?;
    let mut jobs = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let fail = |what: &str| format!("jobs[{index}]: {what}");
        if !matches!(entry, Json::Obj(_)) {
            return Err(fail("must be an object"));
        }
        let number = |key: &str| {
            entry
                .get(key)
                .and_then(Json::as_u64)
                .ok_or_else(|| fail(&format!("{key} must be an integer")))
        };
        let text = |key: &str| {
            entry
                .get(key)
                .and_then(Json::as_str)
                .ok_or_else(|| fail(&format!("{key} must be a string")))
        };
        let status = text("status")?;
        let Some(status) = STATUSES.into_iter().find(|known| *known == status) else {
            continue;
        };
        let finished = match entry.get("finished") {
            Some(Json::Null) => None,
            _ => Some(number("finished")?),
        };
        let id = number("id")?;
        if id >= next {
            return Err(fail("the ID must be below the next job ID"));
        }
        jobs.push(Job {
            id,
            kind: text("kind")?.to_string(),
            status,
            created: number("created")?,
            finished,
            result: text("result")?.to_string(),
        });
    }
    Ok((next, jobs))
}

#[cfg(test)]
#[path = "../../tests/unit/control_api/jobs.rs"]
mod tests;
