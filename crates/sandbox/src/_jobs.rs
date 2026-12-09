//! Detached job helpers shared by the SDK clients.
//!
//! Ported from `_jobs.py`: only backends with a native job service may run
//! jobs, and the wait loop tolerates transient provider read failures.

use std::time::{Duration, Instant};

use crate::exceptions::{ErrorKind, SandboxError, constructors};
use crate::types::JobStatus;

const PROVIDER_READ_ATTEMPTS: usize = 5;
const PROVIDER_READ_MAX_BACKOFF: f64 = 60.0;

/// Raise unless the named backend runs jobs natively.
pub fn check_supports_jobs(
    backend_name: &str,
    supports_jobs: bool,
    op: &str,
) -> Result<(), SandboxError> {
    if !supports_jobs {
        return Err(constructors::feature(format!(
            "The '{backend_name}' backend does not support jobs; use SandboxClient('gcp_batch') or SandboxClient('kubernetes')"
        ))
        .backend(backend_name)
        .op(op));
    }
    Ok(())
}

/// Return the backend name if it runs jobs natively, else raise.
pub fn job_runner(backend_name: &str, supports_jobs: bool, op: &str) -> Result<(), SandboxError> {
    check_supports_jobs(backend_name, supports_jobs, op)
}

/// True for the backends implementing the native job protocol.
pub fn backend_supports_jobs(backend_name: &str) -> bool {
    matches!(backend_name, "gcp_batch" | "kubernetes")
}

struct Waiter {
    job_id: String,
    timeout: Option<f64>,
    deadline: Option<Instant>,
    poll: f64,
    failures: usize,
    observed: bool,
    last: Option<JobStatus>,
}

impl Waiter {
    fn new(job_id: &str, timeout_secs: Option<f64>, poll_secs: f64) -> Result<Self, SandboxError> {
        if timeout_secs.is_some_and(|value| value < 0.0) {
            return Err(constructors::config("timeout_secs must be >= 0"));
        }
        Ok(Self {
            job_id: job_id.to_string(),
            timeout: timeout_secs,
            deadline: timeout_secs.map(|value| Instant::now() + Duration::from_secs_f64(value)),
            poll: 0.1_f64.max(poll_secs),
            failures: 0,
            observed: false,
            last: None,
        })
    }

    fn remaining(&self) -> Option<f64> {
        let deadline = self.deadline?;
        Some(
            deadline
                .saturating_duration_since(Instant::now())
                .as_secs_f64(),
        )
    }

    fn timeout_error(&self) -> SandboxError {
        let state = self
            .last
            .as_ref()
            .map(|status| status.state.as_str())
            .unwrap_or("unobserved");
        let timeout = self.timeout.unwrap_or(0.0);
        constructors::timeout(format!(
            "Timed out after {timeout}s waiting for the job; last state: {state}"
        ))
        .op("wait_job")
        .context("job_id", self.job_id.clone())
        .context("state", state)
    }

    fn observed(&mut self, status: &JobStatus) -> Result<Option<Duration>, SandboxError> {
        self.failures = 0;
        self.last = Some(status.clone());
        if status.done() {
            return Ok(None);
        }
        self.observed = true;
        let remaining = self.remaining();
        if remaining.is_some_and(|value| value <= 0.0) {
            return Err(self.timeout_error());
        }
        Ok(Some(delay(self.poll, remaining)))
    }

    fn failed(&mut self, err: SandboxError) -> Result<Duration, SandboxError> {
        if matches!(
            err.kind,
            ErrorKind::Configuration
                | ErrorKind::Authentication
                | ErrorKind::BackendNotInstalled
                | ErrorKind::FeatureNotSupported
        ) {
            return Err(err);
        }
        self.failures += 1;
        let remaining = self.remaining();
        if remaining.is_some_and(|value| value <= 0.0) {
            return if self.observed {
                Err(self.timeout_error())
            } else {
                Err(err)
            };
        }
        if self.failures >= PROVIDER_READ_ATTEMPTS && !self.observed {
            return Err(err);
        }
        let index = self.failures.min(PROVIDER_READ_ATTEMPTS) - 1;
        let backoff = (PROVIDER_READ_MAX_BACKOFF).min(self.poll * 2_f64.powi(index as i32));
        Ok(max_with_remaining(backoff, remaining))
    }
}

fn delay(poll: f64, remaining: Option<f64>) -> Duration {
    max_with_remaining(poll, remaining)
}

fn max_with_remaining(delay: f64, remaining: Option<f64>) -> Duration {
    let value = match remaining {
        Some(remaining) => delay.max(0.0).min(remaining),
        None => delay.max(0.0),
    };
    Duration::from_secs_f64(value)
}

/// Poll a synchronous status function until the job reaches a terminal state.
pub fn wait_sync<F>(
    mut status_fn: F,
    job_id: &str,
    timeout_secs: Option<f64>,
    poll_secs: f64,
    on_poll: Option<&dyn Fn(&JobStatus)>,
) -> Result<JobStatus, SandboxError>
where
    F: FnMut(&str) -> Result<JobStatus, SandboxError>,
{
    let mut waiter = Waiter::new(job_id, timeout_secs, poll_secs)?;
    loop {
        let status = match status_fn(job_id) {
            Ok(status) => status,
            Err(err) => {
                let delay = waiter.failed(err)?;
                std::thread::sleep(delay);
                continue;
            }
        };
        if let Some(callback) = on_poll {
            callback(&status);
        }
        let Some(delay) = waiter.observed(&status)? else {
            return Ok(status);
        };
        std::thread::sleep(delay);
    }
}

/// Poll an asynchronous status function until the job reaches a terminal state.
pub async fn wait_async<F, Fut>(
    mut status_fn: F,
    job_id: &str,
    timeout_secs: Option<f64>,
    poll_secs: f64,
    on_poll: Option<&dyn Fn(&JobStatus)>,
) -> Result<JobStatus, SandboxError>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<JobStatus, SandboxError>>,
{
    let mut waiter = Waiter::new(job_id, timeout_secs, poll_secs)?;
    loop {
        let status = match status_fn(job_id.to_string()).await {
            Ok(status) => status,
            Err(err) => {
                let delay = waiter.failed(err)?;
                tokio::time::sleep(delay).await;
                continue;
            }
        };
        if let Some(callback) = on_poll {
            callback(&status);
        }
        let Some(delay) = waiter.observed(&status)? else {
            return Ok(status);
        };
        tokio::time::sleep(delay).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::types::JobState;

    use super::*;

    #[test]
    fn unsupported_backends_raise_feature_error() {
        let error = match check_supports_jobs("local", false, "submit") {
            Ok(()) => panic!("local backend must not support jobs"),
            Err(error) => error,
        };
        assert_eq!(error.kind, ErrorKind::FeatureNotSupported);
        assert!(error.message.contains("use SandboxClient('gcp_batch')"));
    }

    #[tokio::test]
    async fn wait_async_returns_terminal_status() {
        let calls = AtomicUsize::new(0);
        let polls = AtomicUsize::new(0);
        let status = wait_async(
            |_: String| {
                let calls = &calls;
                async move {
                    let index = calls.fetch_add(1, Ordering::SeqCst);
                    let state = if index == 0 {
                        JobState::Running
                    } else {
                        JobState::Succeeded
                    };
                    Ok(JobStatus::new("job-1", state))
                }
            },
            "job-1",
            Some(5.0),
            0.1,
            Some(&|_| {
                polls.fetch_add(1, Ordering::SeqCst);
            }),
        )
        .await
        .unwrap();
        assert_eq!(status.state, JobState::Succeeded);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(polls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn wait_async_timeout_reports_last_state() {
        let error = match wait_async(
            |_: String| async { Ok(JobStatus::new("job-2", JobState::Running)) },
            "job-2",
            Some(0.1),
            0.1,
            None,
        )
        .await
        {
            Ok(_) => panic!("wait should have timed out"),
            Err(error) => error,
        };
        assert_eq!(error.kind, ErrorKind::Timeout);
        assert!(error.message.contains("last state: running"));
    }
}
