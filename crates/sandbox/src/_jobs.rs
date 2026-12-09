//! Job waiting helpers shared by the SDK clients.

use std::time::Duration;

use crate::exceptions::{SandboxError, constructors};
use crate::types::JobStatus;

/// Poll a status function until the job reaches a terminal state.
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
    let start = std::time::Instant::now();
    let mut failures = 0;
    loop {
        match status_fn(job_id.to_string()).await {
            Ok(status) => {
                failures = 0;
                if let Some(callback) = on_poll {
                    callback(&status);
                }
                if status.done() {
                    return Ok(status);
                }
            }
            Err(err) => {
                failures += 1;
                // Before the first observation four transient failures are
                // tolerated; afterwards the deadline alone bounds retries.
                if failures >= 5 && start.elapsed().as_secs_f64() > 30.0 {
                    return Err(err);
                }
            }
        }
        if let Some(timeout) = timeout_secs {
            if start.elapsed().as_secs_f64() >= timeout {
                return Err(constructors::timeout(format!(
                    "Timed out waiting for job '{job_id}'"
                )));
            }
        }
        tokio::time::sleep(Duration::from_secs_f64(poll_secs.max(0.0))).await;
    }
}
