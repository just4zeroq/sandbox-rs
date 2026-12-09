//! Shared fakes and fixtures for control-plane tests.
//!
//! The fakes mirror the reference test doubles: a runtime that records calls
//! and can be driven into the provider failure modes the service must translate
//! into structured, redacted errors.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Map, Value};

use crate::control_plane::runtime::{AgentOptions, RuntimeFactory, SandboxRuntime};
use crate::control_plane::service::{ControlPlaneOptions, ControlPlaneService};
use crate::control_plane::store::ControlPlaneStore;
use sandbox::exceptions::{ErrorKind, ErrorOutcome, SandboxError};
use sandbox::types::{
    AgentRunResult, ExposedPort, FileInfo, NetworkPolicy, SandboxResult, SandboxSessionState,
    SnapshotInfo, SnapshotKind,
};

/// Creation behaviour a fake factory reproduces.
#[derive(Clone, Default)]
pub enum Behaviour {
    /// Create a healthy runtime whose resource id derives from the config size.
    #[default]
    Created,
    /// Create a healthy runtime with a fixed provider resource id per backend.
    ResourceIds(BTreeMap<String, String>),
    /// Create a runtime whose executions fail with a structured error.
    FailingExecution,
    /// Report a timeout after the provider resource existed and was cleaned up.
    TimeoutAfterCreate,
    /// Report an ambiguous timeout that leaked a secret into its context.
    AmbiguousTimeout,
}

/// A live sandbox double that records executions and destruction.
pub struct FakeRuntime {
    backend: String,
    provider_resource_id: Option<String>,
    fail_execution: bool,
    calls: AtomicUsize,
    destroyed: AtomicBool,
}

impl FakeRuntime {
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    pub fn destroyed(&self) -> bool {
        self.destroyed.load(Ordering::SeqCst)
    }
}

fn unsupported(op: &str) -> SandboxError {
    SandboxError::with_kind(
        ErrorKind::FeatureNotSupported,
        format!("{op} is not supported."),
    )
}

#[async_trait]
impl SandboxRuntime for FakeRuntime {
    fn backend_name(&self) -> &str {
        &self.backend
    }

    fn provider_resource_id(&self) -> Option<String> {
        self.provider_resource_id.clone()
    }

    async fn execute_code(
        &self,
        code: &str,
        language: &str,
    ) -> Result<SandboxResult, SandboxError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_execution {
            return Err(SandboxError::with_kind(
                ErrorKind::Execution,
                "provider leaked password=SUPER_SECRET",
            )
            .backend(&self.backend)
            .op("execute")
            .context("password", "SUPER_SECRET")
            .context("exit_code", 17));
        }
        Ok(SandboxResult::ok(format!("{language}:{code}")))
    }

    async fn execute_command(
        &self,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<SandboxResult, SandboxError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut parts = vec![command.to_string()];
        parts.extend(args.unwrap_or_default().iter().cloned());
        Ok(SandboxResult::ok(parts.join(" ")))
    }

    async fn run_agent(
        &self,
        _prompt: &str,
        _options: &AgentOptions,
    ) -> Result<AgentRunResult, SandboxError> {
        Err(unsupported("run_agent"))
    }

    async fn set_network(&self, _policy: &NetworkPolicy) -> Result<(), SandboxError> {
        Ok(())
    }

    fn estimate_compute_cost(&self, _elapsed_secs: f64) -> f64 {
        0.25
    }

    async fn destroy(&self) -> Result<(), SandboxError> {
        self.destroyed.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn list_files(&self, _path: &str) -> Result<Vec<FileInfo>, SandboxError> {
        Ok(Vec::new())
    }

    async fn read_file(&self, _path: &str) -> Result<Vec<u8>, SandboxError> {
        Ok(Vec::new())
    }

    async fn write_file(&self, _path: &str, _content: &[u8]) -> Result<(), SandboxError> {
        Ok(())
    }

    async fn expose_port(&self, port: i32) -> Result<ExposedPort, SandboxError> {
        Ok(ExposedPort {
            port,
            url: format!("http://localhost:{port}"),
            headers: BTreeMap::new(),
        })
    }

    async fn snapshot(&self, kind: Option<SnapshotKind>) -> Result<SnapshotInfo, SandboxError> {
        Ok(SnapshotInfo {
            snapshot_id: "snap-fake".into(),
            backend: self.backend.clone(),
            created_at: None,
            kind: kind.map(|value| value.as_str().to_string()),
            state: None,
            details: BTreeMap::new(),
        })
    }

    async fn suspend(&self) -> Result<(), SandboxError> {
        Ok(())
    }

    async fn wake(&self) -> Result<(), SandboxError> {
        Ok(())
    }

    fn session_state(&self) -> Result<SandboxSessionState, SandboxError> {
        Ok(SandboxSessionState::new(self.backend.clone(), Map::new()))
    }
}

/// Factory double coordinating the created runtimes and the failure mode.
pub struct FakeFactory {
    created: Mutex<Vec<Arc<FakeRuntime>>>,
    live: Mutex<Vec<String>>,
    behaviour: Mutex<Behaviour>,
    calls: AtomicUsize,
}

impl Default for FakeFactory {
    fn default() -> Self {
        Self {
            created: Mutex::new(Vec::new()),
            live: Mutex::new(Vec::new()),
            behaviour: Mutex::new(Behaviour::Created),
            calls: AtomicUsize::new(0),
        }
    }
}

impl FakeFactory {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn set_behaviour(&self, behaviour: Behaviour) {
        *self.behaviour.lock().expect("behaviour") = behaviour;
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    pub fn created(&self) -> Vec<Arc<FakeRuntime>> {
        self.created.lock().expect("created").clone()
    }

    pub fn live(&self) -> Vec<String> {
        self.live.lock().expect("live").clone()
    }

    pub fn factory(self: &Arc<Self>) -> RuntimeFactory {
        let this = Arc::clone(self);
        Arc::new(move |backend: String, config: Value| {
            let this = Arc::clone(&this);
            Box::pin(async move { this.create(&backend, &config).await })
        })
    }

    async fn create(
        &self,
        backend: &str,
        config: &Value,
    ) -> Result<Arc<dyn SandboxRuntime>, SandboxError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let call = self.calls.load(Ordering::SeqCst);
        let behaviour = self.behaviour.lock().expect("behaviour").clone();
        match behaviour {
            Behaviour::AmbiguousTimeout => {
                // The provider created a resource that may still be running.
                let mut live = self.live.lock().expect("live");
                if live.is_empty() {
                    live.push("possibly-live-daytona-resource".to_string());
                }
                drop(live);
                Err(SandboxError::with_kind(
                    ErrorKind::Timeout,
                    "provider response contained SUPER_SECRET",
                )
                .backend(backend)
                .op("create")
                .context("cleanup_status", "unknown")
                .context("token", "SUPER_SECRET")
                .outcome(ErrorOutcome::Unknown))
            }
            Behaviour::TimeoutAfterCreate => {
                let resource_id = format!("daytona-{call}");
                self.live
                    .lock()
                    .expect("live")
                    .retain(|value| value != &resource_id);
                Err(
                    SandboxError::with_kind(ErrorKind::Timeout, "provider said secret=do-not-leak")
                        .backend(backend)
                        .op("create")
                        .context("cleanup_status", "deleted")
                        .context("provider_resource_id", resource_id)
                        .context("credential", "do-not-leak")
                        .outcome(ErrorOutcome::Failed),
                )
            }
            other => {
                let provider_resource_id = match &other {
                    Behaviour::ResourceIds(ids) => ids.get(backend).cloned(),
                    _ => Some(format!(
                        "provider-{}",
                        config.as_object().map(Map::len).unwrap_or(0)
                    )),
                };
                let runtime = Arc::new(FakeRuntime {
                    backend: backend.to_string(),
                    provider_resource_id,
                    fail_execution: matches!(other, Behaviour::FailingExecution),
                    calls: AtomicUsize::new(0),
                    destroyed: AtomicBool::new(false),
                });
                self.created
                    .lock()
                    .expect("created")
                    .push(Arc::clone(&runtime));
                Ok(runtime as Arc<dyn SandboxRuntime>)
            }
        }
    }
}

/// A control plane bound to a throwaway SQLite database.
pub struct TestPlane {
    pub service: Arc<ControlPlaneService>,
    pub factory: Arc<FakeFactory>,
    pub path: PathBuf,
}

/// Open a migrated control-plane store on a throwaway database.
///
/// The directory is leaked on purpose: the platform cannot always unlink an
/// open SQLite file on Windows, and the tests are short-lived.
pub async fn open_store(pepper: &str) -> ControlPlaneStore {
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("control-plane.db");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true),
        )
        .await
        .expect("sqlite pool");
    let store = ControlPlaneStore::with_pepper(pool, pepper);
    store.migrate().await.expect("control plane migration");
    std::mem::forget(directory);
    store
}

impl TestPlane {
    pub async fn open(options: ControlPlaneOptions) -> Self {
        Self::open_with_pepper(options, "test-pepper").await
    }

    pub async fn open_with_pepper(options: ControlPlaneOptions, pepper: &str) -> Self {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("control-plane.db");
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true),
            )
            .await
            .expect("sqlite pool");
        let store = ControlPlaneStore::with_pepper(pool, pepper);
        store.migrate().await.expect("control plane migration");
        let authority: Arc<dyn crate::authority::interfaces::AuthorityStore> =
            Arc::new(store.clone());
        let factory = FakeFactory::new();
        let options = ControlPlaneOptions {
            sandbox_factory: factory.factory(),
            ..options
        };
        let service = ControlPlaneService::new(Arc::new(store), authority, options)
            .await
            .expect("service");
        // Keep the database alive for the duration of the test run; the
        // platform cannot always unlink an open SQLite file on Windows.
        std::mem::forget(directory);
        Self {
            service,
            factory,
            path,
        }
    }

    pub async fn bootstrap(&self, name: &str) -> (Value, String) {
        let (organization, key) = self
            .service
            .bootstrap_organization(name)
            .await
            .expect("bootstrap organization");
        let secret = key
            .get("secret")
            .and_then(Value::as_str)
            .expect("secret")
            .to_string();
        (organization, secret)
    }

    pub fn organization_id(organization: &Value) -> String {
        organization
            .get("id")
            .and_then(Value::as_str)
            .expect("organization id")
            .to_string()
    }
}

/// Read every row of a statement from the on-disk control-plane database.
pub async fn fetch_all(path: &Path, sql: &str) -> Vec<sqlx::sqlite::SqliteRow> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(path)
                .read_only(true),
        )
        .await
        .expect("read-only pool");
    let rows = sqlx::query(sql).fetch_all(&pool).await.expect("query");
    pool.close().await;
    rows
}

/// Field value of the first row, mirroring `row[column]` in the reference.
pub fn column_text(row: &sqlx::sqlite::SqliteRow, column: &str) -> Option<String> {
    use sqlx::Row;
    row.try_get::<Option<String>, _>(column).ok().flatten()
}
