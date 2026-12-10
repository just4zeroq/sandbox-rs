//! Command-line entry point for the sandbox control plane.
//!
//! Everything is configured from the environment, exactly like the reference
//! entry point: one process serves the sandboxes API, and the hosted-jobs API
//! when a job signing secret is configured.

use std::collections::BTreeMap;
use std::sync::Arc;

use rust_decimal::Decimal;
use serde::Deserialize;
use sqlx::sqlite::SqlitePoolOptions;

use crate::authority::interfaces::AuthorityStore;
use crate::control_plane::api::{ApiOptions, router as create_app};
use crate::control_plane::provenance::derive_provenance_key;
use crate::control_plane::service::{ControlPlaneOptions, ControlPlaneService};
use crate::control_plane::store::ControlPlaneStore;

/// Provider settings copied from the environment, never persisted with values.
pub const PROVIDER_ENVIRONMENT: &[(&str, &[&str])] = &[
    ("daytona", &["DAYTONA_API_KEY"]),
    ("e2b", &["E2B_API_KEY"]),
    ("modal", &["MODAL_TOKEN_ID", "MODAL_TOKEN_SECRET"]),
    ("runpod", &["RUNPOD_API_KEY"]),
    ("tensorlake", &["TENSORLAKE_API_KEY"]),
    ("boxd", &["BOXD_API_KEY"]),
    ("maritime", &["MARITIME_API_KEY"]),
];

/// Environment variables read by [`configuration_from_environment`].
pub fn environment() -> BTreeMap<String, String> {
    std::env::vars().collect()
}

/// Copy expected provider settings without persisting their values.
pub fn provider_settings_from_environment(
    environ: &BTreeMap<String, String>,
) -> BTreeMap<String, BTreeMap<String, String>> {
    PROVIDER_ENVIRONMENT
        .iter()
        .map(|(backend, names)| {
            let settings = names
                .iter()
                .map(|name| {
                    (
                        (*name).to_string(),
                        environ.get(*name).cloned().unwrap_or_default(),
                    )
                })
                .collect();
            ((*backend).to_string(), settings)
        })
        .collect()
}

/// Parse `BESPOKE_ALLOWED_BACKENDS`, failing closed when unset or empty.
pub fn allowed_backends_from_environment(
    environ: &BTreeMap<String, String>,
) -> Result<Vec<String>, String> {
    let raw = environ
        .get("BESPOKE_ALLOWED_BACKENDS")
        .map(String::as_str)
        .unwrap_or("");
    let backends: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(String::from)
        .collect();
    if backends.is_empty() {
        return Err(
            "BESPOKE_ALLOWED_BACKENDS is required (comma-separated list of enabled backends)"
                .to_string(),
        );
    }
    Ok(backends)
}

/// Every deployment knob of the reference entry point.
#[derive(Debug, Clone)]
pub struct ServerConfiguration {
    pub key_pepper: String,
    pub admin_token: String,
    pub database_path: String,
    pub database_url: Option<String>,
    pub allowed_backends: Vec<String>,
    pub destroy_on_close: bool,
    pub provider_settings: BTreeMap<String, BTreeMap<String, String>>,
    pub customer_markup: Decimal,
    pub supervision_interval_secs: f64,
    pub resource_sampling_interval_secs: f64,
    pub idle_timeout_secs: f64,
    pub allow_unrecorded_snapshots: bool,
    pub session_cookie_secure: bool,
    pub enable_local_dashboard_login: bool,
    pub session_ttl_seconds: i64,
    pub host: String,
    pub port: u16,
}

fn flag(environ: &BTreeMap<String, String>, name: &str, default: &str) -> bool {
    environ.get(name).map(String::as_str).unwrap_or(default) != "0"
}

fn number(environ: &BTreeMap<String, String>, name: &str, default: &str) -> f64 {
    environ
        .get(name)
        .and_then(|value| value.trim().parse::<f64>().ok())
        .unwrap_or_else(|| default.parse::<f64>().unwrap_or_default())
}

/// Read the configuration, failing closed on the required secrets.
pub fn configuration_from_environment(
    environ: &BTreeMap<String, String>,
) -> Result<ServerConfiguration, String> {
    let key_pepper = environ
        .get("BESPOKE_API_KEY_PEPPER")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "BESPOKE_API_KEY_PEPPER is required".to_string())?;
    let admin_token = environ
        .get("BESPOKE_CONTROL_PLANE_ADMIN_TOKEN")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "BESPOKE_CONTROL_PLANE_ADMIN_TOKEN is required".to_string())?;
    let allowed_backends = allowed_backends_from_environment(environ)?;
    let database_path = environ
        .get("BESPOKE_CONTROL_PLANE_DB")
        .cloned()
        .unwrap_or_else(|| "./bespoke-control-plane.db".to_string());
    let database_url = environ
        .get("BESPOKE_CONTROL_PLANE_DATABASE_URL")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let customer_markup = environ
        .get("BESPOKE_CUSTOMER_MARKUP")
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|| "1".to_string())
        .parse::<Decimal>()
        .map_err(|_| "BESPOKE_CUSTOMER_MARKUP must be a decimal number".to_string())?;
    let session_ttl_seconds = number(environ, "BESPOKE_DASHBOARD_SESSION_TTL_SECS", "28800") as i64;
    let port = number(environ, "PORT", "8000") as u16;
    Ok(ServerConfiguration {
        key_pepper,
        admin_token,
        database_path,
        database_url,
        allowed_backends,
        destroy_on_close: flag(environ, "BESPOKE_DESTROY_ON_CLOSE", "1"),
        provider_settings: provider_settings_from_environment(environ),
        customer_markup,
        supervision_interval_secs: number(environ, "BESPOKE_SUPERVISION_INTERVAL_SECS", "30"),
        resource_sampling_interval_secs: number(
            environ,
            "BESPOKE_RESOURCE_SAMPLING_INTERVAL_SECS",
            "15",
        ),
        idle_timeout_secs: number(environ, "BESPOKE_IDLE_TIMEOUT_SECS", "0"),
        allow_unrecorded_snapshots: environ
            .get("BESPOKE_ALLOW_UNRECORDED_SNAPSHOTS")
            .map(String::as_str)
            .unwrap_or("0")
            == "1",
        session_cookie_secure: flag(environ, "BESPOKE_SESSION_COOKIE_SECURE", "1"),
        enable_local_dashboard_login: environ
            .get("BESPOKE_ENABLE_LOCAL_DASHBOARD_LOGIN")
            .map(String::as_str)
            .unwrap_or("0")
            == "1",
        session_ttl_seconds,
        host: environ
            .get("HOST")
            .cloned()
            .unwrap_or_else(|| "127.0.0.1".to_string()),
        port,
    })
}

/// Map the configuration onto the control-plane service options.
pub fn control_plane_options(configuration: &ServerConfiguration) -> ControlPlaneOptions {
    ControlPlaneOptions {
        customer_markup: configuration.customer_markup,
        allowed_backends: Some(configuration.allowed_backends.clone()),
        provider_settings: configuration.provider_settings.clone(),
        supervision_interval_secs: configuration.supervision_interval_secs,
        resource_sampling_interval_secs: configuration.resource_sampling_interval_secs,
        idle_timeout_secs: if configuration.idle_timeout_secs <= 0.0 {
            None
        } else {
            Some(configuration.idle_timeout_secs)
        },
        allow_unrecorded_snapshots: configuration.allow_unrecorded_snapshots,
        destroy_on_close: configuration.destroy_on_close,
        provenance_key: derive_provenance_key(configuration.key_pepper.as_bytes()).ok(),
        ..Default::default()
    }
}

/// Build the API options from the configuration.
pub fn api_options(configuration: &ServerConfiguration) -> ApiOptions {
    ApiOptions {
        admin_token: Some(configuration.admin_token.clone()),
        session_cookie_secure: configuration.session_cookie_secure,
        enable_local_dashboard_login: configuration.enable_local_dashboard_login,
        session_ttl_seconds: configuration.session_ttl_seconds,
        ..Default::default()
    }
}

/// Open the SQLite control-plane store named by the configuration.
pub async fn open_store(configuration: &ServerConfiguration) -> anyhow::Result<ControlPlaneStore> {
    let pool = SqlitePoolOptions::new()
        .max_connections(16)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&configuration.database_path)
                .create_if_missing(true),
        )
        .await?;
    let store = ControlPlaneStore::with_pepper(pool, configuration.key_pepper.clone());
    store
        .migrate()
        .await
        .map_err(|error| anyhow::anyhow!(error.message))?;
    Ok(store)
}

/// Run the HTTP server until shutdown.
///
/// `BESPOKE_CONTROL_PLANE_DATABASE_URL` selects PostgreSQL, exactly as the
/// reference's entry point does; without it the SQLite file is used.
pub async fn serve(configuration: ServerConfiguration) -> anyhow::Result<()> {
    if let Some(url) = configuration.database_url.clone() {
        return serve_postgres(configuration, url).await;
    }
    serve_sqlite(configuration).await
}

async fn serve_sqlite(configuration: ServerConfiguration) -> anyhow::Result<()> {
    let store = open_store(&configuration).await?;
    let authority: Arc<dyn AuthorityStore> = Arc::new(store.clone());
    // Several instances may share one database, so the watchdog holds a
    // fenced lease before it acts.
    let lease = crate::common::coordination::SQLiteLeaseCoordinator::new(store.pool().clone());
    lease.initialize().await?;
    let mut options = control_plane_options(&configuration);
    options.lease_coordinator =
        Some(Arc::new(lease) as Arc<dyn crate::common::coordination::LeaseCoordinator>);
    let jobs = build_jobs_router(&store, Arc::clone(&authority)).await?;
    let service = ControlPlaneService::new(Arc::new(store), authority, options)
        .await
        .map_err(|error| anyhow::anyhow!(error.message))?;
    service.start_supervision().await;

    let mut app = create_app(Arc::clone(&service), api_options(&configuration));
    if let Some(jobs) = jobs {
        app = app.merge(jobs);
    }
    let app = app.layer(tower_http::trace::TraceLayer::new_for_http());

    let address = format!("{}:{}", configuration.host, configuration.port);
    let listener = tokio::net::TcpListener::bind(&address).await?;
    println!("sandbox-server listening on http://{address}");
    axum::serve(listener, app).await?;
    service.close().await;
    Ok(())
}

/// Run the server on one shared PostgreSQL database.
///
/// Several instances may serve the same database: every claim in the store is
/// decided by a row lock, and the watchdog holds a fenced lease before it acts.
async fn serve_postgres(configuration: ServerConfiguration, url: String) -> anyhow::Result<()> {
    use crate::common::coordination::{LeaseCoordinator, PostgresLeaseCoordinator};
    use crate::control_plane::interfaces::SandboxStore;
    use crate::control_plane::postgres_store::PostgresStore;

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(16)
        .connect(&url)
        .await?;
    let store = Arc::new(
        PostgresStore::connect(pool.clone(), &configuration.key_pepper)
            .await
            .map_err(|error| anyhow::anyhow!(error.to_string()))?,
    );
    let authority: Arc<dyn AuthorityStore> = Arc::clone(&store) as Arc<dyn AuthorityStore>;
    let lease = PostgresLeaseCoordinator::new(pool.clone())
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let mut options = control_plane_options(&configuration);
    options.lease_coordinator = Some(Arc::new(lease) as Arc<dyn LeaseCoordinator>);
    let sandbox_store: Arc<dyn SandboxStore> = Arc::clone(&store) as Arc<dyn SandboxStore>;
    let service = ControlPlaneService::new(sandbox_store, Arc::clone(&authority), options)
        .await
        .map_err(|error| anyhow::anyhow!(error.message))?;
    service.start_supervision().await;

    let mut app = create_app(Arc::clone(&service), api_options(&configuration));
    // Both APIs share the same pool, so the same organizations, API keys and
    // audit rows serve the jobs routes as serve the sandbox routes.
    if let Some(configuration) = job_configuration_from_environment(&environment())? {
        use crate::jobs::{PostgresHostedJobRepository, hosted_job_hmac};

        let repository: Arc<dyn crate::jobs::JobRepository> = Arc::new(
            PostgresHostedJobRepository::new(
                pool.clone(),
                hosted_job_hmac(&configuration.hmac_secret),
            )
            .await
            .map_err(|error| anyhow::anyhow!(error.message))?,
        );
        app = app.merge(jobs_router(
            repository,
            Arc::clone(&authority),
            configuration,
        )?);
    }
    let app = app.layer(tower_http::trace::TraceLayer::new_for_http());
    let address = format!("{}:{}", configuration.host, configuration.port);
    let listener = tokio::net::TcpListener::bind(&address).await?;
    println!("sandbox-server listening on http://{address}");
    axum::serve(listener, app).await?;
    service.close().await;
    Ok(())
}

/// Build the hosted-jobs routes when a signing secret is configured.
///
/// The reference composes both APIs on one server from one database; the same
/// `organizations`, `api_keys`, and `audit_log` rows serve both.
async fn build_jobs_router(
    store: &ControlPlaneStore,
    authority: Arc<dyn AuthorityStore>,
) -> anyhow::Result<Option<axum::Router>> {
    use crate::jobs::{SQLiteJobRepository, hosted_job_hmac};

    let Some(configuration) = job_configuration_from_environment(&environment())? else {
        return Ok(None);
    };
    let repository: Arc<dyn crate::jobs::JobRepository> = Arc::new(
        SQLiteJobRepository::new(
            store.pool().clone(),
            hosted_job_hmac(&configuration.hmac_secret),
        )
        .await?,
    );
    Ok(Some(jobs_router(repository, authority, configuration)?))
}

#[derive(Debug, Deserialize)]
struct RegionCandidateConfig {
    region: String,
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    subnetwork: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JobBindingConfig {
    id: String,
    version: i32,
    backend: String,
    account: String,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    cluster: Option<String>,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    organizations: Vec<String>,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    regions: Option<Vec<RegionCandidateConfig>>,
    #[serde(default)]
    region_quota: Option<BTreeMap<String, f64>>,
}

/// Build the hosted-job configuration from operator-supplied bindings.
///
/// `SANDBOX_JOB_HMAC_SECRET` turns the API on; `BESPOKE_JOB_BINDINGS` supplies
/// a JSON array of bindings. Binding membership gates tenants in the jobs API,
/// so a deployment cannot accidentally expose a dispatch route with no
/// usable backend behind it.
fn job_configuration_from_environment(
    environ: &BTreeMap<String, String>,
) -> anyhow::Result<Option<crate::jobs::HostedJobConfiguration>> {
    use crate::jobs::adapters::{
        GcpBatchHostedAdapter, GcpBatchJobClient, KubernetesHostedJobAdapter, KubernetesJobClient,
        RegionCandidate,
    };
    use crate::jobs::{ConfiguredJobBinding, HostedJobAdapter, HostedJobConfiguration, JobBinding};

    let Some(secret) = environ
        .get("SANDBOX_JOB_HMAC_SECRET")
        .filter(|value| !value.trim().is_empty())
    else {
        return Ok(None);
    };
    if secret.len() < 32 {
        anyhow::bail!("SANDBOX_JOB_HMAC_SECRET must be at least 32 bytes");
    }
    let raw = environ
        .get("BESPOKE_JOB_BINDINGS")
        .map(String::as_str)
        .unwrap_or("");
    if raw.trim().is_empty() {
        eprintln!("BESPOKE_JOB_BINDINGS is not set; hosted jobs API is disabled");
        return Ok(None);
    }
    let configured: Vec<JobBindingConfig> = serde_json::from_str(raw)
        .map_err(|error| anyhow::anyhow!("Invalid BESPOKE_JOB_BINDINGS: {error}"))?;
    let needs_kubernetes = configured.iter().any(|item| item.backend == "kubernetes");
    let needs_gcp = configured.iter().any(|item| item.backend == "gcp_batch");
    let kubernetes = if needs_kubernetes {
        Some(
            KubernetesJobClient::from_map(environ)
                .map_err(anyhow::Error::msg)?
                .client_factory(),
        )
    } else {
        None
    };
    let gcp = if needs_gcp {
        Some(GcpBatchJobClient::from_map(environ).map_err(anyhow::Error::msg)?)
    } else {
        None
    };

    let mut bindings = Vec::new();
    let mut submit_bindings = BTreeMap::new();
    for item in configured {
        let backend = item.backend.clone();
        if backend != "kubernetes" && backend != "gcp_batch" {
            anyhow::bail!(
                "hosted jobs backend '{backend}' is not wired; use kubernetes or gcp_batch"
            );
        }
        let binding = JobBinding {
            id: item.id,
            version: item.version,
            backend,
            account: item.account,
            project: item.project,
            region: item.region,
            cluster: item.cluster,
            namespace: item.namespace,
            target: item.target,
        };
        let context = item.context.clone();
        let regions: Vec<RegionCandidate> = item
            .regions
            .unwrap_or_default()
            .into_iter()
            .map(|candidate| RegionCandidate {
                region: candidate.region,
                network: candidate.network,
                subnetwork: candidate.subnetwork,
            })
            .collect();
        let quota = item.region_quota;
        let kubernetes_factory = kubernetes.clone();
        let gcp_client = gcp.clone();
        let owned = binding.clone();
        let configured = ConfiguredJobBinding::new(binding, item.organizations, move || {
            let adapter: Box<dyn HostedJobAdapter> = match owned.backend.as_str() {
                "kubernetes" => {
                    let factory = kubernetes_factory
                        .as_ref()
                        .ok_or_else(|| "Kubernetes client is not configured".to_string())?;
                    Box::new(KubernetesHostedJobAdapter::new(
                        owned.clone(),
                        Arc::clone(factory),
                        context.clone(),
                    )?)
                }
                "gcp_batch" => {
                    let client = gcp_client
                        .as_ref()
                        .ok_or_else(|| "Cloud Batch client is not configured".to_string())?;
                    Box::new(GcpBatchHostedAdapter::with_options(
                        owned.clone(),
                        client.client_factory(),
                        regions.clone(),
                        quota.clone(),
                        Some(client.quota_factory()),
                        Some(client.cancel_factory()),
                        Some(client.logging_factory()),
                    )?)
                }
                other => return Err(format!("hosted jobs backend '{other}' is not wired")),
            };
            Ok(adapter)
        })
        .map_err(anyhow::Error::msg)?;
        submit_bindings.insert(configured.binding.id.clone(), configured.binding.version);
        bindings.push(configured);
    }
    let configuration = HostedJobConfiguration {
        bindings,
        submit_bindings,
        hmac_secret: secret.as_bytes().to_vec(),
        // Tenant membership and binding versions are enforced by the jobs API.
        admit: Arc::new(|_, _, _| true),
        job_lifetime: None,
        expose_provider_resource_id: false,
    };
    configuration.validate().map_err(anyhow::Error::msg)?;
    Ok(Some(configuration))
}

/// Compose the jobs API on whichever repository the deployment chose.
fn jobs_router(
    repository: Arc<dyn crate::jobs::JobRepository>,
    authority: Arc<dyn AuthorityStore>,
    configuration: crate::jobs::HostedJobConfiguration,
) -> anyhow::Result<axum::Router> {
    use crate::jobs::create_app as jobs_app;

    let (router, _service) = jobs_app(authority, repository, configuration)
        .map_err(|message| anyhow::anyhow!(message))?;
    Ok(router)
}

/// Read the environment and serve, exiting with the reference message.
pub async fn main() -> anyhow::Result<()> {
    let configuration = match configuration_from_environment(&environment()) {
        Ok(configuration) => configuration,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(1);
        }
    };
    serve(configuration).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn environ(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect()
    }

    #[test]
    fn allowed_backends_fail_closed_when_unset_or_empty() {
        let unset = allowed_backends_from_environment(&BTreeMap::new()).expect_err("unset");
        assert!(unset.contains("BESPOKE_ALLOWED_BACKENDS"));

        assert!(
            allowed_backends_from_environment(&environ(&[("BESPOKE_ALLOWED_BACKENDS", " , , ")]))
                .is_err()
        );

        assert_eq!(
            allowed_backends_from_environment(&environ(&[(
                "BESPOKE_ALLOWED_BACKENDS",
                "daytona, modal ,"
            )]))
            .expect("parsed"),
            vec!["daytona".to_string(), "modal".to_string()]
        );
    }

    #[test]
    fn required_secrets_fail_closed() {
        let missing_pepper =
            configuration_from_environment(&BTreeMap::new()).expect_err("pepper is required");
        assert!(missing_pepper.contains("BESPOKE_API_KEY_PEPPER"));

        let missing_token = configuration_from_environment(&environ(&[
            ("BESPOKE_API_KEY_PEPPER", "pepper"),
            ("BESPOKE_ALLOWED_BACKENDS", "daytona"),
        ]))
        .expect_err("admin token is required");
        assert!(missing_token.contains("BESPOKE_CONTROL_PLANE_ADMIN_TOKEN"));
    }

    #[test]
    fn configuration_is_built_from_the_environment() {
        let configuration = configuration_from_environment(&environ(&[
            ("BESPOKE_API_KEY_PEPPER", "pepper"),
            ("BESPOKE_CONTROL_PLANE_ADMIN_TOKEN", "admin"),
            ("BESPOKE_CONTROL_PLANE_DB", "/tmp/control-plane.db"),
            ("BESPOKE_ALLOWED_BACKENDS", "daytona,e2b"),
            ("BESPOKE_DESTROY_ON_CLOSE", "0"),
        ]))
        .expect("configuration");

        assert_eq!(configuration.allowed_backends, vec!["daytona", "e2b"]);
        assert!(!configuration.destroy_on_close);
        assert_eq!(configuration.database_path, "/tmp/control-plane.db");
        assert!(configuration.session_cookie_secure);
        assert!(!configuration.enable_local_dashboard_login);
        assert_eq!(configuration.session_ttl_seconds, 8 * 60 * 60);
        assert_eq!(configuration.host, "127.0.0.1");
        assert_eq!(configuration.port, 8000);
        assert_eq!(configuration.customer_markup, Decimal::ONE);

        let options = control_plane_options(&configuration);
        assert_eq!(
            options.allowed_backends,
            Some(vec!["daytona".to_string(), "e2b".to_string()])
        );
        assert!(!options.destroy_on_close);
        assert!(options.idle_timeout_secs.is_none());
        assert!(options.provenance_key.is_some());
    }

    #[test]
    fn provider_settings_copy_expected_variables_only() {
        let settings = provider_settings_from_environment(&environ(&[
            ("DAYTONA_API_KEY", "daytona-key"),
            ("MODAL_TOKEN_ID", "modal-id"),
            ("UNRELATED_SECRET", "ignored"),
        ]));
        assert_eq!(
            settings
                .get("daytona")
                .and_then(|item| item.get("DAYTONA_API_KEY")),
            Some(&"daytona-key".to_string())
        );
        assert_eq!(
            settings
                .get("modal")
                .and_then(|item| item.get("MODAL_TOKEN_SECRET")),
            Some(&String::new())
        );
        assert_eq!(
            settings.get("e2b").and_then(|item| item.get("E2B_API_KEY")),
            Some(&String::new())
        );
        assert_eq!(settings.len(), PROVIDER_ENVIRONMENT.len());
    }

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn job_environment(bindings: &str) -> BTreeMap<String, String> {
        environ(&[
            ("SANDBOX_JOB_HMAC_SECRET", SECRET),
            ("BESPOKE_JOB_BINDINGS", bindings),
            ("KUBERNETES_API_URL", "https://cluster.example"),
            ("KUBERNETES_TOKEN", "token"),
        ])
    }

    #[test]
    fn job_configuration_builds_kubernetes_bindings() {
        let bindings = r#"[{
            "id": "cluster-a",
            "version": 2,
            "backend": "kubernetes",
            "account": "team",
            "namespace": "team-ns",
            "organizations": ["org_1"]
        }]"#;
        let configuration = job_configuration_from_environment(&job_environment(bindings))
            .expect("configuration")
            .expect("jobs enabled");
        assert_eq!(configuration.bindings.len(), 1);
        assert_eq!(configuration.bindings[0].binding.id, "cluster-a");
        assert_eq!(configuration.bindings[0].binding.version, 2);
        assert_eq!(
            configuration.bindings[0].binding.namespace.as_deref(),
            Some("team-ns")
        );
        assert_eq!(configuration.submit_bindings.get("cluster-a"), Some(&2));
        assert!(configuration.validate().is_ok());
    }

    #[test]
    fn job_configuration_fails_closed_on_bad_input() {
        assert!(
            job_configuration_from_environment(&BTreeMap::new())
                .expect("no jobs")
                .is_none()
        );
        let short = environ(&[("SANDBOX_JOB_HMAC_SECRET", "short")]);
        assert!(job_configuration_from_environment(&short).is_err());
        let unsupported =
            job_environment(r#"[{"id":"b","version":1,"backend":"unknown","account":"a"}]"#);
        assert!(job_configuration_from_environment(&unsupported).is_err());
    }

    #[test]
    fn job_configuration_builds_gcp_batch_bindings() {
        let bindings = r#"[{
            "id": "batch-a",
            "version": 3,
            "backend": "gcp_batch",
            "account": "team",
            "project": "my-project",
            "region": "us-central1",
            "organizations": ["org_1"],
            "regions": [
                {"region": "us-central1"},
                {"region": "us-east1", "network": "projects/p/global/networks/default"}
            ],
            "region_quota": {"CPUS": 16}
        }]"#;
        let mut environment = job_environment(bindings);
        environment.insert("GOOGLE_OAUTH_ACCESS_TOKEN".into(), "token".into());
        let configuration = job_configuration_from_environment(&environment)
            .expect("configuration")
            .expect("jobs enabled");
        assert_eq!(configuration.bindings.len(), 1);
        assert_eq!(
            configuration.bindings[0].binding.project.as_deref(),
            Some("my-project")
        );
        assert_eq!(configuration.submit_bindings.get("batch-a"), Some(&3));
        // The adapter factory must be usable, not merely present.
        assert!((configuration.bindings[0].adapter_factory)().is_ok());
        assert!(configuration.validate().is_ok());
    }
}
