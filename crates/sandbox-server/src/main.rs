//! Self-hosted sandbox control plane and hosted-jobs service.

mod authority;
mod common;
mod control_plane;
mod jobs;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use clap::{Parser, Subcommand};
use sqlx::sqlite::SqlitePoolOptions;
use tower_http::trace::TraceLayer;

use authority::interfaces::AuthorityStore;
use authority::store::InMemoryAuthorityStore;
use common::coordination::{LeaseCoordinator, SQLiteLeaseCoordinator};
use control_plane::{ControlPlaneService, ControlPlaneStore};
use jobs::{HostedJobConfiguration, JobRepository, SQLiteJobRepository, hosted_job_hmac};

#[derive(Debug, Parser)]
#[command(name = "sandbox-server", about = "Self-hosted sandbox control plane")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Database URL. Use sqlite::memory: for an ephemeral in-process database.
    #[arg(long, env = "SANDBOX_DATABASE_URL", default_value = "sqlite::memory:")]
    database: String,

    /// Address to bind.
    #[arg(long, env = "SANDBOX_HOST", default_value = "127.0.0.1")]
    host: String,

    /// Port to bind.
    #[arg(short, long, env = "SANDBOX_PORT", default_value_t = 8000)]
    port: u16,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the control plane and jobs service.
    Serve,
    /// Create an organization and print an API key.
    Bootstrap {
        #[arg(long, default_value = "default")]
        name: String,
    },
    /// Print version information.
    Version,
}

const DASHBOARD_HTML: &str = include_str!("../static/dashboard.html");
const DASHBOARD_CSS: &str = include_str!("../static/dashboard.css");
const DASHBOARD_JS: &str = include_str!("../static/dashboard.js");

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.command.unwrap_or(Commands::Serve) {
        Commands::Version => {
            println!("bespokelabs-sandbox-server {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Commands::Bootstrap { name } => {
            let store = InMemoryAuthorityStore::new();
            let org = AuthorityStore::create_organization(&store, &name).await?;
            let (key, secret) = store
                .issue_api_key(
                    &org.id,
                    "bootstrap",
                    &[
                        authority::models::Scope::Admin,
                        authority::models::Scope::SandboxesRead,
                        authority::models::Scope::SandboxesWrite,
                        authority::models::Scope::JobsRead,
                        authority::models::Scope::JobsWrite,
                    ],
                    None,
                )
                .await?;
            println!(
                "organization_id={}\napi_key_id={}\napi_key={}",
                org.id, key.id, secret
            );
            return Ok(());
        }
        Commands::Serve => {}
    }

    let pool = SqlitePoolOptions::new()
        .max_connections(16)
        .connect(&cli.database)
        .await?;

    // One schema owns tenant identity: the control-plane store also implements
    // the authority interface, exactly like the single reference store.
    let control_store = ControlPlaneStore::new(pool.clone());
    control_store.migrate().await?;
    let authority: Arc<dyn AuthorityStore> = Arc::new(control_store.clone());

    let hmac_secret = std::env::var("SANDBOX_JOB_HMAC_SECRET")
        .map(|value| value.into_bytes())
        .unwrap_or_else(|_| b"sandbox-server-default-hosted-job-hmac-secret".to_vec());
    if hmac_secret.len() < 32 {
        anyhow::bail!("SANDBOX_JOB_HMAC_SECRET must be at least 32 bytes");
    }
    let repository: Arc<dyn JobRepository> =
        Arc::new(SQLiteJobRepository::new(pool.clone(), hosted_job_hmac(&hmac_secret)).await?);

    let lease_coordinator = SQLiteLeaseCoordinator::new(pool.clone());
    lease_coordinator.initialize().await?;
    let coordinator: Arc<dyn LeaseCoordinator> = Arc::new(lease_coordinator);

    let cp_options = control_plane::ControlPlaneOptions {
        lease_coordinator: Some(coordinator.clone()),
        ..Default::default()
    };
    let cp_service = ControlPlaneService::new(control_store, authority.clone(), cp_options)
        .map_err(|error| anyhow::anyhow!(error.message))?;
    cp_service.start_supervision().await;
    let job_configuration = HostedJobConfiguration {
        bindings: Vec::new(),
        submit_bindings: BTreeMap::new(),
        hmac_secret: hmac_secret.clone(),
        admit: Arc::new(|_, _, _| false),
        job_lifetime: None,
        expose_provider_resource_id: false,
    };
    let (jobs_router, _job_service) = jobs::create_app(authority, repository, job_configuration)
        .map_err(|message| anyhow::anyhow!(message))?;

    let app = Router::new()
        .route("/", get(dashboard))
        .route("/dashboard", get(dashboard))
        .route("/dashboard/local", get(dashboard))
        .route("/static/dashboard.css", get(css_response))
        .route("/static/dashboard.js", get(js_response))
        .merge(control_plane::create_app(
            cp_service,
            control_plane::ApiOptions::default(),
        ))
        .merge(jobs_router)
        .layer(TraceLayer::new_for_http());

    let addr = format!("{}:{}", cli.host, cli.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    println!("sandbox-server listening on http://{addr}");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn css_response() -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, "text/css")],
        DASHBOARD_CSS,
    )
        .into_response()
}

async fn js_response() -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, "application/javascript")],
        DASHBOARD_JS,
    )
        .into_response()
}

async fn dashboard() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}
