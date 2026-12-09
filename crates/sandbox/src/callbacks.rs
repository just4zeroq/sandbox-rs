//! Execution-scoped synchronous host callbacks.
//!
//! Python exposes `external_functions` as a mapping from identifiers to
//! callables. Rust cannot pass native closures into a Python interpreter, so
//! this module keeps the same public contract while routing calls through a
//! short-lived loopback JSON bridge during Monty execution.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;

use crate::backends::local::python_repr;
use crate::exceptions::{SandboxError, constructors};

/// Arguments passed to a synchronous host callback.
#[derive(Debug, Clone, Default)]
pub struct FunctionCall {
    pub args: Vec<Value>,
    pub kwargs: BTreeMap<String, Value>,
}

impl FunctionCall {
    pub fn new(args: Vec<Value>, kwargs: BTreeMap<String, Value>) -> Self {
        Self { args, kwargs }
    }
}

/// Synchronous callback running on the host.
pub type HostCallback = Arc<dyn Fn(FunctionCall) -> Result<Value, SandboxError> + Send + Sync>;

/// A registered callable. Only synchronous callbacks are accepted.
#[derive(Clone)]
pub enum Callback {
    Sync(HostCallback),
}

impl Callback {
    pub fn new<F>(function: F) -> Self
    where
        F: Fn(FunctionCall) -> Result<Value, SandboxError> + Send + Sync + 'static,
    {
        Self::Sync(Arc::new(function))
    }

    pub fn call(&self, call: FunctionCall) -> Result<Value, SandboxError> {
        match self {
            Self::Sync(function) => function(call),
        }
    }
}

impl From<HostCallback> for Callback {
    fn from(value: HostCallback) -> Self {
        Self::Sync(value)
    }
}

/// Mapping of Python-visible function names to host callbacks.
#[derive(Clone, Default)]
pub struct ExternalFunctions(BTreeMap<String, Callback>);

impl ExternalFunctions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: impl Into<String>, callback: impl Into<Callback>) {
        self.0.insert(name.into(), callback.into());
    }

    pub fn get(&self, name: &str) -> Option<&Callback> {
        self.0.get(name)
    }

    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.0.keys()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl<I, K, V> From<I> for ExternalFunctions
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<Callback>,
{
    fn from(value: I) -> Self {
        Self(
            value
                .into_iter()
                .map(|(name, callback)| (name.into(), callback.into()))
                .collect(),
        )
    }
}

const KEYWORDS: &[&str] = &[
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue",
    "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if", "import",
    "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while",
    "with", "yield",
];

pub fn is_valid_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first == '_' || first.is_alphabetic()) {
        return false;
    }
    if !chars.all(|c| c == '_' || c.is_alphanumeric()) {
        return false;
    }
    !KEYWORDS.contains(&name)
}

/// An execution-scoped registry with revocation semantics.
///
/// Wrappers retain only the shared registry and a name. Closing clears the
/// registry; a callback already acquired by the bridge is allowed to finish.
pub struct CallbackScope {
    functions: ExternalFunctions,
    registry: Arc<RwLock<BTreeMap<String, Callback>>>,
    server: Option<JoinHandle<()>>,
    address: String,
}

impl CallbackScope {
    pub fn new(functions: &ExternalFunctions) -> Result<Self, SandboxError> {
        for name in functions.names() {
            if !is_valid_identifier(name) {
                return Err(constructors::config(
                    "external_functions must map Python identifiers to callables",
                )
                .backend("monty")
                .op("exec"));
            }
        }

        let registry = Arc::new(RwLock::new(functions.0.clone()));
        let mut wrappers = ExternalFunctions::new();
        for name in functions.names() {
            let registry = Arc::clone(&registry);
            let callback_name = name.clone();
            wrappers.insert(
                name.clone(),
                Callback::new(move |call| {
                    let guard = registry
                        .try_read()
                        .map_err(|_| constructors::execution("Host callback registry is busy"))?;
                    let callback = guard.get(&callback_name).ok_or_else(|| {
                        constructors::execution("Host callback registration has expired")
                    })?;
                    callback.call(call)
                }),
            );
        }

        Ok(Self {
            functions: wrappers,
            registry,
            server: None,
            address: String::new(),
        })
    }

    pub async fn start(functions: &ExternalFunctions) -> Result<Self, SandboxError> {
        let mut scope = Self::new(functions)?;
        scope.listen().await?;
        Ok(scope)
    }

    async fn listen(&mut self) -> Result<(), SandboxError> {
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
            constructors::execution(format!("Failed to start callback bridge: {e}"))
        })?;
        let address = listener.local_addr().map_err(|e| {
            constructors::execution(format!("Failed to read callback address: {e}"))
        })?;
        self.address = address.to_string();

        let registry = Arc::clone(&self.registry);
        self.server = Some(tokio::spawn(async move {
            loop {
                let (socket, _) = match listener.accept().await {
                    Ok(value) => value,
                    Err(_) => break,
                };
                let registry = Arc::clone(&registry);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(socket);
                    let mut line = String::new();
                    let response = match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => handle_request(&registry, line.trim()).await,
                    };
                    let payload = match serde_json::to_string(&response) {
                        Ok(mut value) => {
                            value.push('\n');
                            value
                        }
                        Err(_) => return,
                    };
                    let _ = reader.get_mut().write_all(payload.as_bytes()).await;
                    let _ = reader.get_mut().shutdown().await;
                });
            }
        }));
        Ok(())
    }

    pub fn functions(&self) -> &ExternalFunctions {
        &self.functions
    }

    pub fn bridge_script(&self) -> String {
        let (host, port) = self.address.rsplit_once(':').unwrap_or(("127.0.0.1", "0"));
        callback_bridge_script(host, port, self.functions.names())
    }

    pub async fn close(&mut self) {
        if let Some(server) = self.server.take() {
            server.abort();
        }
        self.registry.write().await.clear();
        self.functions.0.clear();
    }
}

impl Drop for CallbackScope {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.abort();
        }
    }
}

#[derive(Debug, Deserialize)]
struct RpcRequest {
    name: String,
    #[serde(default)]
    args: Vec<Value>,
    #[serde(default)]
    kwargs: BTreeMap<String, Value>,
}

#[derive(Debug, Serialize)]
struct RpcResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

async fn handle_request(registry: &RwLock<BTreeMap<String, Callback>>, line: &str) -> RpcResponse {
    let request: RpcRequest = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(e) => {
            return RpcResponse {
                ok: false,
                value: None,
                error: Some(format!("Invalid host callback request: {e}")),
            };
        }
    };
    let callback = {
        let guard = registry.read().await;
        guard.get(&request.name).cloned()
    };
    let callback = match callback {
        Some(value) => value,
        None => {
            return RpcResponse {
                ok: false,
                value: None,
                error: Some(
                    constructors::execution("Host callback registration has expired").to_string(),
                ),
            };
        }
    };
    match callback.call(FunctionCall::new(request.args, request.kwargs)) {
        Ok(value) => RpcResponse {
            ok: true,
            value: Some(value),
            error: None,
        },
        Err(e) => RpcResponse {
            ok: false,
            value: None,
            error: Some(e.to_string()),
        },
    }
}

fn callback_bridge_script<'a>(
    host: &str,
    port: &str,
    names: impl Iterator<Item = &'a String>,
) -> String {
    let mut script = format!(
        "import socket as _sandbox_socket\n\
         import json as _sandbox_json\n\
         _SANDBOX_CALLBACK_ADDR = ({}, int({}))\n\
         def _sandbox_call_host(name, args, kwargs):\n\
         \x20   request = _sandbox_json.dumps({{'name': name, 'args': args, 'kwargs': kwargs}}, separators=(',', ':')) + '\\n'\n\
         \x20   with _sandbox_socket.create_connection(_SANDBOX_CALLBACK_ADDR, timeout=60.0) as _conn:\n\
         \x20       _conn.sendall(request.encode('utf-8'))\n\
         \x20       line = _conn.makefile('r').readline()\n\
         \x20   if not line:\n\
         \x20       raise RuntimeError('Host callback registration has expired')\n\
         \x20   response = _sandbox_json.loads(line)\n\
         \x20   if not response.get('ok'):\n\
         \x20       raise RuntimeError(response.get('error') or 'Host callback failed')\n\
         \x20   return response.get('value')\n",
        python_repr(host),
        python_repr(port)
    );
    for name in names {
        script.push_str(&format!(
            "def {}(*args, **kwargs):\n    return _sandbox_call_host({}, args, kwargs)\n",
            name,
            python_repr(name)
        ));
    }
    script
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_python_identifiers() {
        assert!(is_valid_identifier("add"));
        assert!(is_valid_identifier("_private"));
        assert!(is_valid_identifier("café"));
        assert!(!is_valid_identifier(""));
        assert!(!is_valid_identifier("1abc"));
        assert!(!is_valid_identifier("a-b"));
        assert!(!is_valid_identifier("class"));
    }

    #[test]
    fn rejects_invalid_registration_names() {
        let functions =
            ExternalFunctions::from([("not-valid", Callback::new(|_| Ok(Value::Null)))]);
        let error = match CallbackScope::new(&functions) {
            Ok(_) => panic!("invalid callback name was accepted"),
            Err(error) => error,
        };
        assert!(
            error
                .message
                .contains("external_functions must map Python identifiers")
        );
        assert_eq!(error.backend.as_deref(), Some("monty"));
        assert_eq!(error.op.as_deref(), Some("exec"));
    }

    #[test]
    fn bridge_defines_requested_functions() {
        let functions = ExternalFunctions::from([
            ("add", Callback::new(|_| Ok(Value::Null))),
            ("fetch", Callback::new(|_| Ok(Value::Null))),
        ]);
        let scope = CallbackScope::new(&functions).unwrap();
        let script = scope.bridge_script();
        assert!(script.contains("def add("));
        assert!(script.contains("def fetch("));
    }

    #[tokio::test]
    async fn bridge_invokes_registered_callback() {
        let functions = ExternalFunctions::from([(
            "double",
            Callback::new(|call| {
                let value = call.args.first().and_then(Value::as_i64).unwrap_or(0);
                Ok(Value::from(value * 2))
            }),
        )]);
        let mut scope = CallbackScope::start(&functions).await.unwrap();
        let script = format!("{}\nprint(double(21))\n", scope.bridge_script());
        let output = tokio::process::Command::new("python")
            .arg("-c")
            .arg(script)
            .output()
            .await;
        scope.close().await;
        let output = output.unwrap();
        assert!(
            output.status.success(),
            "python bridge failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "42");
    }
}
