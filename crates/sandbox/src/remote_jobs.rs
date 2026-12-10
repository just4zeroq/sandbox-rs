//! Remote hosted-jobs HTTP client.

use std::collections::BTreeMap;
use std::time::Duration;

use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::exceptions::SandboxError;
use crate::remote::RemoteSandboxError;
use crate::types::{JobSpec, JobState, Usage};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RemoteJobTaskFailure {
    #[serde(default)]
    pub task_id: String,
    #[serde(default)]
    pub index: i32,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RemoteJobTasks {
    #[serde(default)]
    pub total: i32,
    #[serde(default)]
    pub succeeded: i32,
    #[serde(default)]
    pub failed: i32,
    #[serde(default)]
    pub running: i32,
    #[serde(default)]
    pub pending: i32,
    #[serde(default)]
    pub failures: Vec<RemoteJobTaskFailure>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RemoteJobResult {
    #[serde(default)]
    pub job_id: String,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub usage: Option<Usage>,
    #[serde(default)]
    pub artifacts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteJobStatus {
    pub job_id: String,
    pub state: JobState,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub finished_at: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub tasks: Option<RemoteJobTasks>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RemoteJobList {
    #[serde(default)]
    pub jobs: Vec<RemoteJobStatus>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RemoteJobClient {
    base_url: String,
    api_key: Option<String>,
    http: reqwest::Client,
}

impl RemoteJobClient {
    pub fn new(base_url: &str, api_key: Option<String>) -> Result<Self, SandboxError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| crate::exceptions::constructors::connection(e.to_string()))?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key,
            http,
        })
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        payload: Option<&Value>,
        extra_headers: Option<&BTreeMap<String, String>>,
    ) -> Result<Value, RemoteSandboxError> {
        let url = format!("{}{path}", self.base_url);
        let mut req = self.http.request(method, &url);
        if let Some(key) = &self.api_key {
            req = req.header("Authorization", format!("Bearer {key}"));
        }
        if let Some(headers) = extra_headers {
            for (key, value) in headers {
                req = req.header(key, value);
            }
        }
        if let Some(payload) = payload {
            req = req.json(payload);
        }
        let response = req.send().await.map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: None,
            code: None,
        })?;
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err(RemoteSandboxError {
                message: format!("HTTP {status}: {body}"),
                status: Some(status),
                code: serde_json::from_str::<Value>(&body)
                    .ok()
                    .and_then(|v| v.get("code").and_then(Value::as_str).map(String::from)),
            });
        }
        if body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&body).map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: Some(status),
            code: None,
        })
    }

    pub async fn submit(
        &self,
        spec: &JobSpec,
        idempotency_key: Option<&str>,
        labels: Option<&BTreeMap<String, String>>,
        extra_headers: Option<&BTreeMap<String, String>>,
    ) -> Result<RemoteJobStatus, RemoteSandboxError> {
        spec.validate().map_err(|e| RemoteSandboxError {
            message: e.message,
            status: None,
            code: Some(e.code.as_str().to_string()),
        })?;
        let mut payload = serde_json::to_value(spec).unwrap_or(Value::Null);
        if let Some(labels) = labels {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "labels".into(),
                    serde_json::to_value(labels).unwrap_or(Value::Null),
                );
            }
        }
        let mut headers = BTreeMap::new();
        if let Some(key) = idempotency_key {
            headers.insert("Idempotency-Key".to_string(), key.to_string());
        }
        if let Some(extra) = extra_headers {
            headers.extend(extra.clone());
        }
        let value = self
            .request(
                reqwest::Method::POST,
                "/v1/jobs",
                Some(&payload),
                Some(&headers),
            )
            .await?;
        serde_json::from_value(value).map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: None,
            code: None,
        })
    }

    pub async fn list(
        &self,
        labels: Option<&BTreeMap<String, String>>,
        cursor: Option<&str>,
        limit: Option<i32>,
    ) -> Result<RemoteJobList, RemoteSandboxError> {
        let mut params = Vec::new();
        if let Some(labels) = labels {
            params.push(format!(
                "labels={}",
                urlencode(&serde_json::to_string(labels).unwrap_or_default())
            ));
        }
        if let Some(cursor) = cursor {
            params.push(format!("cursor={}", urlencode(cursor)));
        }
        if let Some(limit) = limit {
            params.push(format!("limit={limit}"));
        }
        let path = format!(
            "/v1/jobs{}",
            if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            }
        );
        let value = self
            .request(reqwest::Method::GET, &path, None, None)
            .await?;
        serde_json::from_value(value).map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: None,
            code: None,
        })
    }

    pub async fn find(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<RemoteJobStatus>, RemoteSandboxError> {
        let mut headers = BTreeMap::new();
        headers.insert("Idempotency-Key".to_string(), idempotency_key.to_string());
        let value = self
            .request(reqwest::Method::GET, "/v1/jobs/find", None, Some(&headers))
            .await?;
        if value.is_null() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_value(value).map_err(|e| {
            RemoteSandboxError {
                message: e.to_string(),
                status: None,
                code: None,
            }
        })?))
    }

    pub async fn status(&self, job_id: &str) -> Result<RemoteJobStatus, RemoteSandboxError> {
        let value = self
            .request(
                reqwest::Method::GET,
                &format!("/v1/jobs/{}", urlencode(job_id)),
                None,
                None,
            )
            .await?;
        serde_json::from_value(value).map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: None,
            code: None,
        })
    }

    pub async fn result(
        &self,
        job_id: &str,
    ) -> Result<Option<RemoteJobResult>, RemoteSandboxError> {
        let value = self
            .request(
                reqwest::Method::GET,
                &format!("/v1/jobs/{}/result", urlencode(job_id)),
                None,
                None,
            )
            .await?;
        if value.is_null() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_value(value).map_err(|e| {
            RemoteSandboxError {
                message: e.to_string(),
                status: None,
                code: None,
            }
        })?))
    }

    pub async fn logs(&self, job_id: &str, tail: i32) -> Result<String, RemoteSandboxError> {
        let value = self
            .request(
                reqwest::Method::GET,
                &format!("/v1/jobs/{}/logs?tail={}", urlencode(job_id), tail),
                None,
                None,
            )
            .await?;
        Ok(value
            .get("logs")
            .or_else(|| value.get("output"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string())
    }

    /// Stream incremental log chunks over SSE.
    ///
    /// Mirrors the reference `stream_logs`: bounded frame/line/total sizes,
    /// `message` frames carry a `chunk`, `done` closes the stream and `error`
    /// frames surface as a stream error rather than being silently dropped.
    pub async fn stream_logs(
        &self,
        job_id: &str,
        tail: i32,
        follow: bool,
    ) -> Result<
        futures::stream::BoxStream<'static, Result<String, RemoteSandboxError>>,
        RemoteSandboxError,
    > {
        if !(0..=1000).contains(&tail) {
            return Err(stream_error(
                "tail must be an integer between 0 and 1000",
                "invalid_request",
            ));
        }
        let url = format!(
            "{}/v1/jobs/{}/logs/stream?tail={}&follow={}",
            self.base_url,
            urlencode(job_id),
            tail,
            if follow { "true" } else { "false" }
        );
        let mut request = self
            .http
            .get(&url)
            .header(reqwest::header::ACCEPT, "text/event-stream");
        if let Some(key) = &self.api_key {
            request = request.header("Authorization", format!("Bearer {key}"));
        }
        let response = request.send().await.map_err(|_| {
            stream_error(
                "Hosted-job transport unavailable; remote outcome unknown",
                "connection",
            )
        })?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(RemoteSandboxError {
                message: "Hosted-job HTTP request rejected".to_string(),
                status: Some(status),
                code: Some("http_status".to_string()),
            });
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !content_type.starts_with("text/event-stream") {
            return Err(stream_error(
                "Invalid hosted-job log stream content type",
                "invalid_response",
            ));
        }

        let chunks: Box<dyn futures::Stream<Item = Result<Vec<u8>, ()>> + Unpin + Send> = Box::new(
            response
                .bytes_stream()
                .map(|chunk| chunk.map(|bytes| bytes.to_vec()).map_err(|_| ())),
        );
        let state = LogStreamState {
            chunks,
            buffer: Vec::new(),
            event_name: String::new(),
            data_lines: Vec::new(),
            frame_bytes: 0,
            total_bytes: 0,
            done: false,
        };
        Ok(Box::pin(futures::stream::unfold(
            state,
            |mut state| async move {
                loop {
                    if state.done {
                        return None;
                    }
                    if let Some(index) = state.buffer.iter().position(|byte| *byte == b'\n') {
                        let raw: Vec<u8> = state.buffer.drain(..=index).collect();
                        if raw.len() > MAX_SSE_LINE_BYTES {
                            state.done = true;
                            return Some((
                                Err(stream_error(
                                    "Hosted-job log stream line limit exceeded",
                                    "invalid_response",
                                )),
                                state,
                            ));
                        }
                        let Ok(line) = String::from_utf8(raw) else {
                            state.done = true;
                            return Some((
                                Err(stream_error(
                                    "Invalid UTF-8 in hosted-job log stream",
                                    "invalid_response",
                                )),
                                state,
                            ));
                        };
                        let stripped = line.trim_end_matches(['\r', '\n']);
                        if stripped.is_empty() {
                            match state.dispatch() {
                                Ok(Some(chunk)) => return Some((Ok(chunk), state)),
                                Ok(None) => continue,
                                Err(error) => {
                                    state.done = true;
                                    return Some((Err(error), state));
                                }
                            }
                        }
                        if stripped.starts_with(':') {
                            continue;
                        }
                        state.frame_bytes += stripped.len() + 1;
                        if state.frame_bytes > MAX_SSE_FRAME_BYTES {
                            state.done = true;
                            return Some((
                                Err(stream_error(
                                    "Hosted-job log stream frame limit exceeded",
                                    "invalid_response",
                                )),
                                state,
                            ));
                        }
                        if let Some((field, value)) = stripped.split_once(':') {
                            let value = value.strip_prefix(' ').unwrap_or(value);
                            match field {
                                "event" => state.event_name = value.to_string(),
                                "data" => state.data_lines.push(value.to_string()),
                                _ => {}
                            }
                        }
                        continue;
                    }
                    match state.chunks.next().await {
                        Some(Ok(bytes)) => {
                            state.total_bytes += bytes.len();
                            if state.total_bytes > MAX_SSE_RESPONSE_BYTES
                                || state.buffer.len() + bytes.len() > MAX_SSE_LINE_BYTES
                            {
                                state.done = true;
                                return Some((
                                    Err(stream_error(
                                        "Hosted-job log stream size limit exceeded",
                                        "invalid_response",
                                    )),
                                    state,
                                ));
                            }
                            state.buffer.extend_from_slice(&bytes);
                        }
                        Some(Err(())) => {
                            state.done = true;
                            return Some((
                                Err(stream_error(
                                    "Hosted-job log stream interrupted",
                                    "connection",
                                )),
                                state,
                            ));
                        }
                        None => {
                            if !state.data_lines.is_empty() {
                                if let Ok(Some(chunk)) = state.dispatch() {
                                    return Some((Ok(chunk), state));
                                }
                            }
                            return None;
                        }
                    }
                }
            },
        )))
    }

    pub async fn wait(
        &self,
        job_id: &str,
        timeout_secs: Option<f64>,
        poll_secs: f64,
        on_poll: Option<&dyn Fn(&RemoteJobStatus)>,
    ) -> Result<RemoteJobStatus, RemoteSandboxError> {
        let start = std::time::Instant::now();
        loop {
            let status = self.status(job_id).await?;
            if let Some(callback) = on_poll {
                callback(&status);
            }
            if status.state.is_terminal() {
                return Ok(status);
            }
            if let Some(timeout) = timeout_secs {
                if start.elapsed().as_secs_f64() >= timeout {
                    return Err(RemoteSandboxError {
                        message: format!("Timed out waiting for job '{job_id}'"),
                        status: None,
                        code: Some("timeout".into()),
                    });
                }
            }
            tokio::time::sleep(Duration::from_secs_f64(poll_secs)).await;
        }
    }

    pub async fn cancel(&self, job_id: &str) -> Result<RemoteJobStatus, RemoteSandboxError> {
        let value = self
            .request(
                reqwest::Method::POST,
                &format!("/v1/jobs/{}/cancel", urlencode(job_id)),
                Some(&json!({})),
                None,
            )
            .await?;
        serde_json::from_value(value).map_err(|e| RemoteSandboxError {
            message: e.to_string(),
            status: None,
            code: None,
        })
    }
}

const MAX_SSE_LINE_BYTES: usize = 128 * 1024;
const MAX_SSE_FRAME_BYTES: usize = 256 * 1024;
const MAX_SSE_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

fn stream_error(message: impl Into<String>, code: &str) -> RemoteSandboxError {
    RemoteSandboxError {
        message: message.into(),
        status: None,
        code: Some(code.to_string()),
    }
}

fn invalid_frame() -> RemoteSandboxError {
    stream_error("Invalid hosted-job log stream frame", "invalid_response")
}

struct LogStreamState {
    chunks: Box<dyn futures::Stream<Item = Result<Vec<u8>, ()>> + Unpin + Send>,
    buffer: Vec<u8>,
    event_name: String,
    data_lines: Vec<String>,
    frame_bytes: usize,
    total_bytes: usize,
    done: bool,
}

impl LogStreamState {
    fn dispatch(&mut self) -> Result<Option<String>, RemoteSandboxError> {
        if self.data_lines.is_empty() {
            self.event_name.clear();
            self.frame_bytes = 0;
            return Ok(None);
        }
        let name = std::mem::take(&mut self.event_name);
        let data = std::mem::take(&mut self.data_lines).join("\n");
        self.frame_bytes = 0;
        let payload: Value = serde_json::from_str(&data).map_err(|_| invalid_frame())?;
        if !payload.is_object() {
            return Err(invalid_frame());
        }
        match name.as_str() {
            "done" => {
                self.done = true;
                Ok(None)
            }
            "error" => {
                self.done = true;
                Err(stream_error("Hosted-job log stream failed", "stream_error"))
            }
            "message" | "" => payload
                .get("chunk")
                .and_then(Value::as_str)
                .map(str::to_string)
                .map(Some)
                .ok_or_else(invalid_frame),
            _ => Err(stream_error(
                "Invalid hosted-job log stream event",
                "invalid_response",
            )),
        }
    }
}

fn urlencode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn sse_client(frames: &'static str) -> RemoteJobClient {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{frames}"
            );
            stream.write_all(response.as_bytes()).expect("write");
        });
        RemoteJobClient::new(&format!("http://{address}"), None).expect("client")
    }

    #[tokio::test]
    async fn stream_logs_yields_message_chunks_until_done() {
        let client = sse_client(
            "event: message\ndata: {\"chunk\":\"hello\"}\n\n\
             event: message\ndata: {\"chunk\":\" world\"}\n\n\
             event: done\ndata: {\"done\":true}\n\n",
        );
        let stream = client
            .stream_logs("job_1", 100, false)
            .await
            .expect("stream");
        let items: Vec<Result<String, RemoteSandboxError>> = stream.collect().await;
        let chunks: Vec<String> = items.into_iter().map(|item| item.expect("chunk")).collect();
        assert_eq!(chunks, vec!["hello", " world"]);
    }

    #[tokio::test]
    async fn stream_logs_surfaces_error_frames() {
        let client = sse_client("event: error\ndata: {\"error\":\"boom\"}\n\n");
        let stream = client.stream_logs("job_1", 0, true).await.expect("stream");
        let items: Vec<Result<String, RemoteSandboxError>> = stream.collect().await;
        assert_eq!(items.len(), 1);
        let error = items[0].as_ref().err().expect("stream error");
        assert_eq!(error.code.as_deref(), Some("stream_error"));
    }

    #[tokio::test]
    async fn stream_logs_validates_tail_before_the_request() {
        let client = RemoteJobClient::new("http://127.0.0.1:1", None).expect("client");
        for tail in [-1, 1001] {
            let error = client
                .stream_logs("job_1", tail, false)
                .await
                .err()
                .expect("invalid tail");
            assert_eq!(error.code.as_deref(), Some("invalid_request"));
        }
    }
}
