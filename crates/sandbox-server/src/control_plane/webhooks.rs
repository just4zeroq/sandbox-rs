//! SSRF-safe client webhooks with HMAC signing and bounded redacted payloads.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use hmac::{Hmac, Mac};
use reqwest::Url;
use reqwest::redirect::Policy;
use serde_json::{Map, Value, json};
use sha2::Sha256;

use crate::control_plane::security::redact_payload;
use crate::control_plane::store::canonical;

pub const WEBHOOK_MAX_PAYLOAD_BYTES: usize = 4096;
pub const WEBHOOK_EVENT_TYPES: &[&str] =
    &["unexpected_exit", "stale_observation", "failed_cleanup"];
const MAX_URL_LENGTH: usize = 2048;
const FORBIDDEN_HOSTNAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
];
const FORBIDDEN_SUFFIXES: &[&str] = &[".localhost", ".local", ".internal"];

/// Resolve a hostname to candidate IP strings.
pub type WebhookResolver = dyn Fn(&str, u16) -> Vec<String> + Send + Sync;

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedWebhook {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub pinned_ip: String,
}

/// Return whether an address may never be a webhook destination.
pub fn is_disallowed_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => is_disallowed_ipv4(ip),
        IpAddr::V6(ip) => is_disallowed_ipv6(ip),
    }
}

fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
    {
        return true;
    }
    // Ranges ipaddress marks reserved that std does not expose.
    if octets[0] == 0
        || octets[0] >= 240
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
    {
        return true;
    }
    // 100.64.0.0/10 carrier-grade NAT.
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    // Unique-local and link-local.
    if (ip.segments()[0] & 0xfe00) == 0xfc00 || (ip.segments()[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // IPv4-mapped addresses inherit the IPv4 policy.
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_disallowed_ipv4(mapped);
    }
    let segments = ip.segments();
    // ::/8 reserved, 100::/64 discard-only, 2001:db8::/32 documentation.
    segments[0] == 0
        || (segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0)
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
}

fn default_resolver(hostname: &str, port: u16) -> Vec<String> {
    match (hostname, port).to_socket_addrs() {
        Ok(addresses) => addresses
            .map(|address| address.ip().to_string())
            .collect::<Vec<_>>(),
        Err(_) => Vec::new(),
    }
}

/// Validate that a webhook target URL is HTTPS and not SSRF-routable.
pub fn validate_webhook_url(
    url: &str,
    allow_insecure_local: bool,
    resolver: Option<&WebhookResolver>,
) -> Result<String, String> {
    resolve_webhook_target(url, allow_insecure_local, resolver)?;
    Ok(url.trim().to_string())
}

/// Validate a webhook URL and return `(scheme, host, port, path, pinned_ip)`.
///
/// Fails closed on DNS resolution failures and rejects private, loopback,
/// link-local, metadata, multicast, reserved, or unspecified IP addresses.
pub fn resolve_webhook_target(
    url: &str,
    allow_insecure_local: bool,
    resolver: Option<&WebhookResolver>,
) -> Result<ResolvedWebhook, String> {
    let cleaned = url.trim();
    if cleaned.is_empty() || cleaned.chars().count() > MAX_URL_LENGTH {
        return Err("webhook URL must be non-empty and at most 2048 chars".into());
    }
    let parsed = Url::parse(cleaned).map_err(|error| {
        if error.to_string().contains("port") {
            "webhook URL contains an invalid port".to_string()
        } else {
            "webhook URL is not a valid absolute URL".to_string()
        }
    })?;
    let scheme = parsed.scheme().to_lowercase();
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("webhook URL must not include embedded credentials".into());
    }
    let Some(hostname) = parsed.host_str() else {
        return Err("webhook URL must include a hostname".into());
    };
    let host_lower = hostname.to_lowercase();
    let host_lower = host_lower.trim_end_matches('.').to_string();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = parsed.port().unwrap_or(default_port);

    let mut path = if parsed.path().is_empty() {
        "/".to_string()
    } else {
        parsed.path().to_string()
    };
    if let Some(query) = parsed.query() {
        path = format!("{path}?{query}");
    }

    let literal: Option<IpAddr> = host_lower.parse().ok();
    let is_local_target = host_lower == "localhost" || literal.is_some_and(|ip| ip.is_loopback());

    if scheme == "http" {
        if !(allow_insecure_local && is_local_target) {
            return Err("webhook URL must use https://".into());
        }
    } else if scheme != "https" {
        return Err("webhook URL must use https://".into());
    }

    if let Some(ip) = literal {
        if allow_insecure_local && ip.is_loopback() {
            return Ok(ResolvedWebhook {
                scheme,
                host: host_lower,
                port,
                path,
                pinned_ip: ip.to_string(),
            });
        }
        if is_disallowed_ip(ip) {
            return Err("webhook URL target IP address is not allowed".into());
        }
        return Ok(ResolvedWebhook {
            scheme,
            host: host_lower,
            port,
            path,
            pinned_ip: ip.to_string(),
        });
    }

    if FORBIDDEN_HOSTNAMES.contains(&host_lower.as_str())
        || FORBIDDEN_SUFFIXES
            .iter()
            .any(|suffix| host_lower.ends_with(suffix))
    {
        if allow_insecure_local && host_lower == "localhost" {
            return Ok(ResolvedWebhook {
                scheme,
                host: host_lower,
                port,
                path,
                pinned_ip: "127.0.0.1".into(),
            });
        }
        return Err("webhook URL target hostname is not allowed".into());
    }

    let resolved = match resolver {
        Some(resolver) => resolver(&host_lower, port),
        None => default_resolver(&host_lower, port),
    };
    if resolved.is_empty() {
        return Err("webhook URL hostname could not be resolved".into());
    }
    let mut validated: Vec<String> = Vec::new();
    for raw in resolved {
        let Ok(address) = raw.parse::<IpAddr>() else {
            return Err("webhook URL resolved to an invalid IP address".into());
        };
        if allow_insecure_local && address.is_loopback() {
            validated.push(address.to_string());
            continue;
        }
        if is_disallowed_ip(address) {
            return Err("webhook URL resolved to a disallowed IP address".into());
        }
        validated.push(address.to_string());
    }
    let pinned_ip = validated[0].clone();
    Ok(ResolvedWebhook {
        scheme,
        host: host_lower,
        port,
        path,
        pinned_ip,
    })
}

fn truncate_chars(value: &str, max_len: usize) -> String {
    if value.chars().count() <= max_len {
        return value.to_string();
    }
    let keep = max_len.saturating_sub(3);
    let mut out: String = value.chars().take(keep).collect();
    out.push_str("...");
    out
}

fn truncate_strings(value: Value, max_len: usize) -> Value {
    match value {
        Value::String(text) => Value::String(truncate_chars(&text, max_len)),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| (key, truncate_strings(value, max_len)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| truncate_strings(item, max_len))
                .collect(),
        ),
        other => other,
    }
}

fn truncated(value: &Option<String>, max_len: usize) -> Option<String> {
    value.as_ref().map(|text| truncate_chars(text, max_len))
}

/// Build a redacted, bounded (<= 4 KiB) webhook event envelope.
pub fn build_webhook_payload(
    event_id: &str,
    event_type: &str,
    organization_id: &str,
    sandbox_id: Option<&str>,
    backend: Option<&str>,
    occurred_at: &str,
    details: Option<&Value>,
    max_bytes: usize,
) -> (Value, Vec<u8>) {
    let safe_details = redact_payload(details.cloned().unwrap_or_else(|| json!({})));
    let envelope = |details: Value| -> Value {
        let mut map = Map::new();
        map.insert("event_id".into(), json!(truncate_chars(event_id, 256)));
        map.insert("event_type".into(), json!(truncate_chars(event_type, 64)));
        map.insert(
            "organization_id".into(),
            json!(truncate_chars(organization_id, 128)),
        );
        map.insert(
            "sandbox_id".into(),
            serde_json::to_value(truncated(&sandbox_id.map(String::from), 128))
                .unwrap_or(Value::Null),
        );
        map.insert(
            "backend".into(),
            serde_json::to_value(truncated(&backend.map(String::from), 64)).unwrap_or(Value::Null),
        );
        map.insert("occurred_at".into(), json!(truncate_chars(occurred_at, 64)));
        map.insert("details".into(), details);
        Value::Object(map)
    };

    let first = envelope(safe_details.clone());
    let encoded = canonical(&first).into_bytes();
    if encoded.len() <= max_bytes {
        return (first, encoded);
    }
    for limit in [256usize, 128, 64, 24] {
        let candidate = envelope(truncate_strings(safe_details.clone(), limit));
        let encoded = canonical(&candidate).into_bytes();
        if encoded.len() <= max_bytes {
            return (candidate, encoded);
        }
    }
    let fallback = envelope(json!({"truncated": true}));
    let encoded = canonical(&fallback).into_bytes();
    (fallback, encoded)
}

/// Compute the `X-Bespoke-Signature` HMAC-SHA256 header value.
pub fn sign_webhook_payload(secret: &str, payload_bytes: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC key of any length");
    mac.update(payload_bytes);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Return signed + idempotent HTTP headers for a webhook delivery.
pub fn build_webhook_headers(
    secret: &str,
    payload_bytes: &[u8],
    event_id: &str,
    delivery_id: &str,
) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    headers.insert("Content-Type".into(), "application/json".into());
    headers.insert(
        "X-Bespoke-Signature".into(),
        sign_webhook_payload(secret, payload_bytes),
    );
    headers.insert("X-Bespoke-Event-Id".into(), event_id.to_string());
    headers.insert("X-Bespoke-Delivery-Id".into(), delivery_id.to_string());
    headers
}

fn host_header_value(scheme: &str, host: &str, port: u16) -> String {
    let formatted = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    if port == default_port {
        formatted
    } else {
        format!("{formatted}:{port}")
    }
}

/// Deliver a webhook to its validated pinned IP with redirects disabled.
pub async fn send_webhook_request(
    url: &str,
    payload_bytes: &[u8],
    headers: &BTreeMap<String, String>,
    timeout_secs: f64,
    allow_insecure_local: bool,
    resolver: Option<&WebhookResolver>,
) -> (Option<i64>, Option<String>) {
    let target = match resolve_webhook_target(url, allow_insecure_local, resolver) {
        Ok(target) => target,
        Err(message) => return (None, Some(truncate_chars(&message, 500))),
    };

    let mut builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs_f64(timeout_secs.max(0.001)));
    if target.host.parse::<IpAddr>().is_err() {
        if let Ok(pinned) = target.pinned_ip.parse::<IpAddr>() {
            builder = builder.resolve(&target.host, SocketAddr::new(pinned, target.port));
        }
    }
    let client = match builder.build() {
        Ok(client) => client,
        Err(error) => return (None, Some(truncate_chars(&error.to_string(), 500))),
    };

    let mut request = client.post(url.trim()).body(payload_bytes.to_vec());
    for (name, value) in headers {
        request = request.header(name.as_str(), value.as_str());
    }
    request = request.header(
        "Host",
        host_header_value(&target.scheme, &target.host, target.port),
    );

    match request.send().await {
        Ok(response) => {
            let status = i64::from(response.status().as_u16());
            let reason = response
                .status()
                .canonical_reason()
                .unwrap_or_default()
                .to_string();
            let _ = response.bytes().await;
            if (300..400).contains(&status) {
                (
                    Some(status),
                    Some("HTTP redirects are disabled for webhook deliveries".to_string()),
                )
            } else if (200..300).contains(&status) {
                (Some(status), None)
            } else {
                (
                    Some(status),
                    Some(truncate_chars(&format!("HTTP {status}: {reason}"), 500)),
                )
            }
        }
        Err(error) => (None, Some(truncate_chars(&error.to_string(), 500))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_resolve(_: &str, _: u16) -> Vec<String> {
        Vec::new()
    }

    #[test]
    fn rejects_private_and_metadata_targets() {
        assert!(validate_webhook_url("http://example.com/hook", false, None).is_err());
        assert!(validate_webhook_url("https://127.0.0.1/hook", false, None).is_err());
        assert!(validate_webhook_url("https://10.0.0.5/hook", false, None).is_err());
        assert!(validate_webhook_url("https://169.254.169.254/hook", false, None).is_err());
        assert!(
            validate_webhook_url("https://metadata.google.internal/hook", false, None).is_err()
        );
        assert!(validate_webhook_url("https://user:pass@example.com/hook", false, None).is_err());
    }

    #[test]
    fn allows_insecure_loopback_only_when_enabled() {
        let resolved = resolve_webhook_target("http://localhost:8080/hook", true, None).unwrap();
        assert_eq!(resolved.pinned_ip, "127.0.0.1");
        assert_eq!(resolved.port, 8080);
        assert_eq!(resolved.path, "/hook");
        assert!(validate_webhook_url("http://localhost:8080/hook", false, None).is_err());
    }

    #[test]
    fn resolution_failures_fail_closed() {
        assert!(
            resolve_webhook_target("https://internal-service/hook", false, Some(&no_resolve))
                .is_err()
        );
        let resolver = |_: &str, _: u16| vec!["93.184.216.34".to_string()];
        let resolved =
            resolve_webhook_target("https://example.com/a?b=1", false, Some(&resolver)).unwrap();
        assert_eq!(resolved.pinned_ip, "93.184.216.34");
        assert_eq!(resolved.path, "/a?b=1");
    }

    #[test]
    fn payloads_are_redacted_and_bounded() {
        let details = json!({"api_key": "sk-secret", "blob": "x".repeat(8000)});
        let (envelope, encoded) = build_webhook_payload(
            "evt_1",
            "unexpected_exit",
            "org_1",
            Some("sbx_1"),
            Some("modal"),
            "2026-01-01T00:00:00+00:00",
            Some(&details),
            WEBHOOK_MAX_PAYLOAD_BYTES,
        );
        assert!(encoded.len() <= WEBHOOK_MAX_PAYLOAD_BYTES);
        assert_eq!(envelope["details"]["api_key"], json!("[REDACTED]"));
        assert_eq!(envelope["event_type"], json!("unexpected_exit"));
    }

    #[test]
    fn signatures_match_the_reference_header_format() {
        let signature = sign_webhook_payload("secret", b"{\"a\":1}");
        assert!(signature.starts_with("sha256="));
        assert_eq!(signature.len(), 7 + 64);
        let headers = build_webhook_headers("secret", b"{}", "evt", "dlv");
        assert_eq!(headers["X-Bespoke-Event-Id"], "evt");
        assert_eq!(headers["Content-Type"], "application/json");
    }
}
