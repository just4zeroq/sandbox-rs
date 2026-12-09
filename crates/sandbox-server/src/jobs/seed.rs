//! Seed data for the hosted-jobs service.

use serde_json::json;

pub fn default_presets() -> Vec<serde_json::Value> {
    vec![
        json!({
            "name": "python",
            "description": "Python 3.12 job",
            "image": "python:3.12-slim",
            "command": ["python", "-c", "print('hello')"],
        }),
        json!({
            "name": "shell",
            "description": "Shell job",
            "image": "busybox:latest",
            "command": ["sh", "-c", "echo hello"],
        }),
    ]
}
