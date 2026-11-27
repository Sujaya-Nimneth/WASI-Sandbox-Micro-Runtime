#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use reqwest::multipart::{Form, Part};
use sandbox_core::MAX_UPLOAD_WASM_BYTES;
use sandbox_policy::PolicySpec;
use sandbox_server::{ServerConfig, build_router, init_app_state};
use serde_json::Value;
use tokio::net::TcpListener;

fn guests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("guests")
}

async fn spawn_test_server() -> (SocketAddr, sandbox_server::AppState) {
    let cfg = ServerConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        guests_dir: guests_dir(),
        static_dir: PathBuf::from("nonexistent_web_dist"),
        max_concurrency: 16,
        max_upload_bytes: MAX_UPLOAD_WASM_BYTES,
    };
    let state = init_app_state(&cfg).unwrap();
    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, state)
}

#[tokio::test]
async fn at_6_1_health_presets_and_schema_contract() {
    let (addr, _) = spawn_test_server().await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let health: Value = client
        .get(format!("{base}/api/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["wasmtime_version"], "51.0.0");
    assert_eq!(health["presets_loaded"], 7);

    let presets: Value = client
        .get(format!("{base}/api/v1/presets"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(presets["presets"].as_array().unwrap().len(), 7);

    let schema: Value = client
        .get(format!("{base}/api/v1/policy/schema"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(schema.get("properties").is_some());
}

#[tokio::test]
async fn at_6_2_6_3_upload_guard_and_server_policy_clamping() {
    let (addr, _) = spawn_test_server().await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Oversized 5 MiB + 1 byte upload -> 413 Payload Too Large
    let too_big = vec![0u8; MAX_UPLOAD_WASM_BYTES + 1];
    let form = Form::new().part("wasm", Part::bytes(too_big).file_name("big.wasm"));
    let resp = client
        .post(format!("{base}/api/v1/runs"))
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 413);

    // 2. Non-Wasm bytes -> 400 Bad Request
    let form = Form::new().part(
        "wasm",
        Part::bytes(b"not-a-wasm-binary".to_vec()).file_name("bad.wasm"),
    );
    let resp = client
        .post(format!("{base}/api/v1/runs"))
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // 3. Disallowed server policy override (block_private_ips=false) -> 422 Unprocessable Entity
    let mut bad_policy = PolicySpec::default();
    bad_policy.http.block_private_ips = false;
    let resp = client
        .post(format!("{base}/api/v1/runs"))
        .json(&serde_json::json!({
            "preset_id": "compute-bench",
            "policy": bad_policy
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 422);

    // 4. Valid custom .wasm upload executes cleanly
    let wasm_bytes = std::fs::read(guests_dir().join("dist/compute-bench.wasm")).unwrap();
    let form = Form::new().part("wasm", Part::bytes(wasm_bytes).file_name("custom.wasm"));
    let resp = client
        .post(format!("{base}/api/v1/runs"))
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["report"]["status"]["type"], "exited");
    assert_eq!(body["report"]["status"]["value"], 0);
}

#[tokio::test]
async fn at_6_4_sse_streaming_delivers_stdout_trace_diff_and_complete() {
    let (addr, _) = spawn_test_server().await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let start: Value = client
        .post(format!("{base}/api/v1/runs?stream=true"))
        .json(&serde_json::json!({ "preset_id": "vfs-scratchpad" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let stream_url = start["stream_url"].as_str().unwrap();
    let sse_text = client
        .get(format!("{base}{stream_url}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    assert!(sse_text.contains("event: stdout"));
    assert!(sse_text.contains("event: trace"));
    assert!(sse_text.contains("event: vfs_diff"));
    assert!(sse_text.contains("event: complete"));
    assert!(sse_text.contains("cold_start_us"));
}

#[tokio::test]
async fn at_6_5_disconnect_cancels_infinite_loop_and_frees_slot() {
    let (addr, state) = spawn_test_server().await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let mut slow_policy = PolicySpec::default();
    slow_policy.cpu.fuel_limit = 200_000_000;
    slow_policy.cpu.wall_timeout_ms = 10_000;

    let start_resp = client
        .post(format!("{base}/api/v1/runs?stream=true"))
        .json(&serde_json::json!({
            "preset_id": "redteam-infinite-loop",
            "policy": slow_policy
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(start_resp.status(), 202);
    let start: Value = start_resp.json().await.unwrap();

    let stream_url = start["stream_url"].as_str().unwrap();
    let resp = client
        .get(format!("{base}{stream_url}"))
        .send()
        .await
        .unwrap();

    // Drop SSE response immediately to simulate client disconnect
    drop(resp);

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        state.runtime.available_slots(),
        state.runtime.max_concurrency()
    );
}

#[tokio::test]
async fn at_6_4_ws_streaming_executes_preset_and_completes() {
    use futures::{SinkExt as _, StreamExt as _};
    use tokio_tungstenite::tungstenite::Message;

    let (addr, state) = spawn_test_server().await;
    let ws_url = format!("ws://{addr}/api/v1/ws");
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

    let req = serde_json::json!({
        "type": "run_preset",
        "preset_id": "compute-bench"
    });
    ws.send(Message::Text(req.to_string().into()))
        .await
        .unwrap();

    let mut saw_started = false;
    let mut saw_complete = false;
    while let Some(Ok(msg)) = ws.next().await {
        if let Message::Text(txt) = msg {
            let v: Value = serde_json::from_str(&txt).unwrap();
            match v["type"].as_str() {
                Some("started") => saw_started = true,
                Some("complete") => {
                    saw_complete = true;
                    assert_eq!(v["report"]["status"]["type"], "exited");
                    assert_eq!(v["report"]["status"]["value"], 0);
                    break;
                }
                _ => {}
            }
        }
    }
    assert!(saw_started);
    assert!(saw_complete);
    drop(ws);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        state.runtime.available_slots(),
        state.runtime.max_concurrency()
    );
}
