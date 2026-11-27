use std::sync::Arc;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::IntoResponse;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use dashmap::DashMap;
use futures::{SinkExt as _, StreamExt as _};
use sandbox_core::{ExecutionReport, RunRequest, StreamChunk};
use sandbox_policy::PolicySpec;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::guard::validate_upload_and_policy;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WsClientCommand {
    RunPreset {
        preset_id: String,
        policy: Option<PolicySpec>,
        #[serde(default)]
        args: Vec<String>,
    },
    RunUpload {
        wasm_base64: String,
        policy: Option<PolicySpec>,
        #[serde(default)]
        args: Vec<String>,
    },
    Cancel {
        run_id: Uuid,
    },
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WsServerMessage {
    Started {
        run_id: Uuid,
    },
    Chunk {
        chunk: StreamChunk,
    },
    Complete {
        run_id: Uuid,
        report: Box<ExecutionReport>,
    },
    Error {
        run_id: Option<Uuid>,
        code: &'static str,
        message: String,
    },
}

/// `GET /api/v1/ws` — Bidirectional WebSocket control and live telemetry session.
pub async fn ws_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> impl IntoResponse {
    ws.max_message_size(8 * 1024 * 1024)
        .on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(socket: WebSocket, state: AppState) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<WsServerMessage>();
    let active_tokens: Arc<DashMap<Uuid, CancellationToken>> = Arc::new(DashMap::new());

    let writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if let Ok(json) = serde_json::to_string(&msg)
                && ws_tx.send(Message::Text(json.into())).await.is_err()
            {
                break;
            }
        }
    });

    while let Some(Ok(frame)) = ws_rx.next().await {
        match frame {
            Message::Text(text) => {
                let cmd: WsClientCommand = match serde_json::from_str(&text) {
                    Ok(c) => c,
                    Err(err) => {
                        let _ = out_tx.send(WsServerMessage::Error {
                            run_id: None,
                            code: "invalid_command",
                            message: err.to_string(),
                        });
                        continue;
                    }
                };
                dispatch_ws_command(cmd, &state, &out_tx, &active_tokens);
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    // Cancel all active runs spawned by this WebSocket connection when it disconnects.
    for entry in active_tokens.iter() {
        entry.value().cancel();
    }
    drop(out_tx);
    let _ = writer.await;
}

fn dispatch_ws_command(
    cmd: WsClientCommand,
    state: &AppState,
    out_tx: &mpsc::UnboundedSender<WsServerMessage>,
    active_tokens: &Arc<DashMap<Uuid, CancellationToken>>,
) {
    match cmd {
        WsClientCommand::Cancel { run_id } => {
            if let Some((_, token)) = active_tokens.remove(&run_id) {
                token.cancel();
            }
        }
        WsClientCommand::RunPreset {
            preset_id,
            policy,
            args,
        } => {
            let Some(preset) = state.presets.get(&preset_id) else {
                let _ = out_tx.send(WsServerMessage::Error {
                    run_id: None,
                    code: "not_found",
                    message: format!("unknown preset `{preset_id}`"),
                });
                return;
            };
            let resolved_policy = policy.unwrap_or_else(|| preset.meta.default_policy.clone());
            spawn_ws_run(
                preset.wasm_bytes.as_ref().clone(),
                resolved_policy,
                args,
                state,
                out_tx.clone(),
                Arc::clone(active_tokens),
            );
        }
        WsClientCommand::RunUpload {
            wasm_base64,
            policy,
            args,
        } => {
            let max_b64 = state.max_upload_bytes.div_ceil(3) * 4 + 16;
            if wasm_base64.len() > max_b64 {
                let _ = out_tx.send(WsServerMessage::Error {
                    run_id: None,
                    code: "payload_too_large",
                    message: "encoded upload exceeds 5 MiB binary limit".into(),
                });
                return;
            }
            let bytes = match BASE64.decode(wasm_base64.trim()) {
                Ok(b) => b,
                Err(err) => {
                    let _ = out_tx.send(WsServerMessage::Error {
                        run_id: None,
                        code: "invalid_base64",
                        message: err.to_string(),
                    });
                    return;
                }
            };
            spawn_ws_run(
                bytes,
                policy.unwrap_or_default(),
                args,
                state,
                out_tx.clone(),
                Arc::clone(active_tokens),
            );
        }
    }
}

fn spawn_ws_run(
    wasm_bytes: Vec<u8>,
    policy: PolicySpec,
    args: Vec<String>,
    state: &AppState,
    out_tx: mpsc::UnboundedSender<WsServerMessage>,
    active_tokens: Arc<DashMap<Uuid, CancellationToken>>,
) {
    if let Err(err) =
        validate_upload_and_policy(&wasm_bytes, state.max_upload_bytes, &policy, &state.limits)
    {
        let _ = out_tx.send(WsServerMessage::Error {
            run_id: None,
            code: err.code,
            message: err.message,
        });
        return;
    }

    let run_id = Uuid::now_v7();
    let cancel = CancellationToken::new();
    active_tokens.insert(run_id, cancel.clone());
    let _ = out_tx.send(WsServerMessage::Started { run_id });

    let runtime = Arc::clone(&state.runtime);
    let max_wasm = state.max_upload_bytes;

    tokio::spawn(async move {
        let (chunk_tx, mut chunk_rx) = mpsc::unbounded_channel();
        let out_chunks = out_tx.clone();
        let forwarder = tokio::spawn(async move {
            while let Some(chunk) = chunk_rx.recv().await {
                let _ = out_chunks.send(WsServerMessage::Chunk { chunk });
            }
        });

        let mut req = RunRequest::new(wasm_bytes, policy);
        req.args = args;
        req.max_wasm_bytes = max_wasm;
        req.cancel_token = cancel;

        let res = runtime.run_with_stream(req, Some(chunk_tx)).await;
        let _ = forwarder.await;
        active_tokens.remove(&run_id);

        match res {
            Ok(report) => {
                let _ = out_tx.send(WsServerMessage::Complete {
                    run_id,
                    report: Box::new(report),
                });
            }
            Err(err) => {
                let _ = out_tx.send(WsServerMessage::Error {
                    run_id: Some(run_id),
                    code: "execution_error",
                    message: err.to_string(),
                });
            }
        }
    });
}
