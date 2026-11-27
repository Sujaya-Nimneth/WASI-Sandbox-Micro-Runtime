use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequest, Multipart, Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures::stream::{self, Stream, StreamExt as _};
use jiff::Timestamp;
use sandbox_core::{ExecutionReport, RunRequest};
use sandbox_policy::PolicySpec;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_stream::wrappers::BroadcastStream;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::guard::{ApiError, validate_upload_and_policy};
use crate::presets::PresetMetadata;
use crate::state::{AppState, RunSession, RunStreamEvent};

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub wasmtime_version: &'static str,
    pub available_slots: usize,
    pub max_concurrency: usize,
    pub cached_components: usize,
    pub presets_loaded: usize,
    pub timestamp: Timestamp,
}

/// `GET /api/v1/health`
pub async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        wasmtime_version: "51.0.0",
        available_slots: state.runtime.available_slots(),
        max_concurrency: state.runtime.max_concurrency(),
        cached_components: state.runtime.cached_components(),
        presets_loaded: state.presets.len(),
        timestamp: Timestamp::now(),
    })
}

#[derive(Serialize)]
pub struct PresetsResponse {
    pub presets: Vec<PresetMetadata>,
}

/// `GET /api/v1/presets`
pub async fn list_presets(State(state): State<AppState>) -> Json<PresetsResponse> {
    Json(PresetsResponse {
        presets: state.presets.list(),
    })
}

/// `GET /api/v1/policy/schema`
pub async fn policy_schema() -> Json<serde_json::Value> {
    let schema = PolicySpec::json_schema();
    Json(serde_json::to_value(schema).unwrap_or_default())
}

#[derive(Debug, Deserialize, Default)]
pub struct RunQuery {
    #[serde(default)]
    pub stream: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunPresetJsonRequest {
    pub preset_id: String,
    pub policy: Option<PolicySpec>,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct SyncRunResponse {
    pub run_id: Uuid,
    pub report: ExecutionReport,
}

#[derive(Debug, Serialize)]
pub struct StreamRunResponse {
    pub run_id: Uuid,
    pub stream_url: String,
}

/// `POST /api/v1/runs`
///
/// Accepts either `application/json` (preset execution) or `multipart/form-data`
/// (custom `.wasm` upload up to `5 MiB` + optional `policy` and `args` fields).
pub async fn create_run(
    State(state): State<AppState>,
    Query(query): Query<RunQuery>,
    req: Request,
) -> Result<Response, ApiError> {
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let (wasm_bytes, policy, args) = if content_type.starts_with("multipart/form-data") {
        parse_multipart_run(&state, req).await?
    } else {
        parse_json_preset_run(&state, req).await?
    };

    validate_upload_and_policy(&wasm_bytes, state.max_upload_bytes, &policy, &state.limits)?;

    if query.stream {
        let run_id = Uuid::now_v7();
        let cancel = CancellationToken::new();
        let session = Arc::new(RunSession::new(cancel.clone()));
        state.runs.insert(run_id, Arc::clone(&session));

        let runtime = Arc::clone(&state.runtime);
        let max_wasm = state.max_upload_bytes;
        let runs_map = Arc::clone(&state.runs);

        tokio::spawn(async move {
            let (chunk_tx, mut chunk_rx) = mpsc::unbounded_channel();
            let sess_forward = Arc::clone(&session);
            let forwarder = tokio::spawn(async move {
                while let Some(chunk) = chunk_rx.recv().await {
                    sess_forward.emit(RunStreamEvent::from(chunk));
                }
            });

            let mut run_req = RunRequest::new(wasm_bytes, policy);
            run_req.args = args;
            run_req.max_wasm_bytes = max_wasm;
            run_req.cancel_token = cancel;

            let outcome = runtime.run_with_stream(run_req, Some(chunk_tx)).await;
            let _ = forwarder.await;

            match outcome {
                Ok(report) => session.emit(RunStreamEvent::Complete(Box::new(report))),
                Err(err) => session.emit(RunStreamEvent::Error(err.to_string())),
            }

            // Retain completed run briefly so late SSE reconnects can still read result
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(60)).await;
                runs_map.remove(&run_id);
            });
        });

        let resp = StreamRunResponse {
            run_id,
            stream_url: format!("/api/v1/runs/{run_id}/stream"),
        };
        Ok((StatusCode::ACCEPTED, Json(resp)).into_response())
    } else {
        let mut run_req = RunRequest::new(wasm_bytes, policy);
        run_req.args = args;
        run_req.max_wasm_bytes = state.max_upload_bytes;

        let report = state.runtime.run(run_req).await?;
        let resp = SyncRunResponse {
            run_id: report.run_id,
            report,
        };
        Ok((StatusCode::OK, Json(resp)).into_response())
    }
}

async fn parse_json_preset_run(
    state: &AppState,
    req: Request,
) -> Result<(Vec<u8>, PolicySpec, Vec<String>), ApiError> {
    let body = axum::body::to_bytes(req.into_body(), state.max_upload_bytes + 256 * 1024)
        .await
        .map_err(|err| ApiError::bad_request("invalid_body", err.to_string()))?;

    let payload: RunPresetJsonRequest = serde_json::from_slice(&body)
        .map_err(|err| ApiError::bad_request("invalid_json", err.to_string()))?;

    let preset = state
        .presets
        .get(&payload.preset_id)
        .ok_or_else(|| ApiError::not_found(format!("unknown preset `{}`", payload.preset_id)))?;

    let policy = payload
        .policy
        .unwrap_or_else(|| preset.meta.default_policy.clone());
    Ok((preset.wasm_bytes.as_ref().clone(), policy, payload.args))
}

async fn parse_multipart_run(
    state: &AppState,
    req: Request,
) -> Result<(Vec<u8>, PolicySpec, Vec<String>), ApiError> {
    let mut multipart = Multipart::from_request(req, state)
        .await
        .map_err(|err| ApiError::bad_request("invalid_multipart", err.to_string()))?;

    let mut wasm_bytes: Option<Vec<u8>> = None;
    let mut policy: Option<PolicySpec> = None;
    let mut args: Vec<String> = Vec::new();

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|err| map_multipart_err(&err.to_string()))?
    {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "wasm" => {
                let data: Bytes = field
                    .bytes()
                    .await
                    .map_err(|err| map_multipart_err(&err.to_string()))?;
                if data.len() > state.max_upload_bytes {
                    return Err(ApiError::payload_too_large(format!(
                        "uploaded .wasm size {} bytes exceeds maximum {} bytes",
                        data.len(),
                        state.max_upload_bytes
                    )));
                }
                wasm_bytes = Some(data.to_vec());
            }
            "policy" => {
                let text = field.text().await.map_err(|err| {
                    ApiError::bad_request("invalid_policy_field", err.to_string())
                })?;
                if !text.trim().is_empty() {
                    policy = Some(PolicySpec::from_json(&text)?);
                }
            }
            "args" => {
                let text = field
                    .text()
                    .await
                    .map_err(|err| ApiError::bad_request("invalid_args_field", err.to_string()))?;
                if !text.trim().is_empty() {
                    args = serde_json::from_str(&text).map_err(|err| {
                        ApiError::bad_request("invalid_args_json", err.to_string())
                    })?;
                }
            }
            _ => {}
        }
    }

    let bytes = wasm_bytes.ok_or_else(|| {
        ApiError::bad_request("missing_wasm", "multipart field `wasm` is required")
    })?;
    Ok((bytes, policy.unwrap_or_default(), args))
}

fn map_multipart_err(msg: &str) -> ApiError {
    if msg.contains("length limit exceeded") || msg.contains("size limit") {
        ApiError::payload_too_large(msg)
    } else {
        ApiError::bad_request("multipart_error", msg)
    }
}

struct CancelOnDrop {
    token: CancellationToken,
    should_cancel: bool,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.should_cancel {
            self.token.cancel();
        }
    }
}

/// `GET /api/v1/runs/{id}/stream`
///
/// Server-Sent Events stream emitting `stdout`, `stderr`, `trace`, `metrics`, `vfs_diff`,
/// `complete`, and `error` events. Dropping the client connection cancels active execution.
pub async fn stream_run(
    State(state): State<AppState>,
    Path(run_id): Path<Uuid>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let session = state
        .runs
        .get(&run_id)
        .map(|entry| Arc::clone(entry.value()))
        .ok_or_else(|| ApiError::not_found(format!("unknown run `{run_id}`")))?;

    let (history, rx, already_done) = session.subscribe();
    let guard = CancelOnDrop {
        token: session.cancel.clone(),
        should_cancel: !already_done,
    };

    let history_stream = stream::iter(history);
    let live_stream = if already_done {
        stream::empty().boxed()
    } else {
        BroadcastStream::new(rx)
            .filter_map(|item| std::future::ready(item.ok()))
            .boxed()
    };

    let combined = history_stream.chain(live_stream);
    let sse_stream = stream::unfold(
        (combined, guard, false),
        |(mut inner, mut guard, terminated)| async move {
            if terminated {
                return None;
            }
            match inner.next().await {
                Some(ev) => {
                    let is_terminal =
                        matches!(ev, RunStreamEvent::Complete(_) | RunStreamEvent::Error(_));
                    if is_terminal {
                        guard.should_cancel = false;
                    }
                    let event = to_sse_event(&ev);
                    Some((Ok(event), (inner, guard, is_terminal)))
                }
                None => None,
            }
        },
    );

    Ok(Sse::new(sse_stream).keep_alive(KeepAlive::new().interval(Duration::from_millis(50))))
}

fn to_sse_event(ev: &RunStreamEvent) -> Event {
    let (name, payload) = match ev {
        RunStreamEvent::Stdout(s) => ("stdout", serde_json::json!({ "text": s })),
        RunStreamEvent::Stderr(s) => ("stderr", serde_json::json!({ "text": s })),
        RunStreamEvent::Trace(t) => ("trace", serde_json::to_value(t).unwrap_or_default()),
        RunStreamEvent::Metrics {
            fuel_used,
            peak_mem_kb,
            elapsed_ms,
        } => (
            "metrics",
            serde_json::json!({
                "fuel_used": fuel_used,
                "peak_mem_kb": peak_mem_kb,
                "elapsed_ms": elapsed_ms,
            }),
        ),
        RunStreamEvent::VfsDiff(d) => ("vfs_diff", serde_json::to_value(d).unwrap_or_default()),
        RunStreamEvent::Complete(r) => ("complete", serde_json::to_value(r).unwrap_or_default()),
        RunStreamEvent::Error(e) => ("error", serde_json::json!({ "message": e })),
    };

    Event::default()
        .event(name)
        .data(serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into()))
}
