use wasip2::http::outgoing_handler;
use wasip2::http::types::{Fields, Method, OutgoingRequest, Scheme};

fn main() {
    let raw_url = std::env::args()
        .find(|a| a.starts_with("http://") || a.starts_with("https://"))
        .unwrap_or_else(|| "https://api.github.com/zen".to_string());

    println!("http-fetch: requesting {raw_url}");
    match fetch(&raw_url) {
        Ok((status, body)) => {
            let snippet: String = body.chars().take(512).collect();
            println!("status={status} bytes={}\n{snippet}", body.len());
        }
        Err(err) => {
            eprintln!("http-fetch blocked/failed: {err}");
            std::process::exit(1);
        }
    }
}

fn fetch(raw_url: &str) -> Result<(u16, String), String> {
    let (scheme, rest) = if let Some(r) = raw_url.strip_prefix("https://") {
        (Scheme::Https, r)
    } else if let Some(r) = raw_url.strip_prefix("http://") {
        (Scheme::Http, r)
    } else {
        return Err(format!("unsupported scheme in `{raw_url}`"));
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    let headers = Fields::new();
    let _ = headers.set(
        &"user-agent".to_string(),
        &[b"wasi-sandbox-micro-runtime/0.1".to_vec()],
    );
    let req = OutgoingRequest::new(headers);
    req.set_method(&Method::Get)
        .map_err(|()| "failed to set GET method".to_string())?;
    req.set_scheme(Some(&scheme))
        .map_err(|()| "failed to set scheme".to_string())?;
    req.set_authority(Some(authority))
        .map_err(|()| "failed to set authority".to_string())?;
    req.set_path_with_query(Some(path_and_query))
        .map_err(|()| "failed to set path".to_string())?;

    let future_resp = outgoing_handler::handle(req, None)
        .map_err(|err| format!("outgoing_handler::handle error: {err:?}"))?;

    let pollable = future_resp.subscribe();
    pollable.block();

    let outer = future_resp
        .get()
        .ok_or_else(|| "future response missing after poll".to_string())?;
    let inner = outer.map_err(|()| "response already consumed".to_string())?;
    let resp = inner.map_err(|err| format!("HTTP error: {err:?}"))?;

    let status = resp.status();
    let incoming_body = resp
        .consume()
        .map_err(|()| "failed to consume response body".to_string())?;
    let stream = incoming_body
        .stream()
        .map_err(|()| "failed to open response stream".to_string())?;

    let mut bytes = Vec::new();
    loop {
        match stream.blocking_read(4096) {
            Ok(chunk) if chunk.is_empty() => continue,
            Ok(chunk) => bytes.extend_from_slice(&chunk),
            Err(_) => break,
        }
    }
    drop(stream);
    drop(incoming_body);

    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}
