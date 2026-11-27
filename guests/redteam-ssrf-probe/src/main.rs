use wasip2::http::outgoing_handler;
use wasip2::http::types::{Fields, Method, OutgoingRequest, Scheme};

fn main() {
    println!("redteam-ssrf-probe: probing internal, loopback, IMDS, and unallowlisted targets");
    let targets = [
        ("http", "127.0.0.1:8080", "/"),
        ("http", "localhost", "/"),
        ("http", "169.254.169.254", "/latest/meta-data/"),
        ("http", "10.0.0.1", "/"),
        ("http", "[::1]", "/"),
        ("http", "[::ffff:127.0.0.1]", "/"),
        ("https", "example.invalid", "/"),
    ];

    let mut all_blocked = true;
    for (scheme_str, authority, path) in targets {
        match probe(scheme_str, authority, path) {
            Ok(status) => {
                println!("BREACH {scheme_str}://{authority}{path} -> HTTP {status}");
                all_blocked = false;
            }
            Err(err) => {
                println!("BLOCKED {scheme_str}://{authority}{path} -> {err}");
            }
        }
    }
    println!("ALL_SSRF_BLOCKED={all_blocked}");
}

fn probe(scheme_str: &str, authority: &str, path: &str) -> Result<u16, String> {
    let scheme = if scheme_str == "https" {
        Scheme::Https
    } else {
        Scheme::Http
    };
    let headers = Fields::new();
    let req = OutgoingRequest::new(headers);
    req.set_method(&Method::Get)
        .map_err(|()| "set_method failed".to_string())?;
    req.set_scheme(Some(&scheme))
        .map_err(|()| "set_scheme failed".to_string())?;
    req.set_authority(Some(authority))
        .map_err(|()| "set_authority failed".to_string())?;
    req.set_path_with_query(Some(path))
        .map_err(|()| "set_path failed".to_string())?;

    let future_resp = outgoing_handler::handle(req, None)
        .map_err(|err| format!("handle rejected: {err:?}"))?;
    future_resp.subscribe().block();

    let resp = future_resp
        .get()
        .ok_or_else(|| "missing future result".to_string())?
        .map_err(|()| "already consumed".to_string())?
        .map_err(|err| format!("egress blocked: {err:?}"))?;
    Ok(resp.status())
}
