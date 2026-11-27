use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use hickory_resolver::TokioResolver;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use sandbox_policy::{
    EgressDecision, HttpEgressPolicy, HttpScheme, IpGuard, ValidatedHttpTarget, evaluate_http_url,
};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use wasmtime_wasi_http::{Error as HttpError, RequestOptions, WasiBody, WasiHttpHooks};

use crate::report::{Decision, TraceCategory};
use crate::tracer::HostcallTracer;

/// Async DNS resolver abstraction enabling pinned-IP verification and deterministic test injection.
#[async_trait::async_trait]
pub trait DnsResolver: Send + Sync {
    /// Resolves `host` to one or more candidate IP addresses.
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String>;
}

/// Default production DNS resolver powered by `hickory-resolver`.
#[derive(Debug)]
pub struct HickoryDnsResolver {
    resolver: TokioResolver,
}

impl HickoryDnsResolver {
    /// Initializes a Tokio-backed Hickory DNS resolver from system configuration.
    pub fn system() -> Result<Self, String> {
        let builder = TokioResolver::builder_tokio()
            .map_err(|err| format!("failed to build DNS resolver: {err}"))?;
        let resolver = builder
            .build()
            .map_err(|err| format!("failed to finalize DNS resolver: {err}"))?;
        Ok(Self { resolver })
    }
}

#[async_trait::async_trait]
impl DnsResolver for HickoryDnsResolver {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let lookup = self
            .resolver
            .lookup_ip(host)
            .await
            .map_err(|err| format!("DNS resolution failed for `{host}`: {err}"))?;
        Ok(lookup.iter().collect())
    }
}

/// Policy-enforced HTTP egress proxy implementing [`WasiHttpHooks`] across WASI 0.2 & 0.3.
pub struct SandboxHttpHooks {
    policy: HttpEgressPolicy,
    tracer: Arc<HostcallTracer>,
    request_count: Arc<AtomicU32>,
    rate_limiter: Arc<RateLimiter<NotKeyed, InMemoryState, DefaultClock>>,
    resolver: Arc<dyn DnsResolver>,
}

impl SandboxHttpHooks {
    /// Creates HTTP egress hooks governed by `policy` and audited by `tracer`.
    #[must_use]
    pub fn new(
        policy: HttpEgressPolicy,
        tracer: Arc<HostcallTracer>,
        resolver: Option<Arc<dyn DnsResolver>>,
    ) -> Self {
        let rps = NonZeroU32::new(policy.requests_per_second.max(1)).unwrap_or(NonZeroU32::MIN);
        let rate_limiter = Arc::new(RateLimiter::direct(Quota::per_second(rps)));
        let resolver = resolver.unwrap_or_else(|| match HickoryDnsResolver::system() {
            Ok(r) => Arc::new(r) as Arc<dyn DnsResolver>,
            Err(_) => Arc::new(FailingResolver) as Arc<dyn DnsResolver>,
        });
        Self {
            policy,
            tracer,
            request_count: Arc::new(AtomicU32::new(0)),
            rate_limiter,
            resolver,
        }
    }
}

struct FailingResolver;

#[async_trait::async_trait]
impl DnsResolver for FailingResolver {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        Err(format!("system DNS resolver unavailable for `{host}`"))
    }
}

impl WasiHttpHooks for SandboxHttpHooks {
    fn is_supported_scheme(&mut self, scheme: &http::uri::Scheme) -> bool {
        if *scheme == http::uri::Scheme::HTTPS {
            self.policy.allowed_schemes.contains(&HttpScheme::Https)
        } else if *scheme == http::uri::Scheme::HTTP {
            self.policy.allowed_schemes.contains(&HttpScheme::Http)
        } else {
            false
        }
    }

    fn send_request(
        &mut self,
        request: Request<WasiBody>,
        _options: Option<RequestOptions>,
        _fut: Box<dyn Future<Output = Result<(), HttpError>> + Send>,
    ) -> Box<
        dyn Future<
                Output = Result<
                    (
                        Response<WasiBody>,
                        Box<dyn Future<Output = Result<(), HttpError>> + Send>,
                    ),
                    HttpError,
                >,
            > + Send,
    > {
        let policy = self.policy.clone();
        let tracer = Arc::clone(&self.tracer);
        let request_count = Arc::clone(&self.request_count);
        let rate_limiter = Arc::clone(&self.rate_limiter);
        let resolver = Arc::clone(&self.resolver);

        Box::new(async move {
            execute_guarded_http(
                request,
                &policy,
                &tracer,
                &request_count,
                &rate_limiter,
                &*resolver,
            )
            .await
        })
    }
}

/// Executes an outbound HTTP request through policy, rate-limit, SSRF/DNS-pinning, and redirect validation.
pub async fn execute_guarded_http(
    request: Request<WasiBody>,
    policy: &HttpEgressPolicy,
    tracer: &HostcallTracer,
    request_count: &AtomicU32,
    rate_limiter: &RateLimiter<NotKeyed, InMemoryState, DefaultClock>,
    resolver: &dyn DnsResolver,
) -> Result<
    (
        Response<WasiBody>,
        Box<dyn Future<Output = Result<(), HttpError>> + Send>,
    ),
    HttpError,
> {
    let method = request.method().clone();
    let initial_url = request.uri().to_string();
    check_egress_budget(
        policy,
        tracer,
        request_count,
        rate_limiter,
        method.as_str(),
        &initial_url,
    )?;

    let headers = request.headers().clone();
    let body_bytes = collect_capped_request_body(
        request.into_body(),
        policy.max_request_bytes,
        tracer,
        &initial_url,
        policy.buffer_outgoing_body,
    )
    .await?;

    let mut current_url = initial_url;
    let mut current_method = method;
    let mut current_body = body_bytes;

    for hop in 0..=policy.max_redirects {
        let resp = send_validated_hop(
            &current_url,
            &current_method,
            &headers,
            &current_body,
            policy,
            tracer,
            resolver,
        )
        .await?;

        let status = resp.0.status();
        if status.is_redirection()
            && let Some(loc) = resp.0.headers().get(http::header::LOCATION)
        {
            if hop >= policy.max_redirects {
                tracer.record(
                    TraceCategory::Http,
                    current_method.as_str(),
                    &current_url,
                    Decision::Denied,
                    Some("http.max_redirects".into()),
                    json!({ "max_redirects": policy.max_redirects }),
                );
                return Err(HttpError::LoopDetected);
            }
            let loc_str = loc.to_str().map_err(|_| HttpError::HttpProtocolError)?;
            let next_url = url::Url::parse(&current_url)
                .and_then(|base| base.join(loc_str))
                .map_err(|_| HttpError::HttpRequestUriInvalid)?
                .to_string();

            tracer.record(
                TraceCategory::Http,
                "redirect",
                &next_url,
                Decision::Allowed,
                Some(resp.1.matched_rule.clone()),
                json!({ "from": current_url, "status": status.as_u16(), "hop": hop + 1 }),
            );

            if matches!(
                status,
                StatusCode::SEE_OTHER | StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND
            ) {
                current_method = Method::GET;
                current_body = Bytes::new();
            }
            current_url = next_url;
            continue;
        }

        tracer.record(
            TraceCategory::Http,
            current_method.as_str(),
            &current_url,
            Decision::Allowed,
            Some(resp.1.matched_rule),
            json!({
                "resolved_ip": resp.2.to_string(),
                "status": status.as_u16(),
                "request_bytes": current_body.len(),
            }),
        );

        let capped_resp = resp.0.map(|incoming| {
            CappedResponseBody {
                inner: incoming,
                remaining: policy.max_response_bytes,
                max_bytes: policy.max_response_bytes,
            }
            .boxed_unsync()
        });

        let io_fut: Box<dyn Future<Output = Result<(), HttpError>> + Send> =
            Box::new(async { Ok(()) });
        return Ok((capped_resp, io_fut));
    }

    Err(HttpError::LoopDetected)
}

async fn send_validated_hop(
    current_url: &str,
    current_method: &Method,
    headers: &HeaderMap,
    current_body: &Bytes,
    policy: &HttpEgressPolicy,
    tracer: &HostcallTracer,
    resolver: &dyn DnsResolver,
) -> Result<(Response<hyper::body::Incoming>, ValidatedHttpTarget, IpAddr), HttpError> {
    let target = match evaluate_http_url(current_url, policy) {
        Ok(t) => t,
        Err(decision) => {
            record_denied_decision(tracer, current_method.as_str(), current_url, &decision);
            return Err(map_denied_to_http_error(&decision));
        }
    };

    let resolved_ips =
        resolve_and_validate_ips(&target, policy, tracer, resolver, current_url).await?;
    let pinned_ip = resolved_ips[0];
    let pinned_addr = SocketAddr::new(pinned_ip, target.port);

    let total_timeout = Duration::from_millis(policy.request_timeout_ms);
    let resp = tokio::time::timeout(
        total_timeout,
        send_pinned_http(
            current_url,
            current_method,
            headers,
            current_body,
            &target,
            pinned_addr,
            policy,
        ),
    )
    .await
    .map_err(|_| {
        tracer.record(
            TraceCategory::Http,
            current_method.as_str(),
            current_url,
            Decision::Denied,
            Some("http.request_timeout_ms".into()),
            json!({ "timeout_ms": policy.request_timeout_ms }),
        );
        HttpError::HttpResponseTimeout
    })??;

    Ok((resp, target, pinned_ip))
}

fn check_egress_budget(
    policy: &HttpEgressPolicy,
    tracer: &HostcallTracer,
    request_count: &AtomicU32,
    rate_limiter: &RateLimiter<NotKeyed, InMemoryState, DefaultClock>,
    method: &str,
    url: &str,
) -> Result<(), HttpError> {
    if !policy.enabled {
        tracer.record(
            TraceCategory::Http,
            method,
            url,
            Decision::Denied,
            Some("http.enabled=false".into()),
            json!({ "reason": "HTTP egress is disabled by policy" }),
        );
        return Err(HttpError::HttpRequestDenied);
    }
    if request_count.fetch_add(1, Ordering::Relaxed) >= policy.max_requests {
        tracer.record(
            TraceCategory::Http,
            method,
            url,
            Decision::Denied,
            Some("http.max_requests".into()),
            json!({ "limit": policy.max_requests }),
        );
        return Err(HttpError::ConnectionLimitReached);
    }
    if rate_limiter.check().is_err() {
        tracer.record(
            TraceCategory::Http,
            method,
            url,
            Decision::Denied,
            Some("http.requests_per_second".into()),
            json!({ "rps_limit": policy.requests_per_second }),
        );
        return Err(HttpError::ConnectionLimitReached);
    }
    Ok(())
}

async fn resolve_and_validate_ips(
    target: &ValidatedHttpTarget,
    policy: &HttpEgressPolicy,
    tracer: &HostcallTracer,
    resolver: &dyn DnsResolver,
    raw_url: &str,
) -> Result<Vec<IpAddr>, HttpError> {
    let ips = if let Some(ip) = target.literal_ip {
        vec![ip]
    } else {
        resolver.resolve(&target.host).await.map_err(|err| {
            tracer.record(
                TraceCategory::Http,
                "dns_resolve",
                raw_url,
                Decision::Denied,
                Some("http.dns".into()),
                json!({ "error": err }),
            );
            HttpError::DnsError {
                rcode: None,
                info_code: None,
            }
        })?
    };

    if ips.is_empty() {
        tracer.record(
            TraceCategory::Http,
            "dns_resolve",
            raw_url,
            Decision::Denied,
            Some("http.dns".into()),
            json!({ "error": "DNS returned zero addresses" }),
        );
        return Err(HttpError::DestinationNotFound);
    }

    if policy.block_private_ips {
        for ip in &ips {
            let decision = IpGuard::check_ip(*ip);
            if !decision.allowed {
                tracer.record(
                    TraceCategory::Http,
                    "ssrf_ip_check",
                    raw_url,
                    Decision::Denied,
                    Some(decision.matched_rule),
                    json!({
                        "resolved_ip": ip.to_string(),
                        "reason": decision.reason,
                    }),
                );
                return Err(HttpError::DestinationIpProhibited);
            }
        }
    }

    Ok(ips)
}

trait BoxableIo: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> BoxableIo for T {}

async fn send_pinned_http(
    raw_url: &str,
    method: &Method,
    orig_headers: &HeaderMap,
    body: &Bytes,
    target: &ValidatedHttpTarget,
    pinned_addr: SocketAddr,
    policy: &HttpEgressPolicy,
) -> Result<Response<hyper::body::Incoming>, HttpError> {
    let connect_dur = Duration::from_millis(policy.connect_timeout_ms);
    let tcp = tokio::time::timeout(connect_dur, TcpStream::connect(pinned_addr))
        .await
        .map_err(|_| HttpError::ConnectionTimeout)?
        .map_err(HttpError::Connect)?;

    let stream: Box<dyn BoxableIo> = if target.scheme == HttpScheme::Https {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.into(),
        };
        let tls_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(target.host.clone())
            .map_err(|_| HttpError::HttpRequestUriInvalid)?;
        let tls_stream = tokio::time::timeout(connect_dur, connector.connect(server_name, tcp))
            .await
            .map_err(|_| HttpError::ConnectionTimeout)?
            .map_err(HttpError::Tls)?;
        Box::new(tls_stream)
    } else {
        Box::new(tcp)
    };

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(stream))
        .await
        .map_err(HttpError::Hyper)?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let parsed_uri: Uri = raw_url
        .parse()
        .map_err(|_| HttpError::HttpRequestUriInvalid)?;
    let path_and_query = parsed_uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);

    let mut req_builder = Request::builder().method(method).uri(path_and_query);
    if let Some(headers_mut) = req_builder.headers_mut() {
        for (name, value) in orig_headers {
            if *name != http::header::HOST {
                headers_mut.append(name.clone(), value.clone());
            }
        }
        let host_header = if (target.scheme == HttpScheme::Https && target.port == 443)
            || (target.scheme == HttpScheme::Http && target.port == 80)
        {
            target.host.clone()
        } else {
            format!("{}:{}", target.host, target.port)
        };
        if let Ok(hv) = HeaderValue::from_str(&host_header) {
            headers_mut.insert(http::header::HOST, hv);
        }
    }

    let outgoing = req_builder
        .body(Full::new(body.clone()))
        .map_err(|_| HttpError::HttpProtocolError)?;

    sender
        .send_request(outgoing)
        .await
        .map_err(HttpError::Hyper)
}

async fn collect_capped_request_body(
    mut body: WasiBody,
    max_bytes: usize,
    tracer: &HostcallTracer,
    url: &str,
    _buffer_flag: bool,
) -> Result<Bytes, HttpError> {
    let mut buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res?;
        if let Ok(data) = frame.into_data() {
            if buf.len().saturating_add(data.len()) > max_bytes {
                tracer.record(
                    TraceCategory::Http,
                    "request_body",
                    url,
                    Decision::Denied,
                    Some("http.max_request_bytes".into()),
                    json!({ "limit": max_bytes }),
                );
                return Err(HttpError::HttpRequestBodySize(Some(max_bytes as u64)));
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(buf))
}

struct CappedResponseBody {
    inner: hyper::body::Incoming,
    remaining: usize,
    max_bytes: usize,
}

impl Body for CappedResponseBody {
    type Data = Bytes;
    type Error = HttpError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(HttpError::Hyper(err)))),
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if data.len() > self.remaining {
                        return Poll::Ready(Some(Err(HttpError::HttpResponseBodySize(Some(
                            self.max_bytes as u64,
                        )))));
                    }
                    self.remaining -= data.len();
                }
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }
}

fn record_denied_decision(
    tracer: &HostcallTracer,
    method: &str,
    url: &str,
    decision: &EgressDecision,
) {
    tracer.record(
        TraceCategory::Http,
        method,
        url,
        Decision::Denied,
        Some(decision.matched_rule.clone()),
        json!({ "reason": decision.reason }),
    );
}

fn map_denied_to_http_error(decision: &EgressDecision) -> HttpError {
    if decision.matched_rule.starts_with("http.ssrf_guard") {
        HttpError::DestinationIpProhibited
    } else if decision.matched_rule == "http.url_parse" {
        HttpError::HttpRequestUriInvalid
    } else {
        HttpError::HttpRequestDenied
    }
}
