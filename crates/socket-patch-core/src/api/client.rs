use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{self, HeaderMap, HeaderValue};
use reqwest::StatusCode;
use serde::Serialize;

// Severity order for sorting (most severe = lowest number). This file used
// to carry its own copy of the ladder, which is how three slightly
// different ones came to exist; there is now exactly one, in `api::ranking`.
use crate::api::ranking::severity_order as get_severity_order;
use crate::api::ranking::{cmp_batch_infos, cmp_search_results};
use crate::api::retry::{
    is_retryable_status, is_retryable_transport, jitter_sample as retry_jitter, parse_retry_after,
    ApiRetry, ApiRetryPolicy, ApiTimeouts, RetryHooks,
};
use crate::api::types::*;
use crate::api::vendor_prefetch::VendorPrefetch;
pub use crate::api::vendor_prefetch::VendorPrefetchGuard;
use crate::constants::USER_AGENT as USER_AGENT_VALUE;
use crate::utils::digest::is_hex;
use crate::utils::env_compat::{is_offline_env, proxy_url_from_env};
use crate::utils::notice::{notice_once, Notice};
use crate::utils::redact::{redact_url, redact_urls_in};
use crate::utils::socket_cli_config;
use crate::utils::target::is_uuid_shaped;

// Each client advisory prints at most once per process: commands build
// several clients (telemetry, discovery, download) in one run.
static PROXY_NOTICE_SHOWN: AtomicBool = AtomicBool::new(false);
static TOKEN_SHAPE_SHOWN: AtomicBool = AtomicBool::new(false);
static ORG_DETECT_SHOWN: AtomicBool = AtomicBool::new(false);
static MULTI_ORG_SHOWN: AtomicBool = AtomicBool::new(false);

/// A transport error with its whole cause chain. reqwest's `Display` stops
/// at "error sending request for url (...)", dropping the part a user can
/// act on ("Connection refused", a DNS or TLS failure). Causes already
/// spelled out by an outer message are skipped.
pub(crate) fn network_error_detail(e: &reqwest::Error) -> String {
    // reqwest's text names the request URL: a grant URL, or one with
    // userinfo from `--api-url` / a proxy, is quoted redacted.
    let mut msg = redact_urls_in(&e.to_string()).into_owned();
    let mut source = std::error::Error::source(e);
    while let Some(cause) = source {
        let part = redact_urls_in(&cause.to_string()).into_owned();
        if !part.is_empty() && !msg.contains(&part) {
            msg.push_str(": ");
            msg.push_str(&part);
        }
        source = cause.source();
    }
    msg
}

/// `Response::json` reads the body before decoding it. A read timeout is a
/// transport failure, not malformed JSON; retain its cause chain.
fn json_response_error(error: reqwest::Error, context: &str) -> ApiError {
    if error.is_timeout() || error.is_body() {
        ApiError::Network(format!(
            "Network error reading {context} body: {}",
            network_error_detail(&error)
        ))
    } else {
        ApiError::Parse(format!("Failed to parse {context}: {error}"))
    }
}

/// The readable part of a non-2xx response body, for an error message: the
/// `error.message` / `message` / `error` string of a JSON body (the API's
/// error shape), otherwise the trimmed body text. Empty when there is
/// nothing worth showing.
fn error_body_detail(text: &str) -> String {
    let trimmed = text.trim();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
        let msg = v
            .pointer("/error/message")
            .and_then(|m| m.as_str())
            .or_else(|| v.get("message").and_then(|m| m.as_str()))
            .or_else(|| v.get("error").and_then(|m| m.as_str()))
            .map(str::trim)
            .filter(|m| !m.is_empty());
        if let Some(m) = msg {
            return m.to_string();
        }
    }
    trimmed.to_string()
}

/// `"<head> <code>"` plus `": <detail>"` when the body says something.
fn status_error(head: &str, status: StatusCode, text: &str) -> String {
    let detail = error_body_detail(text);
    if detail.is_empty() {
        format!("{head} {}", status.as_u16())
    } else {
        format!("{head} {}: {detail}", status.as_u16())
    }
}

/// The message of an error body in the patch service's own shape: the org
/// API's `{"error":{"message":"…"}}`, or the public proxy's
/// `{"error":"…","message":"…"}`. `None` for anything else (an HTML page,
/// plain text, an empty body, another service's JSON).
///
/// This is how an answer from the patch service is told apart from one a
/// different host wrote: a mistyped URL, a captive portal and a forward
/// proxy all answer with a status the service also uses, so the status
/// alone cannot say whether the question about patches was answered.
fn service_error_message(text: &str) -> Option<String> {
    let body: serde_json::Value = serde_json::from_str(text.trim()).ok()?;
    let body = body.as_object()?;
    match body.get("error")? {
        serde_json::Value::Object(error) => error.get("message")?.as_str().map(str::to_string),
        // The proxy's shape has nothing but these two keys; a generic
        // `{"status":404,"error":"Not Found","path":…}` is not it.
        serde_json::Value::String(label)
            if body.keys().all(|key| key == "error" || key == "message") =>
        {
            Some(match body.get("message").and_then(|m| m.as_str()) {
                Some(message) => format!("{label}: {message}"),
                None => label.clone(),
            })
        }
        _ => None,
    }
}

/// Whether a patch-service error message says the ROUTE is not there — an
/// unknown organization, or a path / method the server does not serve —
/// rather than the thing the route was asked for. The wording is a
/// cross-repo contract with the Socket API (`Organization not found`,
/// `API route not found`, `API method not found`) and the public proxy's
/// catch-all (`Unsupported endpoint`).
fn is_route_miss(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    [
        "organization not found",
        "route not found",
        "method not found",
        "unsupported endpoint",
    ]
    .iter()
    .any(|marker| message.contains(marker))
}

/// The start of a response body on one line, for an error message about a
/// body that is not the patch service's (often a whole HTML page).
fn body_excerpt(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_to_chars(&line, 120)
}

/// The `host[:port]` that sent `resp` (after any redirect).
fn response_host(resp: &reqwest::Response) -> String {
    let url = resp.url();
    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_string(),
        (None, _) => redact_url(url.as_str()).into_owned(),
    }
}

/// Log debug messages when debug mode is enabled. Every URL in `message`
/// is redacted first: debug lines quote grant URLs and `--api-url`s, and
/// debug output is routinely pasted into CI logs and bug reports.
fn debug_log(message: &str) {
    let Some(message) = crate::utils::env_compat::debug_message(message) else {
        return;
    };
    if !defer_debug_line(&message) {
        eprintln!("[socket-patch debug] {}", message);
    }
}

/// Hold `message` back for [`with_deferred_debug`]'s caller when the current
/// task runs inside it; `false` (print it now) otherwise.
fn defer_debug_line(message: &str) -> bool {
    DEFERRED_DEBUG
        .try_with(|lines| {
            lines
                .borrow_mut()
                .push(format!("[socket-patch debug] {}", message));
        })
        .is_ok()
}

tokio::task_local! {
    /// Set around a speculative (concurrent) request so its debug lines are
    /// held back and the caller can print them, or drop them, in the order a
    /// one-at-a-time loop would have produced.
    static DEFERRED_DEBUG: std::cell::RefCell<Vec<String>>;
}

/// Run `fut` with its [`debug_log`] lines captured instead of printed;
/// returns its output and the captured lines, in emission order.
pub(crate) async fn with_deferred_debug<T>(
    fut: impl std::future::Future<Output = T>,
) -> (T, Vec<String>) {
    DEFERRED_DEBUG
        .scope(std::cell::RefCell::new(Vec::new()), async move {
            let out = fut.await;
            (out, DEFERRED_DEBUG.with(|lines| lines.take()))
        })
        .await
}

/// Print lines captured by [`with_deferred_debug`] (already prefixed).
pub(crate) fn flush_deferred_debug(lines: Vec<String>) {
    for line in lines {
        eprintln!("{line}");
    }
}

/// A request's output fetched ahead of the loop that consumes it, with its
/// `--debug` lines held back until [`Self::release`] — call that where the
/// one-at-a-time loop would have issued the request, so the debug stream
/// keeps the serial interleaving with the loop's own stderr lines. Dropping
/// it unreleased discards the lines (the serial loop never made the call).
#[derive(Debug)]
pub struct HeldBack<T> {
    value: T,
    debug: Vec<String>,
}

impl<T> HeldBack<T> {
    /// The output, without releasing the debug lines.
    pub(crate) fn peek(&self) -> &T {
        &self.value
    }

    /// The output, mutably, without releasing the debug lines.
    pub(crate) fn peek_mut(&mut self) -> &mut T {
        &mut self.value
    }

    /// The output, printing the held-back debug lines first.
    pub fn release(self) -> T {
        flush_deferred_debug(self.debug);
        self.value
    }
}

/// Run `fut` (a request made ahead of its turn) with its debug lines held
/// back; see [`HeldBack`].
pub async fn hold_back_debug<T>(fut: impl std::future::Future<Output = T>) -> HeldBack<T> {
    let (value, debug) = with_deferred_debug(fut).await;
    HeldBack { value, debug }
}

/// The body of a 200 blob response, read chunk by chunk.
///
/// [`ApiClient::fetch_blob`] returns this instead
/// of the whole body so a large patch artifact streams to disk without being
/// held in memory (#571). The per-read idle bound of [`ApiTimeouts`] applies
/// to every chunk.
#[derive(Debug)]
pub struct BinaryBody {
    resp: reqwest::Response,
    kind: String,
    identifier: String,
}

impl BinaryBody {
    /// The next chunk of the body, or `Ok(None)` once it is complete. A
    /// failed or stalled read is an [`ApiError::Network`].
    pub async fn chunk(&mut self) -> Result<Option<impl AsRef<[u8]>>, ApiError> {
        self.resp.chunk().await.map_err(|e| {
            ApiError::Network(format!(
                "Error reading {} body for {}: {}",
                self.kind,
                self.identifier,
                network_error_detail(&e)
            ))
        })
    }
}

/// Where a run's patch API calls go — decided once, when the run's
/// [`ApiClient`] is built ([`get_api_client_with_overrides`]), and fixed
/// for the whole run. Every JSON call, blob/diff download, vendor package
/// reference and telemetry event reads this one value, so a run can never
/// query the org API for one call and the public proxy for another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiRoute {
    /// The authenticated org API: `/v0/orgs/{slug}/...` with the bearer.
    Org { slug: String },
    /// The public patch proxy: `/patch/...`, anonymous, free patches only.
    Proxy,
}

impl ApiRoute {
    /// An [`ApiRoute::Org`] for `slug`.
    pub fn org(slug: impl Into<String>) -> Self {
        Self::Org { slug: slug.into() }
    }

    /// The org slug, for [`ApiRoute::Org`] only.
    pub fn slug(&self) -> Option<&str> {
        match self {
            Self::Org { slug } => Some(slug),
            Self::Proxy => None,
        }
    }

    /// Whether this is the public proxy.
    pub fn is_proxy(&self) -> bool {
        matches!(self, Self::Proxy)
    }
}

/// Options for constructing an [`ApiClient`].
#[derive(Debug, Clone)]
pub struct ApiClientOptions {
    /// Base URL: the org API host for [`ApiRoute::Org`], the proxy host
    /// for [`ApiRoute::Proxy`].
    pub api_url: String,
    /// Bearer token. Kept only for [`ApiRoute::Org`]: a proxy client is
    /// anonymous, so a token passed with [`ApiRoute::Proxy`] is dropped.
    pub api_token: Option<String>,
    /// Org API or public proxy, fixed for the client's lifetime.
    pub route: ApiRoute,
}

/// HTTP client for the Socket Patch API.
///
/// Supports both the authenticated Socket API (`api.socket.dev`) and the
/// public proxy (`patches-api.socket.dev`) which serves free patches
/// without authentication.
#[derive(Clone)]
pub struct ApiClient {
    client: reqwest::Client,
    /// Header-free twin of `client` (User-Agent only, never Authorization)
    /// for the public-proxy and grant-tokenized serve requests, where
    /// sending the Socket bearer would leak it to a third party. Built once
    /// here so every blob/tarball download shares one connection pool
    /// instead of paying a fresh TLS-config build + handshake per request.
    plain: reqwest::Client,
    /// `plain` that follows no redirect: for a download that must come
    /// from the host it is asked of ([`Self::download_registry_gem`]).
    plain_no_redirect: reqwest::Client,
    api_url: String,
    /// Bearer token; always `None` on an [`ApiRoute::Proxy`] client.
    api_token: Option<String>,
    route: ApiRoute,
    /// Set when a token was configured but its org could not be resolved,
    /// so this client was built on [`ApiRoute::Proxy`] instead: the warning
    /// text, for `--json` `warnings[]` ([`Self::org_unresolved`]).
    org_unresolved: Option<Arc<str>>,
    /// Retry policy for the vendoring service's two round trips.
    vendor_retry: VendorRetryPolicy,
    /// Consecutive [`Self::fetch_vendor_package`] calls that ended in a
    /// retryable failure (transport / 429 / 5xx after every retry) — the
    /// run-level circuit breaker. Shared by clones: one CLI run, one count.
    vendor_outage: Arc<AtomicU32>,
    /// Whether the authenticated API answered a request of this client
    /// 401: it refuses the credential itself, whatever is asked (a 403 is
    /// about what was asked). Shared by clones: one CLI run, one
    /// credential ([`Self::credential_refused`]).
    credential_refused: Arc<AtomicBool>,
    /// In-flight slots for the public proxy's batch path — the
    /// `/patch/batch` POSTs and the legacy per-package GETs they degrade
    /// to. Shared by clones, so concurrent [`Self::search_patches_batch`]
    /// calls on one client (scan's batch windows) stay within the public
    /// proxy's in-flight cap in total, never that cap times the window.
    /// Sized when a proxy client is built from
    /// [`crate::utils::concurrent::api_concurrency`], so
    /// `SOCKET_API_CONCURRENCY` and a tight `RLIMIT_NOFILE` lower it as in
    /// every other patch-API window (#614).
    proxy_batch_slots: Arc<tokio::sync::Semaphore>,
    /// Set once the patch service has answered a batch query of this
    /// client (shared by clones): the host is then known to be the
    /// service, which settles how a search route's 404 with no body is
    /// read ([`Self::search_bare_404`]).
    service_confirmed: Arc<AtomicBool>,
    /// The vendor loop's download plan, while one is attached
    /// ([`Self::prefetch_vendor_packages`]): [`Self::fetch_vendor_package`]
    /// takes a planned uuid's outcome from it instead of requesting it.
    /// Shared by clones, like the breaker it defers to.
    vendor_prefetch: Arc<std::sync::Mutex<Option<Arc<VendorPrefetch>>>>,
    /// Bounded 429 / 503 retry for the JSON calls ([`crate::api::retry`]):
    /// the policy, the run-wide retry window (shared by clones, and by
    /// every default client in the process) and the clock hooks.
    api_retry: ApiRetry,
    /// The lookups this client has answered, when it remembers them
    /// ([`Self::remembering_lookups`]). Shared by clones.
    lookups: Option<Arc<Lookups>>,
    /// Whether a search answers without the patches of platform gems
    /// ([`Self::offering_platform_gem_patches`]).
    no_platform_gem_patches: bool,
}

/// What the patch service answered a client that remembers its lookups
/// ([`ApiClient::remembering_lookups`]): the batch search, per purl, and
/// the per-package search. A run over several project directories asks
/// about the same packages again and again, and asks about all of them up
/// front; the later, identical questions are answered from here.
///
/// Only answers are kept, never failures, and an answer is reused only
/// for exactly the purl string it was given for: a question any part of
/// which is not held is sent whole, as if nothing were.
#[derive(Default)]
struct Lookups {
    /// Per purl of an answered batch search: the package's patches (`None`
    /// when it has none) and the response's `can_access_paid_patches`.
    batch: std::sync::Mutex<std::collections::HashMap<String, (Option<BatchPackagePatches>, bool)>>,
    by_package: std::sync::Mutex<std::collections::HashMap<String, SearchResponse>>,
}

impl Lookups {
    /// The answer to a batch search of `purls`, when every one of them
    /// has been answered before: their packages in the order asked.
    fn batch(&self, purls: &[String]) -> Option<BatchSearchResponse> {
        let held = self.batch.lock().unwrap_or_else(|e| e.into_inner());
        let mut packages = Vec::new();
        let mut can_access_paid_patches = false;
        let mut seen = HashSet::new();
        for purl in purls {
            let (package, paid) = held.get(purl)?;
            can_access_paid_patches |= paid;
            if let Some(package) = package {
                if seen.insert(purl.as_str()) {
                    packages.push(package.clone());
                }
            }
        }
        Some(BatchSearchResponse {
            packages,
            can_access_paid_patches,
            unanswered: Vec::new(),
        })
    }

    /// Keep the answer to a batch search of `purls`. Nothing is kept of a
    /// response that names a package by a spelling other than the one it
    /// was asked with (which answer belongs to which question is then a
    /// guess), and nothing for a purl the service gave no answer for.
    fn remember_batch(&self, purls: &[String], response: &BatchSearchResponse) {
        let asked: HashSet<&str> = purls.iter().map(String::as_str).collect();
        if response
            .packages
            .iter()
            .any(|package| !asked.contains(package.purl.as_str()))
        {
            return;
        }
        let unanswered: HashSet<&str> = response
            .unanswered
            .iter()
            .map(|u| u.purl.as_str())
            .collect();
        let mut held = self.batch.lock().unwrap_or_else(|e| e.into_inner());
        for purl in purls {
            if unanswered.contains(purl.as_str()) {
                continue;
            }
            let package = response
                .packages
                .iter()
                .find(|package| package.purl == *purl)
                .cloned();
            held.insert(purl.clone(), (package, response.can_access_paid_patches));
        }
    }
}

/// A JSON request's answer after [`ApiClient::send_json_request`]'s retry
/// loop: the live response, or a 429 / 503 that is final (retries off,
/// exhausted, refused by the caller's predicate, a `Retry-After` over the
/// cap, or past the run's retry window) with
/// its body already read.
enum Sent {
    Response(reqwest::Response),
    Throttled {
        status: StatusCode,
        text: String,
        /// Why no further retry was made, for the error message; `None`
        /// when retries are off (the message stays the pre-retry one).
        gave_up: Option<String>,
    },
}

/// How a JSON call reads a 404 with no body, which nothing ties to the
/// patch service (its own 404s carry its error body).
#[derive(Debug, Clone, Copy)]
enum Bare404 {
    /// "Not there": the lookup of one resource by id, or a search on a
    /// host already known to be the service
    /// ([`ApiClient::search_bare_404`]).
    NotFound,
    /// A failed query. A search route answers "nothing matched" with a
    /// 200 and an empty list, so its 404 is a route that does not exist —
    /// reading it as "no patches" would turn a wrong URL into a clean scan.
    Failure,
}

/// Retry policy for the vendoring service's package-reference POST and
/// archive GET: `attempts` tries in total, exponential delays from `base`
/// with ±25% jitter, each capped at `max_delay` (a `Retry-After`, in
/// seconds or as an HTTP-date, is honored under the same cap). Retried: transport errors (per-attempt
/// timeouts and bodies cut off mid-transfer included) and HTTP 429,
/// 500, 502, 503, 504. Never retried: auth (401/403), terminal misses
/// (404/410), still-building (408), other 4xx, parse errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VendorRetryPolicy {
    pub attempts: u32,
    pub base: Duration,
    pub max_delay: Duration,
    /// Bound on one attempt's POST round trip, and on the archive GET's
    /// connect + response headers (a black-holed or stalled host fails the
    /// attempt instead of hanging the run).
    pub attempt_timeout: Duration,
    /// Bound on one serve GET's body read (the archive/artifact bytes, or
    /// an error body).
    pub body_timeout: Duration,
}

impl Default for VendorRetryPolicy {
    fn default() -> Self {
        Self {
            attempts: 3,
            base: Duration::from_millis(400),
            max_delay: Duration::from_secs(4),
            attempt_timeout: Duration::from_secs(30),
            body_timeout: Duration::from_secs(300),
        }
    }
}

impl VendorRetryPolicy {
    /// A single attempt, no retry (the default per-attempt timeouts).
    pub fn none() -> Self {
        Self {
            attempts: 1,
            base: Duration::ZERO,
            max_delay: Duration::ZERO,
            ..Self::default()
        }
    }

    /// The pause before retry number `retry` (1-based), given the server's
    /// `Retry-After` (seconds), and a jitter sample in `[0, 1)`.
    fn delay(&self, retry: u32, retry_after: Option<Duration>, jitter: f64) -> Duration {
        if let Some(after) = retry_after {
            return after.min(self.max_delay);
        }
        let exp = self
            .base
            .saturating_mul(1u32 << retry.saturating_sub(1).min(16));
        // ±25%: scale by [0.75, 1.25).
        exp.mul_f64(0.75 + 0.5 * jitter.clamp(0.0, 1.0))
            .min(self.max_delay)
    }
}

/// Consecutive retryable vendor-service failures after which the rest of the
/// run skips the service without any I/O (`auto` then builds locally,
/// `service` fails closed — the existing miss policy).
pub(crate) const VENDOR_BREAKER_THRESHOLD: u32 = 2;

/// Bound on an advisory reference read
/// ([`ApiClient::fetch_vendor_reference_once`]): a service that answers
/// does so well inside it, and one that does not costs the run this much
/// and no retry.
pub(crate) const ADVISORY_REFERENCE_TIMEOUT: Duration = Duration::from_secs(5);

/// The jitter key of the package-reference POST's retries (archive and
/// artifact downloads are keyed by their URL).
const VENDOR_REFERENCES_KEY: &str = "POST vendor package references";

/// Is this vendor-service HTTP status worth another attempt?
fn vendor_status_retryable(status: StatusCode) -> bool {
    matches!(status.as_u16(), 429 | 500 | 502 | 503 | 504)
}

/// One vendor-service attempt's failure: the error, and — when the failure
/// is retryable — the server's `Retry-After` hint (`Some(None)` = retryable
/// without a hint).
type VendorAttemptError = (ApiError, Option<Option<Duration>>);

/// Most UUIDs the package-reference endpoint takes in one request.
pub(crate) const MAX_REFERENCE_BATCH: usize = 500;

/// Why a pypi reference is refused before its download: the served
/// artifact is not a wheel.
pub(crate) const PYPI_NOT_A_WHEEL: &str =
    "the prebuilt artifact is not a supported Python distribution (.whl, .tar.gz, .tgz, .zip)";

/// The last path segment of a serve URL, when it names a `.whl`.
pub(crate) fn wheel_filename_from_url(url: &str) -> Option<String> {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let name = path.rsplit('/').next().unwrap_or("");
    crate::vendor::pypi_distribution::supported(name).then(|| name.to_string())
}

/// Body payload for the batch search POST endpoint.
#[derive(Serialize)]
struct BatchSearchBody {
    components: Vec<BatchComponent>,
}

impl BatchSearchBody {
    fn new(purls: &[String]) -> Self {
        Self {
            components: purls
                .iter()
                .map(|p| BatchComponent { purl: p.clone() })
                .collect(),
        }
    }
}

#[derive(Serialize)]
struct BatchComponent {
    purl: String,
}

impl ApiClient {
    /// Create a new API client from the given options.
    ///
    /// Constructs a `reqwest::Client` with proper default headers
    /// (User-Agent, Accept, and optionally Authorization).
    pub fn new(options: ApiClientOptions) -> Self {
        let api_url = options.api_url.trim_end_matches('/').to_string();
        let timeouts = ApiTimeouts::default();
        // A proxy client never carries the bearer, so no request it makes
        // can leak the token to the proxy host.
        let api_token = match options.route {
            ApiRoute::Org { .. } => options.api_token,
            ApiRoute::Proxy => None,
        };

        // Only the proxy route uses the batch slots: an org client never
        // reads the environment for them.
        let proxy_batch_cap = match options.route {
            ApiRoute::Proxy => crate::utils::concurrent::api_concurrency(true),
            ApiRoute::Org { .. } => crate::utils::concurrent::PROXY_API_CONCURRENCY,
        };
        Self {
            client: api_client(api_token.as_deref(), &timeouts),
            plain: plain_client(&timeouts, true),
            plain_no_redirect: plain_client(&timeouts, false),
            api_url,
            api_token,
            route: options.route,
            org_unresolved: None,
            vendor_retry: VendorRetryPolicy::default(),
            vendor_outage: Arc::new(AtomicU32::new(0)),
            credential_refused: Arc::new(AtomicBool::new(false)),
            proxy_batch_slots: Arc::new(tokio::sync::Semaphore::new(proxy_batch_cap)),
            service_confirmed: Arc::new(AtomicBool::new(false)),
            vendor_prefetch: Arc::new(std::sync::Mutex::new(None)),
            api_retry: ApiRetry::from_env(),
            lookups: None,
            no_platform_gem_patches: false,
        }
    }

    /// This client, remembering what the patch service answers its batch
    /// and per-package searches: a later search it has the whole answer
    /// to makes no request (see [`Lookups`]). For a run that asks about
    /// the same packages more than once, in one process, over seconds; a
    /// client is otherwise forgetful, so every search is a request. The
    /// memory is this client's and its clones': a client built for another
    /// route (the public-proxy fallback) starts without one.
    pub fn remembering_lookups(mut self) -> Self {
        self.lookups.get_or_insert_with(Default::default);
        self
    }

    /// This client as a run asks it about platform gems. A hosted or a
    /// vendored run patches a gem through the patch of the gem itself, so
    /// its client is not `offered` the patch of a platform gem: every
    /// search it answers (by package, by CVE, by GHSA and the batch search)
    /// leaves those patches out, and a package of a batch they leave with
    /// no patch
    /// ([`crate::hosted::engine::leave_out_platform_gem_patches`]). This is
    /// the one place such a run narrows what the patch service offers:
    /// nothing is selected, reported, counted or looked up for a patch its
    /// client never returns. Agent mode is `offered` them, as every client
    /// is until it is told otherwise. A patch asked for by its UUID
    /// ([`Self::fetch_patch`]) is returned whatever it patches.
    ///
    /// What the client remembers ([`Self::remembering_lookups`]) is what
    /// the patch service answered, so clones that share one memory can be
    /// asked both ways (the directories of one run can differ in mode).
    /// The client a run falls back to on the public proxy answers as the
    /// one it is made from ([`Self::proxy_fallback`]).
    pub fn offering_platform_gem_patches(mut self, offered: bool) -> Self {
        self.no_platform_gem_patches = !offered;
        self
    }

    /// `answer` as this client hands back a search answer
    /// ([`Self::offering_platform_gem_patches`]).
    fn offered<A: crate::hosted::engine::SearchAnswer>(&self, mut answer: A) -> A {
        if self.no_platform_gem_patches {
            crate::hosted::engine::leave_out_platform_gem_patches(&mut answer);
        }
        answer
    }

    /// The public-proxy client a run falls back to when the API refuses
    /// this client's token ([`build_proxy_fallback_client`]), answering a
    /// search as this client does
    /// ([`Self::offering_platform_gem_patches`]).
    pub fn proxy_fallback(&self, overrides: &ApiClientEnvOverrides) -> ApiClient {
        let mut proxy = build_proxy_fallback_client(overrides);
        proxy.no_platform_gem_patches = self.no_platform_gem_patches;
        proxy
    }

    /// Override the JSON calls' 429 / 503 retry policy and clock hooks
    /// (tests inject a recording sleep and a fixed jitter seed). The client
    /// and its clones get a fresh retry window of `policy.retry_window`,
    /// detached from the process-wide one; [`ApiRetryPolicy::none`] turns
    /// retries off.
    pub fn with_api_retry(mut self, policy: ApiRetryPolicy, hooks: RetryHooks) -> Self {
        self.api_retry = ApiRetry::with_policy(policy, hooks);
        self
    }

    /// Override the connect and stalled-read bounds of both HTTP clients
    /// (tests use short ones). Rebuilds the clients, so call it before
    /// cloning the client.
    pub fn with_api_timeouts(mut self, timeouts: ApiTimeouts) -> Self {
        self.client = api_client(self.api_token.as_deref(), &timeouts);
        self.plain = plain_client(&timeouts, true);
        self.plain_no_redirect = plain_client(&timeouts, false);
        self
    }

    /// Wait for a [`Self::proxy_batch_slots`] slot; held until dropped.
    async fn proxy_batch_slot(&self) -> tokio::sync::OwnedSemaphorePermit {
        Arc::clone(&self.proxy_batch_slots)
            .acquire_owned()
            .await
            .expect("proxy_batch_slots is never closed")
    }

    /// Override the vendoring-service retry policy (tests; a policy of
    /// [`VendorRetryPolicy::none`] makes a single attempt).
    pub fn with_vendor_retry(mut self, policy: VendorRetryPolicy) -> Self {
        self.vendor_retry = policy;
        self
    }

    /// The run-level breaker's consecutive-failure count (tests).
    #[cfg(test)]
    pub(crate) fn vendor_outage_count(&self) -> u32 {
        self.vendor_outage.load(Ordering::Relaxed)
    }

    /// Whether the authenticated API has refused this run's credential: a
    /// 401 to an authenticated request of this client or of a clone of
    /// it, whichever kind of request met it. A reader that falls back to
    /// the public proxy for what the API refuses has no reason to present
    /// the credential again after that.
    pub fn credential_refused(&self) -> bool {
        self.credential_refused.load(Ordering::Relaxed)
    }

    /// [`classify_auth_error`] for the answer to a request of this client:
    /// the one place every transport path classifies through, so the 401
    /// of an authenticated request is remembered
    /// ([`Self::credential_refused`]) whether it answered a JSON request,
    /// a download or a package reference. `use_public_proxy` says the
    /// request carried no credential.
    fn auth_error(&self, status: StatusCode, use_public_proxy: bool) -> Option<ApiError> {
        if status == StatusCode::UNAUTHORIZED && !use_public_proxy {
            self.credential_refused.store(true, Ordering::Relaxed);
        }
        classify_auth_error(status, use_public_proxy)
    }

    /// Returns the API token, if set.
    pub fn api_token(&self) -> Option<&String> {
        self.api_token.as_ref()
    }

    /// The run's route (see [`ApiRoute`]).
    pub fn route(&self) -> &ApiRoute {
        &self.route
    }

    /// When a token was configured but its org could not be resolved (so
    /// this client is on the public proxy), the warning text saying so.
    pub fn org_unresolved(&self) -> Option<&str> {
        self.org_unresolved.as_deref()
    }

    /// The base URL: the org API host, or the proxy host.
    pub fn api_url(&self) -> &str {
        &self.api_url
    }

    /// The org slug; `Some` only for an [`ApiRoute::Org`] client.
    pub fn org_slug(&self) -> Option<&String> {
        match &self.route {
            ApiRoute::Org { slug } => Some(slug),
            ApiRoute::Proxy => None,
        }
    }

    /// Whether this client talks to the public patch proxy (vs. the
    /// authenticated org API) — picks the concurrency cap
    /// ([`crate::utils::concurrent::api_concurrency`]).
    pub fn uses_public_proxy(&self) -> bool {
        self.route.is_proxy()
    }

    // ── Internal helpers ──────────────────────────────────────────────

    /// Send one JSON request (`build` makes a fresh builder per attempt),
    /// retrying 429 / 503 per [`crate::api::retry`]. `label` (`"GET <url>"`)
    /// names the request in `--debug` lines and keys its jitter.
    /// `retryable` can veto a retry after seeing the body (the proxy's
    /// permanent "Patch API is not configured" 503, which every JSON path
    /// vetoes). Transport errors are never retried.
    async fn send_json_request(
        &self,
        label: &str,
        build: impl Fn() -> reqwest::RequestBuilder,
        retryable: impl Fn(StatusCode, &str) -> bool,
    ) -> Result<Sent, ApiError> {
        let retry = &self.api_retry;
        let max = retry.policy.max_retries;
        let mut retries = 0u32;
        loop {
            let resp = match build().send().await {
                Ok(resp) => resp,
                Err(e) => {
                    let network = || {
                        ApiError::Network(format!("Network error: {}", network_error_detail(&e)))
                    };
                    // A connection dropped before the request went out
                    // shares the 429 / 503 budget and window; every other
                    // transport error is final at once.
                    if !is_retryable_transport(&e) || retries >= max {
                        return Err(network());
                    }
                    let next = retries + 1;
                    let Some(delay) = retry.policy.delay(
                        next,
                        None,
                        retry_jitter(retry.hooks.jitter_seed, label, next),
                    ) else {
                        return Err(network());
                    };
                    if !retry.reserve(delay) {
                        debug_log(&format!(
                            "{label} failed to connect; not retrying: the run's {} s retry window has closed",
                            retry.policy.retry_window.as_secs()
                        ));
                        return Err(network());
                    }
                    debug_log(&format!(
                        "{label} failed to connect ({}); retry {next}/{max} in {delay:?}",
                        network_error_detail(&e)
                    ));
                    (retry.hooks.sleep)(delay).await;
                    retries = next;
                    continue;
                }
            };
            let status = resp.status();
            if !is_retryable_status(status) {
                return Ok(Sent::Response(resp));
            }
            let retry_after = parse_retry_after(resp.headers(), (retry.hooks.now_unix_secs)());
            let text = resp.text().await.unwrap_or_default();
            let throttled = |gave_up: Option<String>| {
                Ok(Sent::Throttled {
                    status,
                    text: text.clone(),
                    gave_up: gave_up.filter(|_| max > 0),
                })
            };
            if !retryable(status, &text) {
                return throttled(None);
            }
            if retries >= max {
                return throttled(Some(format!(
                    "gave up after {}",
                    if retries == 1 {
                        "1 retry".to_string()
                    } else {
                        format!("{retries} retries")
                    }
                )));
            }
            let next = retries + 1;
            let Some(delay) = retry.policy.delay(
                next,
                retry_after,
                retry_jitter(retry.hooks.jitter_seed, label, next),
            ) else {
                // A server asking for more than the cap will refuse an
                // earlier retry too: report now instead of waiting.
                let why = format!(
                    "Retry-After {} s exceeds the {} s retry cap",
                    retry_after.unwrap_or_default().as_secs(),
                    retry.policy.max_retry_after.as_secs()
                );
                debug_log(&format!(
                    "{label} returned {}; not retrying: {why}",
                    status.as_u16()
                ));
                return throttled(Some(why));
            };
            if !retry.reserve(delay) {
                let why = format!(
                    "the run's {} s retry window has closed",
                    retry.policy.retry_window.as_secs()
                );
                debug_log(&format!(
                    "{label} returned {}; not retrying: {why}",
                    status.as_u16()
                ));
                return throttled(Some(why));
            }
            debug_log(&format!(
                "{label} returned {}; retry {next}/{max} in {delay:?}",
                status.as_u16()
            ));
            (retry.hooks.sleep)(delay).await;
            retries = next;
        }
    }

    /// Internal GET that deserialises JSON. Returns `Ok(None)` on a 404
    /// that says the resource is not there (see
    /// [`Self::handle_json_response`]).
    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        bare_404: Bare404,
    ) -> Result<Option<T>, ApiError> {
        self.get_json_at(&self.api_url, path, bare_404).await
    }

    /// [`Self::get_json`] of `path` on the host `base`.
    async fn get_json_at<T: serde::de::DeserializeOwned>(
        &self,
        base: &str,
        path: &str,
        bare_404: Bare404,
    ) -> Result<Option<T>, ApiError> {
        let url = format!("{base}{path}");
        debug_log(&format!("GET {}", url));

        let sent = self
            .send_json_request(
                &format!("GET {url}"),
                || self.client.get(&url),
                |status, text| !is_patch_api_unconfigured(status, text),
            )
            .await?;
        self.handle_json_response(sent, bare_404).await
    }

    /// Internal POST that deserialises JSON. Returns `Ok(None)` on a 404
    /// that says the resource is not there (see
    /// [`Self::handle_json_response`]).
    async fn post_json<T: serde::de::DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<Option<T>, ApiError> {
        let url = format!("{}{}", self.api_url, path);
        debug_log(&format!("POST {}", url));

        let sent = self
            .send_json_request(
                &format!("POST {url}"),
                || {
                    self.client
                        .post(&url)
                        .header(header::CONTENT_TYPE, "application/json")
                        .json(body)
                },
                |status, text| !is_patch_api_unconfigured(status, text),
            )
            .await?;
        self.handle_json_response(sent, Bare404::NotFound).await
    }

    /// Map an HTTP response to `Ok(Some(T))`, `Ok(None)` or `Err`.
    ///
    /// `Ok(None)` is a 404 that says the thing asked for is not there: one
    /// whose body is the patch service's own error (and not its "no such
    /// organization / route"), or one with no body at all when the caller
    /// reads that as not-found ([`Bare404`]). Every other 404 is an error:
    /// it came from a host that is not the patch service, or from a route
    /// that does not exist, and says nothing about patches.
    async fn handle_json_response<T: serde::de::DeserializeOwned>(
        &self,
        sent: Sent,
        bare_404: Bare404,
    ) -> Result<Option<T>, ApiError> {
        let use_public_proxy = self.uses_public_proxy();
        let resp = match sent {
            Sent::Response(resp) => resp,
            Sent::Throttled {
                status,
                text,
                gave_up,
            } => return Err(throttled_error(status, &text, use_public_proxy, gave_up)),
        };
        let status = resp.status();
        let host = response_host(&resp);

        if status == StatusCode::OK {
            let body = resp
                .json::<T>()
                .await
                .map_err(|e| self.json_body_error(e, &host))?;
            return Ok(Some(body));
        }
        if status == StatusCode::NOT_FOUND {
            let text = resp.text().await.unwrap_or_default();
            let not_found = match service_error_message(&text) {
                Some(message) => !is_route_miss(&message),
                None => text.trim().is_empty() && matches!(bare_404, Bare404::NotFound),
            };
            return if not_found {
                Ok(None)
            } else {
                Err(ApiError::Other(
                    self.misdirected_error(status, &host, &text),
                ))
            };
        }
        if let Some(err) = self.auth_error(status, use_public_proxy) {
            return Err(err);
        }
        let text = resp.text().await.unwrap_or_default();
        if status == StatusCode::BAD_REQUEST
            && service_error_message(&text).is_some_and(|message| !is_route_miss(&message))
        {
            return Err(ApiError::InvalidRequest(status_error(
                "API request failed with status",
                status,
                &text,
            )));
        }
        Err(self.status_failure(status, &host, &text))
    }

    /// The error for a non-2xx answer that is neither auth, throttling nor
    /// a 404: the plain status error, or [`Self::misdirected_error`] for a
    /// 4xx the patch service did not write.
    fn status_failure(&self, status: StatusCode, host: &str, text: &str) -> ApiError {
        let foreign = service_error_message(text).is_none_or(|message| is_route_miss(&message));
        ApiError::Other(if status.is_client_error() && foreign {
            self.misdirected_error(status, host, text)
        } else {
            status_error("API request failed with status", status, text)
        })
    }

    /// The error text for an answer that says nothing about patches because
    /// the request did not reach a route of the patch service: another
    /// host's error page, a captive portal's or forward proxy's own reply,
    /// or the service's "no such organization / route". The usual cause is
    /// a mistyped URL or org slug, so it names the host that answered and
    /// the settings that pointed the run at it.
    fn misdirected_error(&self, status: StatusCode, host: &str, text: &str) -> String {
        let said = match service_error_message(text) {
            Some(message) => format!("{message} (answered by {host})"),
            None => {
                let excerpt = body_excerpt(text);
                if excerpt.is_empty() {
                    format!("{host} did not answer like the Socket patch API")
                } else {
                    format!("{host} did not answer like the Socket patch API ({excerpt})")
                }
            }
        };
        format!(
            "API request failed with status {}: {said} — check {}",
            status.as_u16(),
            self.route_settings()
        )
    }

    /// The settings that decide where this client's requests go, for an
    /// error about an answer from the wrong place.
    fn route_settings(&self) -> String {
        match &self.route {
            ApiRoute::Proxy => "--proxy-url / SOCKET_PROXY_URL".to_string(),
            // The org-resolution client has no slug yet.
            ApiRoute::Org { slug } if slug.is_empty() => "--api-url / SOCKET_API_URL".to_string(),
            ApiRoute::Org { slug } => format!(
                "--api-url / SOCKET_API_URL and the organization slug '{slug}' \
                 (--org / SOCKET_ORG_SLUG)"
            ),
        }
    }

    /// The error for a 200 whose body could not be read as the expected
    /// JSON. When it was read but is not that JSON (a login page, another
    /// service's reply), the message names the host and the setting to
    /// check, like [`Self::misdirected_error`].
    fn json_body_error(&self, error: reqwest::Error, host: &str) -> ApiError {
        match json_response_error(error, "response") {
            ApiError::Parse(message) => ApiError::Parse(format!(
                "{message} ({host} did not answer like the Socket patch API — check {})",
                self.route_settings()
            )),
            other => other,
        }
    }

    /// Path of a patches JSON endpoint: `/patch/{suffix}` on the public
    /// proxy, `/v0/orgs/{slug}/patches/{suffix}` on the org API. The one
    /// place the route picks the path for the JSON family
    /// (`get_json`/`post_json` prefix `api_url`).
    fn patches_path(&self, suffix: &str) -> String {
        match &self.route {
            ApiRoute::Org { slug } => format!("/v0/orgs/{slug}/patches/{suffix}"),
            ApiRoute::Proxy => format!("/patch/{suffix}"),
        }
    }

    // ── Public API methods ────────────────────────────────────────────

    /// Fetch a patch by UUID (full details with blob content).
    ///
    /// Returns `Ok(None)` when the patch is not found (404).
    pub async fn fetch_patch(&self, uuid: &str) -> Result<Option<PatchResponse>, ApiError> {
        let path = self.patches_path(&format!("view/{uuid}"));
        self.get_json(&path, Bare404::NotFound).await
    }

    /// [`Self::fetch_patch`] with each changed file's content before the
    /// patch as well (`beforeBlobContent`), for showing what the patch
    /// changes. The public proxy serves one cached view per patch whatever
    /// the query, so its files come back without it: read those by
    /// `beforeHash` ([`Self::fetch_blob`]).
    pub async fn fetch_patch_with_sources(
        &self,
        uuid: &str,
    ) -> Result<Option<PatchResponse>, ApiError> {
        let query = match &self.route {
            ApiRoute::Org { .. } => "?include_before_blobs=true",
            ApiRoute::Proxy => "",
        };
        let path = self.patches_path(&format!("view/{uuid}{query}"));
        self.get_json(&path, Bare404::NotFound).await
    }

    /// Patch `uuid` without its file contents: what it fixes, when it was
    /// published and what was measured about it, for a listing that names
    /// many patches. The authenticated API leaves the contents out on
    /// request; the public proxy serves one cached view per patch whatever
    /// the query, so there this is the plain view. `Ok(None)` for a patch
    /// that is not there.
    pub async fn fetch_patch_summary(&self, uuid: &str) -> Result<Option<PatchResponse>, ApiError> {
        self.get_json(&self.summary_path(uuid), Bare404::NotFound)
            .await
    }

    /// The path of patch `uuid`'s view without its file contents: the
    /// authenticated API leaves them out on request, and the public proxy
    /// serves one cached view per patch whatever the query.
    fn summary_path(&self, uuid: &str) -> String {
        let query = match &self.route {
            ApiRoute::Org { .. } => "?include_blobs=false",
            ApiRoute::Proxy => "",
        };
        self.patches_path(&format!("view/{uuid}{query}"))
    }

    /// [`Self::fetch_patch_summary`] for a vendoring run, asked of the host
    /// its package references are asked of: `vendor_url`, where the run
    /// overrides the vendor service's host ([`Self::vendor_package_url`]),
    /// else this client's own. A run reads a patch's reference and its
    /// record from one service.
    pub async fn fetch_vendor_patch_summary(
        &self,
        uuid: &str,
        vendor_url: Option<&str>,
    ) -> Result<Option<PatchResponse>, ApiError> {
        let base = vendor_url.map_or(self.api_url.as_str(), |base| base.trim_end_matches('/'));
        self.get_json_at(base, &self.summary_path(uuid), Bare404::NotFound)
            .await
    }

    /// What Socket measured about patch `uuid` (see [`PatchStatistics`]):
    /// its view without the file contents, which the authenticated API
    /// leaves out on request. `Ok(None)` for a patch that is not there or
    /// has not been measured.
    ///
    /// The public proxy serves one cached view per patch whatever the
    /// query, so there the plain view is asked for: the same response a
    /// download of the patch reads.
    pub async fn fetch_patch_statistics(
        &self,
        uuid: &str,
    ) -> Result<Option<PatchStatistics>, ApiError> {
        let path = self.summary_path(uuid);
        let view: Option<PatchStatisticsView> = self.get_json(&path, Bare404::NotFound).await?;
        Ok(view.and_then(|view| view.statistics))
    }

    /// Shared implementation for `search_patches_by_{cve,ghsa,package}`.
    /// `route` is the `by-<x>` URL segment — the rest of the path layout
    /// is identical across the three endpoints.
    ///
    /// An empty result means the service answered: a 200 with no patches,
    /// or a 404 that is its own (see [`Self::handle_json_response`] and
    /// `bare_404`). Anything else is an `Err`, so a caller never reports
    /// "no patches" for a question nobody answered.
    async fn search_patches_by_route(
        &self,
        route: &str,
        identifier: &str,
        bare_404: Bare404,
    ) -> Result<SearchResponse, ApiError> {
        let encoded = urlencoding_encode(identifier);
        let path = self.patches_path(&format!("{route}/{encoded}"));
        let mut result = self
            .get_json::<SearchResponse>(&path, bare_404)
            .await?
            .unwrap_or_else(|| SearchResponse {
                patches: Vec::new(),
                can_access_paid_patches: false,
            });
        result.patches.sort_by(cmp_search_results);
        Ok(result)
    }

    /// How a search reads a 404 with no body. From a host that has already
    /// answered this client's batch query it is the service saying "nothing
    /// here" (a scan's per-package detail queries follow its batch answer).
    /// From a host nothing has vouched for — `get`'s searches — it is a
    /// route that does not exist, and so a failed query.
    fn search_bare_404(&self) -> Bare404 {
        if self.service_confirmed.load(Ordering::Relaxed) {
            Bare404::NotFound
        } else {
            Bare404::Failure
        }
    }

    /// Search patches by CVE ID.
    pub async fn search_patches_by_cve(&self, cve_id: &str) -> Result<SearchResponse, ApiError> {
        let answer = self
            .search_patches_by_route("by-cve", cve_id, self.search_bare_404())
            .await?;
        Ok(self.offered(answer))
    }

    /// Search patches by GHSA ID.
    pub async fn search_patches_by_ghsa(&self, ghsa_id: &str) -> Result<SearchResponse, ApiError> {
        let answer = self
            .search_patches_by_route("by-ghsa", ghsa_id, self.search_bare_404())
            .await?;
        Ok(self.offered(answer))
    }

    /// Search patches by package PURL.
    ///
    /// The PURL must be a valid Package URL starting with `pkg:`.
    /// Examples: `pkg:npm/lodash@4.17.21`, `pkg:pypi/django@3.2.0`
    pub async fn search_patches_by_package(&self, purl: &str) -> Result<SearchResponse, ApiError> {
        if let Some(lookups) = &self.lookups {
            let held = lookups.by_package.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(answer) = held.get(purl) {
                return Ok(self.offered(answer.clone()));
            }
        }
        let answer = self
            .search_patches_by_route("by-package", purl, self.search_bare_404())
            .await?;
        if let Some(lookups) = &self.lookups {
            lookups
                .by_package
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(purl.to_string(), answer.clone());
        }
        Ok(self.offered(answer))
    }

    /// Search patches for multiple packages (batch).
    ///
    /// For authenticated API, uses the POST `/v0/orgs/{slug}/patches/batch`
    /// endpoint. For the public proxy, POSTs `/patch/batch` (served
    /// `Cache-Control: no-store` — POST bodies are not CDN-cacheable) and
    /// only degrades to individual GET requests per PURL (at most the
    /// proxy's in-flight cap, [`crate::utils::concurrent::api_concurrency`])
    /// when the deployed proxy predates the batch endpoint or rejects the
    /// chunk's validation.
    ///
    /// Maximum 500 PURLs per request.
    ///
    /// `Ok` means the service answered. On the per-package path a lookup
    /// that got no answer is listed in
    /// [`BatchSearchResponse::unanswered`] beside the packages that did;
    /// when no lookup of the request was answered, the call is an `Err`.
    ///
    /// Every return path is normalized through [`sort_batch_response`], so
    /// callers may rely on each package's `patches` being best-first.
    pub async fn search_patches_batch(
        &self,
        purls: &[String],
    ) -> Result<BatchSearchResponse, ApiError> {
        if let Some(answer) = self.lookups.as_ref().and_then(|l| l.batch(purls)) {
            return Ok(self.offered(answer));
        }
        let answer = self.search_patches_batch_asking(purls).await?;
        if let Some(lookups) = &self.lookups {
            lookups.remember_batch(purls, &answer);
        }
        Ok(self.offered(answer))
    }

    /// [`Self::search_patches_batch`], always by asking the service.
    async fn search_patches_batch_asking(
        &self,
        purls: &[String],
    ) -> Result<BatchSearchResponse, ApiError> {
        if let ApiRoute::Org { slug } = &self.route {
            let path = self.patches_path("batch");
            let body = BatchSearchBody::new(purls);
            let result = self
                .post_json::<BatchSearchResponse, _>(&path, &body)
                .await?;
            // A 404 here is a COLLECTION route miss — an unknown org slug
            // (e.g. a typo'd --org / SOCKET_ORG_SLUG) or a server without
            // the route. The server expresses "no patches" as 200 with
            // empty `packages`, so substituting an empty success would
            // mask the misconfiguration as a clean zero-patch scan.
            let Some(mut result) = result else {
                return Err(ApiError::Other(format!(
                    "API request failed with status 404: POST {} not found — \
                     check the organization slug '{}' (--org / SOCKET_ORG_SLUG)",
                    path, slug
                )));
            };
            sort_batch_response(&mut result);
            self.service_confirmed.store(true, Ordering::Relaxed);
            return Ok(result);
        }

        // Public proxy: prefer the POST /patch/batch endpoint; degrade to
        // individual per-package GET requests when the deployed proxy
        // predates it or when batch validation rejects the chunk (see
        // `proxy_batch_post` for the decision table).
        let mut response = match self.proxy_batch_post(purls).await? {
            Some(response) => response,
            None => {
                self.search_patches_batch_via_individual_queries(purls)
                    .await?
            }
        };
        sort_batch_response(&mut response);
        self.service_confirmed.store(true, Ordering::Relaxed);
        Ok(response)
    }

    /// Resolve hosted-patch references for a set of published-patch UUIDs
    /// (hosted-mode `scan`, the default for a bare `scan`). Uses the authenticated
    /// `POST /v0/orgs/{org}/patches/package` when a token+org are set, else the
    /// public proxy `POST /patch/package` (free patches only), in requests
    /// of at most [`MAX_REFERENCE_BATCH`] UUIDs (the endpoint rejects more).
    /// Returns a UUID → reference map (missing/404 → empty).
    ///
    /// `gem_snapshots` are the registry snapshots the project's Bundler
    /// lock takes gems from ([`GemSnapshotKeys`]), which the request
    /// presents for the patches it asks about; what the patch service
    /// does with a key is said there. A caller with no lock to read
    /// passes an empty map.
    pub async fn fetch_registry_references(
        &self,
        uuids: &[String],
        gem_snapshots: &GemSnapshotKeys,
    ) -> Result<std::collections::HashMap<String, PackageVendorResult>, ApiError> {
        if uuids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let path = self.patches_path("package");
        let mut results = std::collections::HashMap::new();
        for chunk in uuids.chunks(MAX_REFERENCE_BATCH) {
            let presented = gem_snapshots_for(chunk, gem_snapshots);
            let body = PackageVendorRequest::new(chunk, false, presented);
            let resp = self
                .post_json::<PackageVendorResponse, _>(&path, &body)
                .await?;
            results.extend(resp.map(|r| r.results).unwrap_or_default());
        }
        Ok(results)
    }

    /// Internal: POST the batch search to the public proxy's
    /// `/patch/batch` endpoint.
    ///
    /// Returns `Ok(None)` when the caller should degrade to the legacy
    /// per-package GET path, in two situations:
    ///
    /// 1. The deployed proxy predates the batch endpoint (see
    ///    [`is_batch_unsupported`]).
    /// 2. The batch endpoint rejected the chunk with a validation `400`.
    ///    Batch validation is all-or-nothing, so a single crawled PURL of
    ///    a type the server doesn't recognize (e.g. `pkg:jsr/…` from the
    ///    Deno crawler) rejects every package in the chunk. The
    ///    per-package GET path tolerates such PURLs individually — the
    ///    service refuses each one by itself — which is the scan semantic
    ///    that predates the batch optimization and must be preserved: one
    ///    exotic package must not turn a whole scan into an error. Only a
    ///    400 in the service's own error shape is this case: a 400 some
    ///    other host wrote (a forward proxy, a WAF) is an error here, not
    ///    one more request per package to the same wrong host.
    ///
    /// Auth / rate-limit statuses are classified via `classify_auth_error`
    /// exactly like the JSON transport — 401/403 keep feeding
    /// `is_fallback_candidate` and 429 stays visible — and any other
    /// failure (including over-capacity 503s) surfaces as an error. A 429
    /// or over-capacity 503 is first retried per [`crate::api::retry`];
    /// the permanent "not configured" 503 degrades at once.
    async fn proxy_batch_post(
        &self,
        purls: &[String],
    ) -> Result<Option<BatchSearchResponse>, ApiError> {
        let url = format!("{}/patch/batch", self.api_url);
        let body = BatchSearchBody::new(purls);

        // Held until this call returns, response body read.
        let _slot = self.proxy_batch_slot().await;
        // Logged AFTER the permit, not before: the line announces a request
        // that is about to go out, and a caller queued behind the proxy's
        // in-flight limit would otherwise print it and then wait. The slot
        // stays held through any 429 / 503 retry wait: a throttled proxy
        // is exactly when the other callers should not pile on.
        debug_log(&format!("POST {}", url));
        let sent = self
            .send_json_request(
                &format!("POST {url}"),
                || {
                    self.client
                        .post(&url)
                        .header(header::CONTENT_TYPE, "application/json")
                        .json(&body)
                },
                // "Patch API is not configured" is permanent: degrade to
                // the per-package path at once instead of retrying it.
                |status, text| !is_batch_unsupported(status, text),
            )
            .await?;

        // `host`: who answered, for the error about an answer that is not
        // the service's (a throttled answer never needs it).
        let (status, text, host) = match sent {
            Sent::Response(resp) => {
                let status = resp.status();
                let host = response_host(&resp);
                if status == StatusCode::OK {
                    let parsed = resp
                        .json::<BatchSearchResponse>()
                        .await
                        .map_err(|e| self.json_body_error(e, &host))?;
                    return Ok(Some(parsed));
                }
                if let Some(err) = self.auth_error(status, true) {
                    return Err(err);
                }
                (status, resp.text().await.unwrap_or_default(), host)
            }
            Sent::Throttled {
                status,
                text,
                gave_up,
            } => {
                if is_batch_unsupported(status, &text) {
                    (status, text, String::new())
                } else {
                    return Err(throttled_error(status, &text, true, gave_up));
                }
            }
        };
        let fallback_reason = if is_batch_unsupported(status, &text) {
            Some("proxy batch endpoint unavailable")
        } else if status == StatusCode::BAD_REQUEST && service_error_message(&text).is_some() {
            // All-or-nothing batch validation rejected the chunk; the
            // per-package path resolves the valid subset (see doc above).
            Some("proxy batch validation rejected the chunk")
        } else {
            None
        };
        if let Some(reason) = fallback_reason {
            debug_log(&format!(
                "{} (status {}: {}); falling back to individual queries",
                reason,
                status.as_u16(),
                text
            ));
            return Ok(None);
        }
        Err(self.status_failure(status, &host, &text))
    }

    /// Internal: fall back to individual GET requests per PURL when the
    /// batch endpoint is not available (public proxy mode). Since the
    /// proxy gained `POST /patch/batch`, this is the legacy path for
    /// deployments that predate it.
    ///
    /// Every GET takes a [`Self::proxy_batch_slots`] slot, so this call and
    /// any concurrent ones on the same client keep at most the proxy's
    /// in-flight cap between them, and a slow or throttled GET holds one
    /// slot rather than stalling a whole group.
    ///
    /// A package counts as answered when the service returned its patch
    /// list, or refused the PURL itself ([`ApiError::InvalidRequest`]: it
    /// has nothing for a PURL it does not serve). Every other outcome — a
    /// transport error, a 5xx, a throttle that outlasted its retries, a
    /// response that is not the service's — leaves the package unchecked:
    /// it is returned in [`BatchSearchResponse::unanswered`], and when no
    /// package was answered the first such error (in input order) fails
    /// the call. Dropping it instead would report a package nobody looked
    /// at as having no patches.
    async fn search_patches_batch_via_individual_queries(
        &self,
        purls: &[String],
    ) -> Result<BatchSearchResponse, ApiError> {
        // One slot per purl, filled as its lookup completes; a slot still
        // empty at the end belongs to a task that died without reporting.
        let mut outcomes: Vec<Option<Result<Option<SearchResponse>, ApiError>>> =
            purls.iter().map(|_| None).collect();
        let mut task_failure: Option<String> = None;

        let mut join_set = tokio::task::JoinSet::new();
        for (index, purl) in purls.iter().enumerate() {
            let purl = purl.clone();
            let client = self.clone();
            join_set.spawn(async move {
                let slot = client.proxy_batch_slot().await;
                // These lookups ARE the question, asked of a host whose
                // batch route did not answer it: a 404 with no body is no
                // answer, whatever an earlier chunk established.
                let resp = client
                    .search_patches_by_route("by-package", &purl, Bare404::Failure)
                    .await;
                drop(slot);
                match resp {
                    Ok(r) => (index, Ok(Some(r))),
                    Err(ApiError::InvalidRequest(e)) => {
                        debug_log(&format!("No patches for unresolvable {}: {}", purl, e));
                        (index, Ok(None))
                    }
                    Err(e) => {
                        debug_log(&format!("Error fetching patches for {}: {}", purl, e));
                        (index, Err(e))
                    }
                }
            });
        }

        while let Some(result) = join_set.join_next().await {
            match result {
                Ok((index, outcome)) => outcomes[index] = Some(outcome),
                Err(e) => {
                    debug_log(&format!("Task join error: {}", e));
                    task_failure = Some(e.to_string());
                }
            }
        }

        let mut answered: Vec<(String, Option<SearchResponse>)> = Vec::new();
        let mut unanswered: Vec<(String, ApiError)> = Vec::new();
        for (purl, outcome) in purls.iter().zip(outcomes) {
            match outcome {
                Some(Ok(response)) => answered.push((purl.clone(), response)),
                Some(Err(e)) => unanswered.push((purl.clone(), e)),
                None => unanswered.push((
                    purl.clone(),
                    ApiError::Other(format!(
                        "patch lookup did not finish: {}",
                        task_failure.as_deref().unwrap_or("task ended early")
                    )),
                )),
            }
        }
        // Nothing was answered: the first failure is the call's error.
        if answered.is_empty() && !unanswered.is_empty() {
            return Err(unanswered.swap_remove(0).1);
        }

        // Convert the individual SearchResponse results into the batch shape.
        let mut response = assemble_batch_from_individual(answered);
        response.unanswered = unanswered
            .into_iter()
            .map(|(purl, e)| UnansweredPurl {
                purl,
                error: e.to_string(),
            })
            .collect();
        Ok(response)
    }

    /// Resolve the org slug from the API token by querying `/v0/organizations`.
    ///
    /// If there is exactly one org, returns its slug.
    /// If there are multiple, picks the first and prints a warning.
    /// If there are none, returns an error.
    async fn resolve_org_slug(&self) -> Result<String, ApiError> {
        let orgs = match self
            .get_json::<crate::api::types::OrganizationsResponse>(
                "/v0/organizations",
                Bare404::NotFound,
            )
            .await?
        {
            Some(resp) => resp.organizations.into_values().collect(),
            None => Vec::new(),
        };
        select_org_slug(orgs)
    }

    /// Fetch a blob by its SHA-256 hash.
    ///
    /// Returns the response body as a [`BinaryBody`] stream, or `Ok(None)`
    /// if not found. Follows the client's [`ApiRoute`].
    pub async fn fetch_blob(&self, hash: &str) -> Result<Option<BinaryBody>, ApiError> {
        // Validate hash format: SHA-256 = 64 hex characters
        if !is_hex(hash, 64) {
            return Err(ApiError::InvalidHash(format!(
                "Invalid hash format: {}. Expected SHA256 hash (64 hex characters).",
                hash
            )));
        }
        self.fetch_binary("blob", hash).await
    }

    /// Build the URL (and an `is_authenticated` flag) for a binary fetch of
    /// `kind` (the URL segment, e.g. `blob`) identified by `identifier`.
    ///
    /// Follows the client's [`ApiRoute`], like the JSON endpoints: the org
    /// API's `/v0/orgs/<slug>/patches/...` with the bearer, or the proxy's
    /// `/patch/...` without it. The base is always the client's own
    /// `api_url` — for a proxy client that is the proxy host, so an explicit
    /// `--proxy-url` / `SOCKET_PROXY_URL` override is honored here too.
    fn binary_url(&self, kind: &str, identifier: &str) -> (String, bool) {
        match &self.route {
            ApiRoute::Org { slug } => (
                format!(
                    "{}/v0/orgs/{}/patches/{}/{}",
                    self.api_url, slug, kind, identifier
                ),
                true,
            ),
            ApiRoute::Proxy => (
                format!("{}/patch/{}/{}", self.api_url, kind, identifier),
                false,
            ),
        }
    }

    /// Transport behind `fetch_blob`.
    ///
    /// `kind` is the URL segment (`blob`), doubling as the
    /// noun in log + error messages. `identifier` is the hash
    /// interpolated into the URL. A 200 returns the unread body: callers
    /// stream it to disk instead of buffering it whole.
    async fn fetch_binary(
        &self,
        kind: &str,
        identifier: &str,
    ) -> Result<Option<BinaryBody>, ApiError> {
        let (url, use_auth) = self.binary_url(kind, identifier);

        debug_log(&format!("GET {} {}", kind, url));

        // When fetching from the public proxy (different base URL than
        // self.api_url), use the plain client without auth headers to avoid
        // leaking credentials to the proxy.
        let client = if use_auth { &self.client } else { &self.plain };
        let resp = client
            .get(&url)
            .header(header::ACCEPT, "application/octet-stream")
            .send()
            .await
            .map_err(|e| {
                ApiError::Network(format!(
                    "Network error fetching {} {}: {}",
                    kind,
                    identifier,
                    network_error_detail(&e)
                ))
            })?;

        let status = resp.status();

        if status == StatusCode::OK {
            return Ok(Some(BinaryBody {
                resp,
                kind: kind.to_string(),
                identifier: identifier.to_string(),
            }));
        }
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        // Classify 401/403/429 identically to the JSON transport path
        // (`handle_json_response`). Without this an authenticated blob
        // fetch that 401s/403s would surface as `ApiError::Other`,
        // which `is_fallback_candidate` ignores — silently disabling the
        // auth→proxy fallback for binary downloads. `use_auth` is the
        // authenticated-endpoint flag, so `!use_auth` is the proxy case that
        // drives the paid-patch wording.
        if let Some(err) = self.auth_error(status, !use_auth) {
            return Err(err);
        }
        let text = resp.text().await.unwrap_or_default();
        Err(ApiError::Other(status_error(
            &format!("Failed to fetch {kind} {identifier}: status"),
            status,
            &text,
        )))
    }

    /// Resolve a published-patch UUID into a prebuilt vendored archive +
    /// integrity from the patch.socket.dev vendoring service, then download it.
    ///
    /// Two HTTP round-trips:
    /// 1. POST the package-reference endpoint (`/v0/orgs/{slug}/patches/package`
    ///    when authenticated, else the public proxy's `/patch/package`) to mint
    ///    / reuse a download grant and learn the artifact URL + integrity.
    /// 2. GET the returned grant-tokenized serve URL for the archive bytes.
    ///
    /// `vendor_url` overrides the step-1 base host; `patch_server_url` rewrites
    /// the step-2 download host (both for staging / local-dev / testing). The
    /// returned [`FetchedVendorPackage`] carries the *unverified* bytes plus the
    /// service-reported integrity — the caller verifies before use.
    pub(crate) async fn fetch_vendor_package(
        &self,
        uuid: &str,
        free_only: bool,
        vendor_url: Option<&str>,
        patch_server_url: Option<&str>,
    ) -> VendorServiceOutcome {
        if let Some(refused) = self.vendor_request_refused(uuid) {
            return VendorServiceOutcome::Failed(refused);
        }
        // A download the attached plan already fetched stands in for the
        // live requests; everything around it (the breaker check above, the
        // counter update below) runs here, in call order, as before.
        let plan = self
            .vendor_prefetch
            .lock()
            .ok()
            .and_then(|slot| slot.clone());
        let prefetched = match plan {
            Some(plan) => {
                plan.take(self, uuid, free_only, vendor_url, patch_server_url)
                    .await
            }
            None => None,
        };
        let (outcome, retryable_failure) = match prefetched {
            Some(fetched) => fetched.release(),
            None => {
                self.fetch_vendor_package_once(uuid, free_only, vendor_url, patch_server_url)
                    .await
            }
        };
        self.note_vendor_outcome(&outcome, retryable_failure);
        outcome
    }

    /// Why a vendor-service call for `uuid` is answered without any I/O, if
    /// it is: a malformed uuid, or the run-level circuit breaker — after
    /// consecutive retryable failures the service is down for this run, so
    /// it is skipped instead of paying every package's retries (and mixing
    /// sources package by package).
    fn vendor_request_refused(&self, uuid: &str) -> Option<ApiError> {
        if !is_uuid_shaped(uuid) {
            return Some(ApiError::InvalidHash(format!("Invalid patch UUID: {uuid}")));
        }
        let failures = self.vendor_outage.load(Ordering::Relaxed);
        // Worded to read inside the callers' "patch service request failed
        // (...)" wrapper: no request was made, and the skip is scoped to
        // this run.
        (failures >= VENDOR_BREAKER_THRESHOLD).then(|| {
            ApiError::Other(format!(
                "not attempted: the service failed for the previous {failures} packages in \
                 this run"
            ))
        })
    }

    /// Fold one vendor-service outcome into the circuit breaker's count of
    /// consecutive retryable failures.
    fn note_vendor_outcome<T>(&self, outcome: &VendorServiceOutcome<T>, retryable_failure: bool) {
        match outcome {
            VendorServiceOutcome::Failed(_) if retryable_failure => {
                self.vendor_outage.fetch_add(1, Ordering::Relaxed);
            }
            // A non-retryable failure (auth, parse) says nothing about
            // availability either way.
            VendorServiceOutcome::Failed(_) => {}
            _ => self.vendor_outage.store(0, Ordering::Relaxed),
        }
    }

    /// Step 1 of [`Self::fetch_vendor_package`] on its own: what the
    /// service's package reference says of the patch (its artifacts, each
    /// with its host-rewritten URL and sha512, and the platform gems its
    /// registry lists), with NO download. A backend that downloads the
    /// artifacts itself learns here which exist. Same grant, statuses,
    /// retry ladder and circuit breaker as the full fetch; a uuid the
    /// attached plan names is answered from its reference batch.
    pub(crate) async fn fetch_vendor_reference(
        &self,
        uuid: &str,
        free_only: bool,
        vendor_url: Option<&str>,
        patch_server_url: Option<&str>,
    ) -> VendorServiceOutcome<VendorReference> {
        if let Some(refused) = self.vendor_request_refused(uuid) {
            return VendorServiceOutcome::Failed(refused);
        }
        let (outcome, retryable_failure) = match self
            .request_vendor_package(uuid, free_only, vendor_url)
            .await
        {
            Ok(result) => (vendor_reference(&result, patch_server_url), false),
            Err((e, retryable)) => (VendorServiceOutcome::Failed(e), retryable),
        };
        self.note_vendor_outcome(&outcome, retryable_failure);
        outcome
    }

    /// [`Self::fetch_vendor_reference`] as an advisory question, one whose
    /// caller goes on as it was when it gets no answer: ONE attempt, bounded
    /// by [`ADVISORY_REFERENCE_TIMEOUT`], never retried, and outside the
    /// circuit breaker, which neither counts its failure nor is reset by
    /// its answer. So a service that is down costs such a caller one short
    /// attempt, and cannot make the run's real requests fail unasked. While
    /// the breaker is open the service is down for this run and nothing is
    /// asked. Always a request of its own: no plan answers it.
    pub(crate) async fn fetch_vendor_reference_once(
        &self,
        uuid: &str,
        free_only: bool,
        vendor_url: Option<&str>,
        patch_server_url: Option<&str>,
    ) -> VendorServiceOutcome<VendorReference> {
        if let Some(refused) = self.vendor_request_refused(uuid) {
            return VendorServiceOutcome::Failed(refused);
        }
        let uuids = [uuid.to_string()];
        let asked = tokio::time::timeout(
            ADVISORY_REFERENCE_TIMEOUT,
            self.request_vendor_references_once(&uuids, free_only, vendor_url),
        )
        .await;
        match asked {
            Ok(Ok(results)) => match results.get(uuid) {
                Some(result) => vendor_reference(result, patch_server_url),
                None => VendorServiceOutcome::Failed(ApiError::Other(format!(
                    "package response missing a result for {uuid}"
                ))),
            },
            Ok(Err((e, _))) => VendorServiceOutcome::Failed(e),
            Err(_) => VendorServiceOutcome::Failed(ApiError::Network(format!(
                "no answer within {}s",
                ADVISORY_REFERENCE_TIMEOUT.as_secs()
            ))),
        }
    }

    /// [`Self::fetch_vendor_reference`] for several patches in ONE request
    /// (per [`MAX_REFERENCE_BATCH`] uuids): the outcome of each of `uuids`,
    /// in their order. `Err` when no answer was had at all (a refused or
    /// failed request), which the circuit breaker counts once.
    pub(crate) async fn fetch_vendor_references(
        &self,
        uuids: &[String],
        free_only: bool,
        vendor_url: Option<&str>,
        patch_server_url: Option<&str>,
    ) -> Result<Vec<VendorServiceOutcome<VendorReference>>, ApiError> {
        if let Some(refused) = uuids
            .iter()
            .find_map(|uuid| self.vendor_request_refused(uuid))
        {
            return Err(refused);
        }
        let mut results = std::collections::HashMap::new();
        for chunk in uuids.chunks(MAX_REFERENCE_BATCH) {
            match self
                .request_vendor_references(chunk, free_only, vendor_url)
                .await
            {
                Ok(answered) => results.extend(answered),
                // As `note_vendor_outcome` counts one failed request.
                Err((e, retryable)) => {
                    if retryable {
                        self.vendor_outage.fetch_add(1, Ordering::Relaxed);
                    }
                    return Err(e);
                }
            }
        }
        self.vendor_outage.store(0, Ordering::Relaxed);
        Ok(uuids
            .iter()
            .map(|uuid| match results.get(uuid) {
                Some(result) => vendor_reference(result, patch_server_url),
                None => VendorServiceOutcome::Failed(ApiError::Other(format!(
                    "package response missing a result for {uuid}"
                ))),
            })
            .collect())
    }

    /// Attach a download plan: `uuids` are the packages the vendor loop is
    /// expected to download from the service, in loop order, with these
    /// request parameters. Until the guard drops, the loop's
    /// [`Self::fetch_vendor_package`] call for a planned uuid takes an
    /// outcome fetched ahead of it (at most `window` in flight, and at
    /// most `window` requests ahead of the loop) — see
    /// [`super::vendor_prefetch`] for why nothing observable changes, and
    /// what the plan may cost (it is exact: the CLI gates it with the
    /// backends' own pre-flights, [`crate::vendor::service_preflight`] and
    /// [`crate::vendor::npm_flavor::preflight_packages`], so it names only
    /// the downloads the loop will ask for). A uuid this method refuses
    /// without any I/O is dropped from the plan, so the prefetch never
    /// sends what the loop's own call would not. The plan replaces any plan
    /// already attached.
    pub fn prefetch_vendor_packages(
        &self,
        uuids: Vec<String>,
        free_only: bool,
        vendor_url: Option<&str>,
        patch_server_url: Option<&str>,
        window: usize,
    ) -> VendorPrefetchGuard {
        self.prefetch_vendor_downloads(
            uuids.into_iter().map(PlannedDownload::archive).collect(),
            free_only,
            vendor_url,
            patch_server_url,
            window,
            usize::MAX,
        )
    }

    /// [`Self::prefetch_vendor_packages`] with a planned secondary artifact
    /// per download (see [`PlannedDownload::secondary`]) and a bound on the
    /// fetched archive bytes waiting for the loop: while `byte_budget` bytes
    /// are held, only the download the loop is waiting on may start.
    pub fn prefetch_vendor_downloads(
        &self,
        downloads: Vec<PlannedDownload>,
        free_only: bool,
        vendor_url: Option<&str>,
        patch_server_url: Option<&str>,
        window: usize,
        byte_budget: usize,
    ) -> VendorPrefetchGuard {
        let planned: Vec<PlannedDownload> = downloads
            .into_iter()
            .filter(|d| is_uuid_shaped(&d.uuid))
            .collect();
        let plan = Arc::new(VendorPrefetch::new(
            planned,
            free_only,
            vendor_url,
            patch_server_url,
            window,
            byte_budget,
        ));
        if let Ok(mut slot) = self.vendor_prefetch.lock() {
            *slot = Some(Arc::clone(&plan));
        }
        VendorPrefetchGuard {
            slot: Arc::clone(&self.vendor_prefetch),
            plan,
        }
    }

    /// [`Self::fetch_vendor_package`] without the breaker: the outcome, and
    /// whether a `Failed` one was a retryable (availability) failure.
    pub(crate) async fn fetch_vendor_package_once(
        &self,
        uuid: &str,
        free_only: bool,
        vendor_url: Option<&str>,
        patch_server_url: Option<&str>,
    ) -> (VendorServiceOutcome, bool) {
        let done = |o: VendorServiceOutcome| (o, false);

        // ── Step 1: resolve the grant URL + integrity ──────────────────────
        let result = match self
            .request_vendor_package(uuid, free_only, vendor_url)
            .await
        {
            Ok(r) => r,
            Err((e, retryable)) => return (VendorServiceOutcome::Failed(e), retryable),
        };
        // Classify the build/grant status before attempting any download.
        if let Some(miss) = reference_miss(&result.status) {
            return done(miss);
        }

        // Select the native tarball artifact and its sha512 (the universal
        // integrity floor — every ecosystem's tarball carries it). The npm
        // yarn-berry-zip artifact is intentionally ignored here (v1).
        let Some(artifact) = result
            .artifacts
            .as_ref()
            .and_then(|arts| arts.iter().find(|a| a.kind == "tarball"))
        else {
            return done(VendorServiceOutcome::Unavailable(
                "no tarball artifact in response".into(),
            ));
        };
        let Some(sha512_raw) = artifact.integrity.sha512.as_deref() else {
            return done(VendorServiceOutcome::Unavailable(
                "tarball artifact has no sha512 integrity".into(),
            ));
        };
        let integrity_sri = normalize_sha512_sri(sha512_raw);
        // The artifact's own URL wins; fall back to the top-level `url`.
        let Some(download_url) = artifact.url.as_deref().or(result.url.as_deref()) else {
            return done(VendorServiceOutcome::Unavailable(
                "granted result has no download url".into(),
            ));
        };
        let download_url = match patch_server_url {
            Some(base) => match rewrite_url_host(download_url, base) {
                Ok(u) => u,
                Err(e) => return done(VendorServiceOutcome::Failed(e)),
            },
            None => download_url.to_string(),
        };
        // Reject unsupported distribution names before downloading.
        if result
            .purl
            .as_deref()
            .is_some_and(|purl| purl.starts_with("pkg:pypi/"))
            && wheel_filename_from_url(&download_url).is_none()
        {
            return done(VendorServiceOutcome::Unavailable(PYPI_NOT_A_WHEEL.into()));
        }

        let secondary_artifacts = served_secondary_artifacts(&result, patch_server_url);

        // ── Step 2: download the prebuilt archive ──────────────────────────
        let downloaded = self.download_vendor_archive(&download_url, None).await;
        match downloaded {
            Ok(ServeDownload::Bytes(bytes)) => {
                done(VendorServiceOutcome::Ready(FetchedVendorPackage {
                    yarn_berry10c0: result
                        .artifacts
                        .as_ref()
                        .and_then(|arts| arts.iter().find(|a| a.kind == "yarn-berry-zip"))
                        .and_then(|a| a.integrity.yarn_berry10c0.clone()),
                    tarball: bytes,
                    integrity_sri,
                    dirhash_h1: artifact.integrity.dirhash_h1.clone(),
                    source_url: download_url,
                    secondary_artifacts,
                    prestaged: Default::default(),
                }))
            }
            Ok(ServeDownload::NotFound) => done(VendorServiceOutcome::Unavailable(
                "serve returned 404/410".into(),
            )),
            Ok(ServeDownload::Pending) => done(VendorServiceOutcome::Pending),
            Err((e, retryable)) => (VendorServiceOutcome::Failed(e), retryable),
        }
    }

    /// Build the URL (and an `is_authenticated` flag) for the vendor
    /// package-reference POST of [`Self::request_vendor_package`].
    ///
    /// Follows the client's [`ApiRoute`], like [`Self::binary_url`]: the org
    /// API's `/v0/orgs/<slug>/patches/package` with the bearer, or the
    /// proxy's `/patch/package` without it. The base is the client's
    /// `api_url`; `vendor_url` (staging / local-dev) overrides it.
    fn vendor_package_url(&self, vendor_url: Option<&str>) -> (String, bool) {
        let base = match vendor_url {
            Some(v) => v.trim_end_matches('/'),
            None => self.api_url.as_str(),
        };
        match &self.route {
            ApiRoute::Org { slug } => (format!("{base}/v0/orgs/{slug}/patches/package"), true),
            ApiRoute::Proxy => (format!("{base}/patch/package"), false),
        }
    }

    /// The retry hint for a vendor-service answer with this `status`:
    /// `None` when the status isn't retried, else its `Retry-After` (either
    /// form, read on the client's [`RetryHooks`] clock), if any.
    fn vendor_retry_hint(
        &self,
        status: StatusCode,
        headers: &HeaderMap,
    ) -> Option<Option<Duration>> {
        let hooks = &self.api_retry.hooks;
        vendor_status_retryable(status).then(|| parse_retry_after(headers, (hooks.now_unix_secs)()))
    }

    /// Pause before retry number `retry` of the request `key` (see
    /// [`VendorRetryPolicy`]), on the client's [`RetryHooks`] jitter seed
    /// and sleep.
    async fn vendor_backoff(&self, key: &str, retry: u32, retry_after: Option<Duration>) {
        let hooks = &self.api_retry.hooks;
        let jitter = retry_jitter(hooks.jitter_seed, key, retry);
        let delay = self.vendor_retry.delay(retry, retry_after, jitter);
        debug_log(&format!("vendor service retry {retry} in {delay:?}"));
        (hooks.sleep)(delay).await;
    }

    /// Step 1 of [`Self::fetch_vendor_package`], retried per the client's
    /// [`VendorRetryPolicy`]. `Err` carries whether the final failure was a
    /// retryable (availability) one. A uuid the attached plan names is
    /// answered from the plan's one reference batch (see
    /// [`VendorPrefetch::reference`]).
    async fn request_vendor_package(
        &self,
        uuid: &str,
        free_only: bool,
        vendor_url: Option<&str>,
    ) -> Result<PackageVendorResult, (ApiError, bool)> {
        let plan = self
            .vendor_prefetch
            .lock()
            .ok()
            .and_then(|slot| slot.clone());
        if let Some(plan) = plan {
            if let Some(result) = plan.reference(self, uuid, free_only, vendor_url).await {
                return result;
            }
        }
        let mut results = self
            .request_vendor_references(&[uuid.to_string()], free_only, vendor_url)
            .await?;
        results.remove(uuid).ok_or_else(|| {
            (
                ApiError::Other(format!("package response missing a result for {uuid}")),
                false,
            )
        })
    }

    /// One package-reference request for `uuids` (at most
    /// [`MAX_REFERENCE_BATCH`]), retried per the client's
    /// [`VendorRetryPolicy`]: the per-uuid results. `Err` carries whether
    /// the final failure was a retryable (availability) one.
    pub(crate) async fn request_vendor_references(
        &self,
        uuids: &[String],
        free_only: bool,
        vendor_url: Option<&str>,
    ) -> Result<std::collections::HashMap<String, PackageVendorResult>, (ApiError, bool)> {
        self.retry_vendor(
            VENDOR_REFERENCES_KEY,
            "vendor package request",
            None,
            || self.request_vendor_references_once(uuids, free_only, vendor_url),
        )
        .await
    }

    /// One package-reference POST: the requested UUIDs' results.
    async fn request_vendor_references_once(
        &self,
        uuids: &[String],
        free_only: bool,
        vendor_url: Option<&str>,
    ) -> Result<std::collections::HashMap<String, PackageVendorResult>, VendorAttemptError> {
        // A vendored lock takes the gem from a path: it has no registry
        // snapshot to present.
        let body = PackageVendorRequest::new(uuids, free_only, GemSnapshotKeys::new());
        let (url, use_auth) = self.vendor_package_url(vendor_url);
        debug_log(&format!("POST {url}"));

        // The whole round trip (connect, response, JSON body) is bounded per
        // attempt, so attempts × timeout + backoff bounds the step.
        let timeout = self.vendor_retry.attempt_timeout;
        let resp = if use_auth {
            self.client
                .post(&url)
                .header(header::CONTENT_TYPE, "application/json")
                .json(&body)
                .timeout(timeout)
                .send()
                .await
        } else {
            // Plain (no-auth) client: never leak the bearer to the proxy.
            self.plain
                .post(&url)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json")
                .json(&body)
                .timeout(timeout)
                .send()
                .await
        };

        let resp = resp.map_err(|e| {
            (
                ApiError::Network(format!("Network error: {}", network_error_detail(&e))),
                Some(None),
            )
        })?;
        let status = resp.status();
        if status == StatusCode::OK {
            let parsed = resp.json::<PackageVendorResponse>().await.map_err(|e| {
                // A body cut off (or timed out) mid-transfer is transport,
                // not a malformed answer.
                let hint = (e.is_timeout() || e.is_body()).then_some(None);
                (json_response_error(e, "package response"), hint)
            })?;
            return Ok(parsed.results);
        }
        // 429 classifies as RateLimited but is still retried (the hint);
        // 401/403 carry no hint.
        let hint = self.vendor_retry_hint(status, resp.headers());
        if let Some(err) = self.auth_error(status, !use_auth) {
            return Err((err, hint));
        }
        let text = resp.text().await.unwrap_or_default();
        Err((
            ApiError::Other(status_error(
                "package request failed with status",
                status,
                &text,
            )),
            hint,
        ))
    }

    /// Run `once` until it succeeds, fails without a retry hint, or spends
    /// the client's [`VendorRetryPolicy`] attempts, pausing before each
    /// retry. `deferred` is a first attempt made elsewhere (see
    /// [`Self::download_artifact_resuming`]), so a split download still
    /// costs the policy's `attempts` requests, not one budget per split.
    /// `Err` carries whether the final failure was a retryable
    /// (availability) one.
    async fn retry_vendor<T, F, Fut>(
        &self,
        key: &str,
        what: &str,
        deferred: Option<DeferredAttempt>,
        mut once: F,
    ) -> Result<T, (ApiError, bool)>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, VendorAttemptError>>,
    {
        let attempts = self.vendor_retry.attempts.max(1);
        let mut attempt = 1;
        let mut failed = deferred.map(|d| (d.error, d.retry_after));
        loop {
            if let Some((e, retry_after)) = failed.take() {
                debug_log(&format!("{what} attempt {attempt} failed: {e}"));
                self.vendor_backoff(key, attempt, retry_after).await;
                attempt += 1;
            }
            match once().await {
                Err((e, Some(retry_after))) if attempt < attempts => {
                    failed = Some((e, retry_after))
                }
                Ok(v) => return Ok(v),
                Err((e, hint)) => return Err((e, hint.is_some())),
            }
        }
    }

    /// Step 2 of [`Self::fetch_vendor_package`] (and the secondary artifact
    /// downloads), retried per the client's [`VendorRetryPolicy`].
    async fn download_vendor_archive(
        &self,
        url: &str,
        deferred: Option<DeferredAttempt>,
    ) -> Result<ServeDownload, (ApiError, bool)> {
        self.retry_vendor(url, "vendor package download", deferred, || {
            self.serve_get_once(url, MAX_VENDOR_PACKAGE_BYTES, "vendor package")
        })
        .await
    }

    /// A checker for a patch-server mirror (`--patch-mirror-url`): one HTTP
    /// client for all of a run's checks ([`MirrorProber::probe`]).
    /// `authorization`, when given, is the operator's own `Authorization`
    /// header value for the mirror (`SOCKET_PATCH_MIRROR_AUTHORIZATION`)
    /// and goes to no other host. `Err` carries why no check can be made.
    pub fn mirror_prober(&self, authorization: Option<&str>) -> Result<MirrorProber, String> {
        let authorization = match authorization.map(str::trim).filter(|v| !v.is_empty()) {
            Some(value) => {
                let mut value = header::HeaderValue::from_str(value).map_err(|_| {
                    "SOCKET_PATCH_MIRROR_AUTHORIZATION is not a valid header value".to_string()
                })?;
                value.set_sensitive(true);
                Some(value)
            }
            None => None,
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static(USER_AGENT_VALUE),
        );
        let client = crate::utils::http::client_builder()
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .build()
            .map_err(|_| "the HTTP client could not be built".to_string())?;
        Ok(MirrorProber {
            client,
            authorization,
            attempt_timeout: self.vendor_retry.attempt_timeout,
        })
    }

    /// One GET of a grant-tokenized serve URL, its body capped at
    /// `max_bytes`; `noun` names the download in errors. The grant token in
    /// the path is the authorization, so this uses a plain (no-auth) client.
    async fn serve_get_once(
        &self,
        url: &str,
        max_bytes: u64,
        noun: &str,
    ) -> Result<ServeDownload, VendorAttemptError> {
        self.serve_get_once_with(true, url, max_bytes, noun).await
    }

    /// [`Self::serve_get_once`] with the plain client (`follow_redirects`)
    /// or its twin that follows no redirect. Only for that twin is a
    /// redirect an answer of its own: a terminal miss, like a 404. The
    /// client that follows redirects answers as it always did.
    async fn serve_get_once_with(
        &self,
        follow_redirects: bool,
        url: &str,
        max_bytes: u64,
        noun: &str,
    ) -> Result<ServeDownload, VendorAttemptError> {
        let client = match follow_redirects {
            true => &self.plain,
            false => &self.plain_no_redirect,
        };
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err((
                ApiError::Other(format!(
                    "refusing non-http(s) artifact URL `{}`",
                    redact_url(url)
                )),
                None,
            ));
        }
        debug_log(&format!("GET {noun} {url}"));
        // Connect + response headers are bounded per attempt; the body read
        // below gets its own (larger) bound — archives can be big.
        let sent = tokio::time::timeout(
            self.vendor_retry.attempt_timeout,
            client
                .get(url)
                .header(header::ACCEPT, "application/octet-stream")
                .send(),
        )
        .await;
        let resp = match sent {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                return Err((
                    ApiError::Network(format!(
                        "Network error fetching {noun}: {}",
                        network_error_detail(&e)
                    )),
                    Some(None),
                ))
            }
            Err(_) => {
                return Err((
                    ApiError::Network(format!(
                        "Network error fetching {noun}: no response within {:?}",
                        self.vendor_retry.attempt_timeout
                    )),
                    Some(None),
                ))
            }
        };
        use crate::utils::http::{read_capped_typed, ReadCappedError};
        let status = resp.status();
        match status {
            StatusCode::OK => {}
            // 404 (build_failed / not stored) and 410 (withdrawn) are terminal
            // misses; the caller decides build-fallback vs hard-fail.
            StatusCode::NOT_FOUND | StatusCode::GONE => return Ok(ServeDownload::NotFound),
            // The gem's registry answered a redirect to the client that
            // follows none: the gem is not served here.
            status if !follow_redirects && status.is_redirection() => {
                return Ok(ServeDownload::NotFound)
            }
            // 408 = the archive is still building (Retry-After) — the
            // caller's pending policy, never retried here.
            StatusCode::REQUEST_TIMEOUT => return Ok(ServeDownload::Pending),
            _ => {
                let hint = self.vendor_retry_hint(status, resp.headers());
                if let Some(err) = self.auth_error(status, true) {
                    return Err((err, hint));
                }
                // An error body is only shown, so a small cap and the body
                // timeout bound it; a longer or stalled one is dropped.
                let text = tokio::time::timeout(
                    self.vendor_retry.body_timeout,
                    read_capped_typed(resp, max_bytes.min(64 * 1024), noun),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
                let head = format!("{noun} download failed with status");
                return Err((ApiError::Other(status_error(&head, status, &text)), hint));
            }
        }
        let body = tokio::time::timeout(
            self.vendor_retry.body_timeout,
            read_capped_typed(resp, max_bytes, noun),
        )
        .await
        .unwrap_or_else(|_| {
            Err(ReadCappedError::Truncated(format!(
                "{noun} body not received within {:?}",
                self.vendor_retry.body_timeout
            )))
        });
        match body {
            Ok(bytes) => Ok(ServeDownload::Bytes(bytes)),
            // A body cut off mid-transfer is a transport failure (retryable);
            // a size-cap breach is not (the same bytes would breach it again).
            Err(ReadCappedError::Truncated(e)) => Err((ApiError::Network(e), Some(None))),
            Err(ReadCappedError::CapExceeded(_)) => Err((
                ApiError::Other(format!("{noun} exceeds the {max_bytes}-byte limit")),
                None,
            )),
        }
    }

    /// Download a secondary artifact (e.g. the gem stub gemspec) from its
    /// grant-tokenized serve URL. Same plain-client + cap discipline as the
    /// tarball download; the caller verifies the bytes against the artifact's
    /// integrity. A 404/410/408 surfaces as an error (a secondary the
    /// reference promised should be present).
    pub(crate) async fn download_artifact(&self, url: &str) -> Result<Vec<u8>, ApiError> {
        artifact_download_result(self.download_vendor_archive(url, None).await, url)
    }

    /// [`Self::download_artifact`] for a gem file a patch registry lists
    /// as upstream's own (`<index>/gems/<file>`), which a vendored copy
    /// takes from the patch service and from nowhere else: no redirect is
    /// followed, and one the registry answers is the gem not being served
    /// ("artifact not found").
    pub(crate) async fn download_registry_gem(&self, url: &str) -> Result<Vec<u8>, ApiError> {
        let outcome = self
            .retry_vendor(url, "vendor package download", None, || {
                self.serve_get_once_with(false, url, MAX_VENDOR_PACKAGE_BYTES, "vendor package")
            })
            .await;
        artifact_download_result(outcome, url)
    }

    /// The first attempt of [`Self::download_artifact`] alone: `Ok` with
    /// exactly the result `download_artifact` would return when that attempt
    /// settles it (success, or a failure it would not retry), `Err` with the
    /// budget the attempt left unspent when it would retry. That `Err` goes
    /// to [`Self::download_artifact_resuming`], which spends the REST of the
    /// budget — so however a caller splits the two, the host sees the single
    /// request sequence `download_artifact` would have made.
    pub(crate) async fn download_artifact_first_attempt(
        &self,
        url: &str,
    ) -> Result<Result<Vec<u8>, ApiError>, DeferredAttempt> {
        match self
            .serve_get_once(url, MAX_VENDOR_PACKAGE_BYTES, "vendor package")
            .await
        {
            Err((error, Some(retry_after))) if self.vendor_retry.attempts.max(1) > 1 => {
                Err(DeferredAttempt { error, retry_after })
            }
            outcome => Ok(artifact_download_result(
                outcome.map_err(|(e, hint)| (e, hint.is_some())),
                url,
            )),
        }
    }

    /// [`Self::download_artifact`] resumed from the attempt
    /// [`Self::download_artifact_first_attempt`] deferred: that attempt's
    /// failure is reported and its `Retry-After` waited out exactly where
    /// the retry loop would have, then the remaining attempts run.
    pub(crate) async fn download_artifact_resuming(
        &self,
        url: &str,
        deferred: DeferredAttempt,
    ) -> Result<Vec<u8>, ApiError> {
        artifact_download_result(self.download_vendor_archive(url, Some(deferred)).await, url)
    }
}

/// What a patch-server mirror answered for one mirrored artifact URL
/// ([`MirrorProber::probe`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirrorProbe {
    /// It serves the artifact.
    Serves,
    /// It asked for credentials the run does not have (the HTTP status):
    /// whether it serves the artifact is unknown.
    NeedsCredentials(u16),
    /// It redirected the request (the HTTP status), which the check does
    /// not follow: whether it serves the artifact is unknown.
    Redirected(u16),
    /// It answered, and does not serve the artifact; the reason carries no
    /// URL.
    Refused(String),
    /// It could not be reached, or did not answer in time; the reason
    /// carries no URL. Another request would wait as long for the same.
    Unreachable(String),
}

/// Checks a patch-server mirror, one `HEAD` per mirrored artifact URL
/// ([`ApiClient::mirror_prober`]).
pub struct MirrorProber {
    client: reqwest::Client,
    authorization: Option<header::HeaderValue>,
    attempt_timeout: Duration,
}

impl MirrorProber {
    /// Ask the mirror whether it serves `url`, a mirrored artifact URL,
    /// with one `HEAD`. The request carries no Socket credential.
    ///
    /// Redirects are not followed: the mirrored URL holds the grant token,
    /// which a followed redirect would hand to the next host as a
    /// `Referer`, and a gateway that redirects to a login page answering
    /// 200 would otherwise read as a mirror that serves the patch. No
    /// retry: this is a check before anything is written, and a mirror
    /// that cannot answer one request is not one to pin installs to.
    pub async fn probe(&self, url: &str) -> MirrorProbe {
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return MirrorProbe::Refused("it is not an http(s) URL".to_string());
        }
        debug_log(&format!("HEAD patch mirror {}", redact_url(url)));
        let mut request = self.client.head(url);
        if let Some(value) = &self.authorization {
            request = request.header(header::AUTHORIZATION, value.clone());
        }
        match tokio::time::timeout(self.attempt_timeout, request.send()).await {
            Ok(Ok(resp)) => match resp.status() {
                status if status.is_success() => MirrorProbe::Serves,
                StatusCode::UNAUTHORIZED
                | StatusCode::FORBIDDEN
                | StatusCode::PROXY_AUTHENTICATION_REQUIRED => {
                    MirrorProbe::NeedsCredentials(resp.status().as_u16())
                }
                status if status.is_redirection() => MirrorProbe::Redirected(status.as_u16()),
                status => MirrorProbe::Refused(format!("it answered HTTP {}", status.as_u16())),
            },
            Ok(Err(e)) => MirrorProbe::Unreachable(format!(
                "the request failed ({})",
                network_error_detail(&e)
            )),
            Err(_) => MirrorProbe::Unreachable(format!(
                "it did not answer within {:?}",
                self.attempt_timeout
            )),
        }
    }
}

/// The unspent remainder of a retry budget: a first attempt that failed
/// retryably and was set aside, carrying the failure its retry still owes a
/// debug line and the `Retry-After` it still owes a pause. Only
/// [`ApiClient::download_artifact_first_attempt`] makes one (and only when
/// the policy has an attempt left to give), and only
/// [`ApiClient::download_artifact_resuming`] spends it.
#[derive(Debug)]
pub(crate) struct DeferredAttempt {
    error: ApiError,
    retry_after: Option<Duration>,
}

// ── Free functions ────────────────────────────────────────────────────

/// [`ApiClient::download_artifact`]'s mapping of a serve outcome.
fn artifact_download_result(
    outcome: Result<ServeDownload, (ApiError, bool)>,
    url: &str,
) -> Result<Vec<u8>, ApiError> {
    match outcome {
        Ok(ServeDownload::Bytes(bytes)) => Ok(bytes),
        Ok(ServeDownload::NotFound) => Err(ApiError::Other(format!(
            "artifact not found: {}",
            redact_url(url)
        ))),
        Ok(ServeDownload::Pending) => Err(ApiError::Other(format!(
            "artifact still building: {}",
            redact_url(url)
        ))),
        Err((e, _)) => Err(e),
    }
}

/// Cap on a single prebuilt-archive download (defensive bound against a
/// runaway / hostile serve response). Generous enough for any real package.
pub(crate) const MAX_VENDOR_PACKAGE_BYTES: u64 = 256 * 1024 * 1024;

/// A prebuilt vendored archive downloaded from the patch.socket.dev service,
/// together with the service-reported integrity. The bytes are **unverified**
/// here — callers must verify against `integrity_sri` (and, for golang, the
/// `h1:` dirhash) before writing/extracting.
#[derive(Debug, Clone)]
pub(crate) struct FetchedVendorPackage {
    pub yarn_berry10c0: Option<String>,
    pub tarball: Vec<u8>,
    /// Normalized Subresource-Integrity string, always `sha512-<b64>`.
    pub integrity_sri: String,
    /// golang module-zip dirhash (`h1:<b64>`), when present.
    pub dirhash_h1: Option<String>,
    /// The (possibly host-rewritten) URL the bytes were fetched from.
    pub source_url: String,
    /// The OTHER served artifacts (e.g. the gem path-source stub gemspec),
    /// each with a host-rewritten URL + normalized sha512, for a backend to
    /// download + verify lazily via [`ApiClient::download_artifact`].
    pub secondary_artifacts: Vec<SecondaryArtifact>,
    /// What the vendor prefetch plan already did with these bytes ahead of
    /// the backend (see [`crate::vendor::prestage`]).
    pub prestaged: crate::vendor::prestage::Prestaged,
}

/// A served artifact reference (e.g. `gem-stub-gemspec`): its kind, final
/// download URL, and sha512 SRI. Bytes are fetched + verified on demand.
#[derive(Debug, Clone)]
pub(crate) struct SecondaryArtifact {
    pub kind: String,
    pub url: String,
    /// Normalized `sha512-<b64>` of the artifact bytes.
    pub integrity_sri: String,
    /// The download a vendor prefetch plan already made for it, taken by
    /// the backend's own call in its place (see [`PlannedDownload`]).
    pub prefetched: Option<PrefetchedSecondary>,
}

/// One download in a vendor prefetch plan (see
/// [`ApiClient::prefetch_vendor_downloads`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedDownload {
    /// The patch uuid the vendor loop will ask the service for.
    pub uuid: String,
    /// The kind of served secondary artifact (e.g. `gem-stub-gemspec`) the
    /// loop's backend downloads right after the verified archive. The plan
    /// fetches it along with the archive — only when the archive is ready,
    /// passes its integrity checks and the service served that kind, the
    /// backend's own conditions — and the backend takes it in its place.
    pub secondary: Option<String>,
    /// What to do with the archive once it has landed and passed its
    /// integrity checks, ahead of the backend: extract it next to the
    /// backend's stage, or run its afterHash check (see
    /// [`crate::vendor::prestage`]). Built by the backends' plan gates.
    pub stage: Option<crate::vendor::prestage::PrestageRecipe>,
}

impl PlannedDownload {
    /// A plain archive download: no secondary artifact, nothing staged.
    pub fn archive(uuid: String) -> Self {
        Self {
            uuid,
            secondary: None,
            stage: None,
        }
    }
}

/// A secondary artifact's download made ahead of the backend's call, with
/// its debug lines held back until that call takes it. Shared, so the
/// artifact reference stays `Clone`; taken at most once.
#[derive(Clone)]
pub(crate) struct PrefetchedSecondary(Arc<std::sync::Mutex<Option<HeldDownload>>>);

/// A download's bytes (or failure), debug lines held back.
pub(crate) type HeldDownload = HeldBack<Result<Vec<u8>, ApiError>>;

impl PrefetchedSecondary {
    pub(crate) fn new(downloaded: HeldDownload) -> Self {
        Self(Arc::new(std::sync::Mutex::new(Some(downloaded))))
    }

    /// The download, once; `None` after it was taken.
    pub(crate) fn take(&self) -> Option<HeldDownload> {
        self.0.lock().ok().and_then(|mut slot| slot.take())
    }
}

impl std::fmt::Debug for PrefetchedSecondary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrefetchedSecondary")
    }
}

/// What a granted package reference says of its patch, with nothing
/// downloaded ([`ApiClient::fetch_vendor_reference`]).
#[derive(Debug)]
pub(crate) struct VendorReference {
    /// The archive (`kind: "tarball"`), when the reference gives it a url
    /// and a sha512.
    pub archive: Option<SecondaryArtifact>,
    /// The other served artifacts (see [`served_secondary_artifacts`]).
    pub secondary: Vec<SecondaryArtifact>,
    /// gem: the platform gems of the gem's version as the patch's registry
    /// serves them (`registryOverride.identifiers.gemBuilds`); `None` when
    /// the reference carries no list.
    pub gem_builds: Option<Vec<crate::patch::redirect::GemPlatformChecksum>>,
    /// gem: the index URL of that registry (`registryOverride.indexUrl`,
    /// its host rewritten like every artifact URL): where the registry
    /// serves the gem file of each platform it lists, `gems/<file>`.
    pub gem_index_url: Option<String>,
}

/// Outcome of [`ApiClient::fetch_vendor_package`], and, with the
/// [`VendorReference`] in place of the archive, of
/// [`ApiClient::fetch_vendor_reference`].
///
/// The vendor backends map these onto the `auto`/`service`/`build` policy:
/// `Ready` → use the service archive; `Pending`/`Unavailable`/`Failed` → fall
/// back to a local build under `auto`, or hard-fail under `service`.
#[derive(Debug)]
pub(crate) enum VendorServiceOutcome<T = FetchedVendorPackage> {
    /// Archive downloaded; integrity carried for the caller to verify.
    Ready(T),
    /// The archive is still building (`pending_build` status or serve 408) —
    /// retryable.
    Pending,
    /// A terminal miss for this input (not built, withdrawn, not found, or no
    /// usable artifact). `String` is a short reason for logging.
    Unavailable(String),
    /// A request/transport/auth failure (401/403 grant, 5xx, network, malformed).
    Failed(ApiError),
}

/// What a package reference's build/grant `status` settles on its own,
/// before any download: `None` for a granted one.
fn reference_miss<T>(status: &str) -> Option<VendorServiceOutcome<T>> {
    match status {
        "granted" | "reused" => None,
        "pending_build" => Some(VendorServiceOutcome::Pending),
        "build_failed" | "withdrawn" | "not_found" => {
            Some(VendorServiceOutcome::Unavailable(status.to_string()))
        }
        "forbidden" => Some(VendorServiceOutcome::Failed(ApiError::Forbidden(
            "Forbidden: not entitled to this patch (paid tier or no org access).".into(),
        ))),
        other => Some(VendorServiceOutcome::Unavailable(format!(
            "unknown status `{other}`"
        ))),
    }
}

/// What `result` settles for [`ApiClient::fetch_vendor_reference`]: the
/// miss its status names, else its [`VendorReference`].
fn vendor_reference(
    result: &PackageVendorResult,
    patch_server_url: Option<&str>,
) -> VendorServiceOutcome<VendorReference> {
    if let Some(miss) = reference_miss(&result.status) {
        return miss;
    }
    let registry = result.registry_override.as_ref();
    let gem_builds = registry.and_then(|registry| registry.identifiers.gem_builds.clone());
    let gem_index_url = registry
        .filter(|registry| registry.kind == "rubygems-compact-index")
        .and_then(|registry| match patch_server_url {
            Some(base) => rewrite_url_host(&registry.index_url, base).ok(),
            None => Some(registry.index_url.clone()),
        });
    VendorServiceOutcome::Ready(VendorReference {
        archive: served_artifacts(result, patch_server_url, true).pop(),
        secondary: served_secondary_artifacts(result, patch_server_url),
        gem_builds,
        gem_index_url,
    })
}

/// The served artifacts of a granted reference OTHER than the archive (the
/// gem path-source stub gemspec, …) — their host-rewritten URL + normalized
/// sha512 — so a backend that needs one can download + verify it lazily.
/// Each is skipped unless it carries both a url and a sha512.
fn served_secondary_artifacts(
    result: &PackageVendorResult,
    patch_server_url: Option<&str>,
) -> Vec<SecondaryArtifact> {
    served_artifacts(result, patch_server_url, false)
}

/// The served artifacts of a granted reference that carry a url and a
/// sha512, the url host-rewritten: the archive alone (`archive`; its own
/// url, else the reference's top-level one), or every other artifact.
fn served_artifacts(
    result: &PackageVendorResult,
    patch_server_url: Option<&str>,
    archive: bool,
) -> Vec<SecondaryArtifact> {
    let mut served: Vec<SecondaryArtifact> = Vec::new();
    for a in result.artifacts.iter().flatten() {
        if (a.kind == "tarball") != archive {
            continue;
        }
        let url = a
            .url
            .as_deref()
            .or(result.url.as_deref().filter(|_| archive));
        let (Some(url), Some(sha512)) = (url, a.integrity.sha512.as_deref()) else {
            continue;
        };
        let url = match patch_server_url {
            Some(base) => match rewrite_url_host(url, base) {
                Ok(u) => u,
                Err(_) => continue,
            },
            None => url.to_string(),
        };
        served.push(SecondaryArtifact {
            kind: a.kind.clone(),
            url,
            integrity_sri: normalize_sha512_sri(sha512),
            prefetched: None,
        });
        if archive {
            break;
        }
    }
    served
}

/// A serve GET's answer short of a failure.
enum ServeDownload {
    Bytes(Vec<u8>),
    /// 404 / 410 — terminal miss.
    NotFound,
    /// 408 — still building, retryable.
    Pending,
}

/// Build the authenticated `reqwest::Client` ([`ApiClient`]'s `client`
/// field): User-Agent, `Accept: application/json` and, given a token, the
/// Socket bearer, bounded by `timeouts`.
fn api_client(api_token: Option<&str>, timeouts: &ApiTimeouts) -> reqwest::Client {
    let mut default_headers = HeaderMap::new();
    default_headers.insert(
        header::USER_AGENT,
        HeaderValue::from_static(USER_AGENT_VALUE),
    );
    default_headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));

    if let Some(token) = api_token {
        if let Ok(hv) = HeaderValue::from_str(&format!("Bearer {}", token)) {
            default_headers.insert(header::AUTHORIZATION, hv);
        }
    }

    timeouts
        .apply(crate::utils::http::client_builder().default_headers(default_headers))
        .build()
        .expect("failed to build reqwest client")
}

/// Build a plain `reqwest::Client` carrying only the User-Agent — no
/// Authorization. Built once per [`ApiClient`] (its `plain` field) for the
/// public-proxy POST and the grant-tokenized serve GETs, where sending the
/// Socket bearer would leak it to a third party. Bounded by `timeouts`,
/// like the authenticated client.
///
/// A serve URL holds its grant token in the path, and a serve route can
/// answer with a redirect to another host, which the client follows. No
/// `Referer` is set on the way: it would hand that URL to the next host.
fn plain_client(timeouts: &ApiTimeouts, follow_redirects: bool) -> reqwest::Client {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::USER_AGENT,
        HeaderValue::from_static(USER_AGENT_VALUE),
    );
    let builder = crate::utils::http::client_builder()
        .default_headers(headers)
        .referer(false);
    let builder = match follow_redirects {
        true => builder,
        false => builder.redirect(reqwest::redirect::Policy::none()),
    };
    timeouts
        .apply(builder)
        .build()
        .expect("failed to build plain reqwest client")
}

// The capped body reader lives in `utils/http.rs` (`read_capped`) so the
// self-update downloader shares the identical cap semantics.

/// Normalize a service-reported sha512 into SRI form (`sha512-<b64>`).
///
/// The service persists npm SRI form, but tolerate a bare base64 digest by
/// prefixing it — `verify_sri` (the consumer) expects the `sha512-` prefix.
fn normalize_sha512_sri(value: &str) -> String {
    let v = value.trim();
    if v.starts_with("sha512-") {
        v.to_string()
    } else {
        format!("sha512-{v}")
    }
}

/// Rewrite the scheme + host (+ port) of `original` to those of `new_base`,
/// preserving `original`'s path and query. Used to redirect a server-returned
/// serve URL at a local-dev / test host (`--patch-server-url`).
fn rewrite_url_host(original: &str, new_base: &str) -> Result<String, ApiError> {
    let orig = reqwest::Url::parse(original)
        .map_err(|e| ApiError::Other(format!("malformed serve URL `{original}`: {e}")))?;
    let mut base = reqwest::Url::parse(new_base)
        .map_err(|e| ApiError::Other(format!("malformed --patch-server-url `{new_base}`: {e}")))?;
    base.set_path(orig.path());
    base.set_query(orig.query());
    Ok(base.to_string())
}

/// Explicit overrides for environment-based API client construction.
///
/// Each `Some(value)` wins over the corresponding env var; `None` falls
/// back to env-var lookup.
#[derive(Debug, Clone, Default)]
pub struct ApiClientEnvOverrides {
    pub api_url: Option<String>,
    pub api_token: Option<String>,
    pub org_slug: Option<String>,
    pub proxy_url: Option<String>,
}

/// Get an API client configured from environment variables (and, below
/// them, the socket-cli config file — see
/// [`crate::utils::socket_cli_config`]).
///
/// If no API token is found (env, then socket-cli config), the client will
/// use the public patch API proxy which provides free access to free-tier
/// patches without authentication.
///
/// When a token is set but no org slug is provided (argument,
/// `SOCKET_ORG_SLUG` env var, or socket-cli config `defaultOrg`), the
/// function resolves the org slug by querying `GET /v0/organizations`. If
/// that fails, the client is an anonymous public-proxy client (free patches
/// only) and a warning says to pass `--org` / set `SOCKET_ORG_SLUG`.
///
/// This is the run's one org resolution: the returned client's
/// [`ApiRoute`] is fixed, and every API call and telemetry event in the run
/// reads it. Build one client per run and pass it down.
///
/// # Environment variables
///
/// | Variable | Purpose |
/// |---|---|
/// | `SOCKET_API_URL` | Override the API URL (default `https://api.socket.dev`; socket-cli config `apiBaseUrl` sits between) |
/// | `SOCKET_API_TOKEN` | API token for authenticated access (socket-cli config `apiToken` is the fallback) |
/// | `SOCKET_PROXY_URL` | Override the public proxy URL (default `https://patches-api.socket.dev`) |
/// | `SOCKET_ORG_SLUG` | Organization slug (socket-cli config `defaultOrg` is the fallback) |
/// | `SOCKET_NO_API_TOKEN` | Truthy: ignore ambient tokens (env + config); only an explicit override authenticates |
/// | `SOCKET_NO_CONFIG` | Truthy: disable the socket-cli config fallback layer entirely |
///
/// Returns `(client, use_public_proxy)`; `use_public_proxy` is
/// `client.uses_public_proxy()`.
pub async fn get_api_client_from_env(org_slug: Option<&str>) -> (ApiClient, bool) {
    get_api_client_with_overrides(ApiClientEnvOverrides {
        org_slug: org_slug.map(String::from),
        ..ApiClientEnvOverrides::default()
    })
    .await
}

/// The credential half of the client's fallback chain, on its own: the
/// `(api_token, org_slug)` a run authenticates and attributes telemetry
/// with. Per key: explicit override (CLI flag) → env var (`SOCKET_API_TOKEN`
/// / `SOCKET_ORG_SLUG`) → socket-cli config file (`socket login`'s
/// `apiToken` / `defaultOrg`). Empty strings mean "unset" at every layer.
/// `SOCKET_NO_API_TOKEN` vetoes the *ambient* token sources (env + config)
/// so unauthenticated behavior can be forced without unsetting anything; an
/// explicit override still wins. Each config hit is echoed in `--debug`.
///
/// Shared by [`get_api_client_with_overrides`] and by the purely local
/// commands (`list`) that report telemetry without building a client — the
/// two must resolve identically, or a `socket login`-only caller's events
/// land on the public proxy instead of their org.
pub fn resolve_ambient_credentials(
    api_token: Option<String>,
    org_slug: Option<String>,
) -> (Option<String>, Option<String>) {
    let (api_token, _, org_slug) = resolve_credentials_with_origin(api_token, org_slug);
    (api_token, org_slug)
}

/// [`resolve_ambient_credentials`], also reporting which layer the token
/// came from, for messages that must say which token is wrong. (The CLI's
/// `--api-token` flag is also filled from SOCKET_API_TOKEN by clap, so an
/// override equal to that env var is reported as the env var.)
fn resolve_credentials_with_origin(
    api_token: Option<String>,
    org_slug: Option<String>,
) -> (Option<String>, TokenSource, Option<String>) {
    let env_value = std::env::var("SOCKET_API_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    let (api_token, origin) = match api_token.filter(|t| !t.is_empty()) {
        Some(t) => {
            let origin = if env_value.as_deref() == Some(t.as_str()) {
                TokenSource::Env
            } else {
                TokenSource::Flag
            };
            (Some(t), origin)
        }
        None if socket_cli_config::no_api_token_veto() => {
            debug_log("api token: suppressed by SOCKET_NO_API_TOKEN");
            (None, TokenSource::Env)
        }
        None => match env_value {
            Some(t) => (Some(t), TokenSource::Env),
            None => {
                let t = socket_cli_config::load()
                    .and_then(|c| c.api_token.clone())
                    .inspect(|_| {
                        debug_log("api token: from socket-cli config (`socket login`)");
                    });
                (t, TokenSource::Config)
            }
        },
    };
    let org_slug = org_slug
        .filter(|s| !s.is_empty())
        // Treat an empty slug as "not provided" (mirroring the api_token
        // handling above). Otherwise `SOCKET_ORG_SLUG=""` would be taken as
        // an explicit slug, skip auto-resolution, and build broken
        // `/v0/orgs//patches/...` URLs with an empty slug segment.
        .or_else(|| {
            std::env::var("SOCKET_ORG_SLUG")
                .ok()
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            socket_cli_config::load()
                .and_then(|c| c.default_org.clone())
                .inspect(|slug| {
                    debug_log(&format!("org slug: `{slug}` from socket-cli config"));
                })
        });
    (api_token, origin, org_slug)
}

/// Like [`get_api_client_from_env`] but with explicit overrides for every
/// env-driven knob. Each `Some(value)` in `overrides` wins over the
/// corresponding env var. Used by CLI commands that expose `--api-url`,
/// `--api-token`, `--org`, `--proxy-url` flags via [`crate::utils`] in the
/// CLI crate.
///
/// Resolves the run's [`ApiRoute`] exactly once:
///
/// | Token | Org slug | Result |
/// |---|---|---|
/// | none | any | [`ApiRoute::Proxy`] |
/// | set | given | [`ApiRoute::Org`] |
/// | set | none, online | `GET /v0/organizations`: Org on success, else Proxy + warning |
/// | set | none, offline | [`ApiRoute::Proxy`], no network, no warning |
pub async fn get_api_client_with_overrides(overrides: ApiClientEnvOverrides) -> (ApiClient, bool) {
    let (api_token, origin, resolved_org_slug) =
        resolve_credentials_with_origin(overrides.api_token, overrides.org_slug);
    let proxy_url = overrides
        .proxy_url
        .filter(|u| !u.is_empty())
        .unwrap_or_else(proxy_url_from_env);

    let Some(api_token) = api_token else {
        // Offline runs still construct this client (commands build it up
        // front for telemetry/staging plumbing) but never contact it — under
        // the strict-airgap contract "using the public patch API proxy"
        // would falsely claim network use, so the advisory is suppressed.
        // Same gate as telemetry's airgap kill-switch; `--offline` is
        // mirrored into SOCKET_OFFLINE (normalized to "1") before any
        // client is built.
        if !is_offline_env() {
            notice_once(Notice::Info, &PROXY_NOTICE_SHOWN, || {
                "No SOCKET_API_TOKEN set (and no socket-cli login found) — using the \
                 public patch API proxy (free patches only). Run `socket login` or set \
                 SOCKET_API_TOKEN to access org patches."
                    .to_string()
            });
        }
        return (proxy_client_at(proxy_url), true);
    };

    // Shape check the configured token before the network round-trip so
    // a "you set the hash, not the token" mistake is loud and immediate.
    if let Some(msg) = validate_token_shape(&api_token, origin) {
        notice_once(Notice::Warning, &TOKEN_SHAPE_SHOWN, || msg);
    }

    let api_url = overrides
        .api_url
        .filter(|u| !u.is_empty())
        // Env → socket-cli config `apiBaseUrl` → default; shared with the
        // telemetry endpoint resolver so the two can't disagree.
        .unwrap_or_else(socket_cli_config::resolve_api_base_url);

    if let Some(slug) = resolved_org_slug {
        let client = ApiClient::new(ApiClientOptions {
            api_url,
            api_token: Some(api_token),
            route: ApiRoute::org(slug),
        });
        return (client, false);
    }

    // No org slug given. Strict airgap: `--offline` (mirrored into
    // `SOCKET_OFFLINE` by the CLI before any client is built — same
    // vocabulary the telemetry kill-switch matches) means zero network
    // contact, so the `/v0/organizations` round-trip must not fire. An
    // offline client never contacts the API, so the proxy route only
    // records that no org is known; it is not worth a warning.
    if is_offline_env() {
        return (proxy_client_at(proxy_url), true);
    }

    // The run's one org resolution, on a short-lived client that carries
    // the bearer. Its answer fixes the route for the whole run.
    let resolver = ApiClient::new(ApiClientOptions {
        api_url: api_url.clone(),
        api_token: Some(api_token.clone()),
        route: ApiRoute::org(String::new()),
    });
    match resolver.resolve_org_slug().await {
        Ok(slug) => {
            let client = ApiClient::new(ApiClientOptions {
                api_url,
                api_token: Some(api_token),
                route: ApiRoute::org(slug),
            });
            (client, false)
        }
        Err(e) => {
            let message = unresolved_org_message(&e, &api_token, origin);
            notice_once(Notice::Warning, &ORG_DETECT_SHOWN, || message.clone());
            let mut client = proxy_client_at(proxy_url);
            client.org_unresolved = Some(Arc::from(
                message.strip_prefix("Warning: ").unwrap_or(&message),
            ));
            (client, true)
        }
    }
}

/// The warning for a token whose org could not be resolved, so the run
/// uses the public proxy. Keeps the "you set the stored hash" hint for a
/// 401 on a hash-shaped token.
fn unresolved_org_message(e: &ApiError, api_token: &str, origin: TokenSource) -> String {
    let mut msg = format!(
        "Warning: Could not determine your organization ({e}); using the public patch API \
         proxy (free patches only). Pass --org or set SOCKET_ORG_SLUG."
    );
    if matches!(e, ApiError::Unauthorized(_)) && looks_like_token_hash(api_token) {
        msg.push_str(&format!(
            "\n  Hint: {} starts with `{}-`, which is the \
             stored hash format. Set it to the raw \
             `sktsec_..._api` value instead.",
            origin.label(),
            api_token.split('-').next().unwrap_or("sha512")
        ));
    }
    msg
}

/// An anonymous public-proxy client at `proxy_url`.
fn proxy_client_at(proxy_url: String) -> ApiClient {
    ApiClient::new(ApiClientOptions {
        api_url: proxy_url,
        api_token: None,
        route: ApiRoute::Proxy,
    })
}

/// Build a public-proxy `ApiClient` from the same overrides used by
/// [`get_api_client_with_overrides`], ignoring any API token.
///
/// For the retry against the public proxy after the authenticated
/// endpoint returns 401/403 — a stale/revoked token shouldn't block
/// access to free patches. The auth header is deliberately dropped
/// (`api_token: None`). A run whose client answers for a hosted or a
/// vendored run (`scan`, `get`) makes its fallback from that client
/// ([`ApiClient::proxy_fallback`]), so both answer a search alike.
pub fn build_proxy_fallback_client(overrides: &ApiClientEnvOverrides) -> ApiClient {
    let proxy_url = overrides
        .proxy_url
        .clone()
        .unwrap_or_else(proxy_url_from_env);
    proxy_client_at(proxy_url)
}

/// Return `true` when the configured token value looks like an
/// SRI-format hash (`sha512-<base64>` etc.) rather than a raw API
/// token. The server stores tokens *as* this hash; the CLI sometimes
/// gets configured with the storage representation by mistake (users
/// copy what they see in the dashboard). Surfacing this as a hint
/// short-circuits a confusing 401 round-trip.
fn looks_like_token_hash(token: &str) -> bool {
    matches!(
        token.split_once('-'),
        Some(("sha256" | "sha384" | "sha512", _))
    )
}

/// Inspect a configured `SOCKET_API_TOKEN` value and return a
/// human-readable warning when the value doesn't match the canonical
/// Socket API token shape (`sktsec_<44 chars>_api`). Returns `None`
/// when the token looks valid, so the caller can ignore the result
/// without checking length.
///
/// The validation is intentionally a non-authoritative shape check —
/// the server's regex is the source of truth. We only flag values
/// that are *obviously* wrong (e.g. the storage hash, an empty
/// prefix/suffix) so a benign typo at the server's regex boundary
/// doesn't generate noise.
///
/// The returned message redacts the middle of the token (first 8 +
/// last 4 chars) so a real token doesn't leak into stderr if a user
/// pastes one with a wrong suffix.
fn validate_token_shape(token: &str, source: TokenSource) -> Option<String> {
    let has_prefix = token.starts_with("sktsec_");
    let has_suffix = token.ends_with("_api") || token.ends_with("_agent");
    // Measure in characters, not bytes: the preview/length reporting below
    // counts characters (and the message literally says "chars"), so a
    // multi-byte token must be sized the same way. Using `token.len()` here
    // would over-count the length and mis-slice the redaction tail.
    let len = token.chars().count();
    let plausible_len = len >= 55;
    if has_prefix && has_suffix && plausible_len {
        return None;
    }
    let head: String = token.chars().take(8).collect();
    let tail_start = len.saturating_sub(4);
    let tail: String = token.chars().skip(tail_start).collect();
    let preview = if len <= 12 {
        token.to_string()
    } else {
        format!("{head}...{tail}")
    };
    let hash_hint = if looks_like_token_hash(token) {
        "\n  That value looks like an SRI-format hash (sha###-<base64>) — \
         the server stores the *hash* of your token, not what you should \
         set here. Use the raw `sktsec_..._api` value shown when the token \
         was generated."
    } else {
        ""
    };
    Some(format!(
        "Warning: {} does not look like a Socket API token \
         (expected `sktsec_<44 chars>_api`).{hash_hint}\n  \
         Got: {preview} ({len} chars). Continuing anyway; the server may \
         reject this with 401.",
        source.label()
    ))
}

/// Where the resolved API token came from (named in token warnings).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenSource {
    /// The CLI's `--api-token` flag (an explicit override).
    Flag,
    /// The `SOCKET_API_TOKEN` environment variable.
    Env,
    /// The socket-cli config file written by `socket login`.
    Config,
}

impl TokenSource {
    fn label(self) -> &'static str {
        match self {
            TokenSource::Flag => "--api-token",
            TokenSource::Env => "SOCKET_API_TOKEN",
            TokenSource::Config => "The socket-cli login token (`socket login`)",
        }
    }
}

/// Classify an [`ApiError`] as a candidate for the auth → proxy
/// fallback. We only re-route on 401/403 (the stale-credentials
/// signals). Network errors, rate limits, 404s, and 5xx surface as-is
/// so they remain visible to the operator.
pub fn is_fallback_candidate(err: &ApiError) -> bool {
    matches!(err, ApiError::Unauthorized(_) | ApiError::Forbidden(_))
}

/// Map the well-known auth / rate-limit HTTP statuses (401 / 403 / 429) to
/// their tailored [`ApiError`] variant. Returns `None` for any other status,
/// leaving `OK` / `404` / fallthrough handling to the caller.
///
/// Shared by both transport paths — the JSON [`ApiClient::handle_json_response`]
/// *and* the binary [`ApiClient::fetch_binary`] — so a 401/403 is classified
/// identically regardless of whether the body is JSON or octet-stream. This is
/// what [`is_fallback_candidate`] keys on to reroute auth→proxy: a binary
/// download that buried these statuses under [`ApiError::Other`] would silently
/// skip the fallback (and lose the operator-facing message).
///
/// `use_public_proxy` selects the 403 wording (paid-subscriber hint vs.
/// org-access hint).
fn classify_auth_error(status: StatusCode, use_public_proxy: bool) -> Option<ApiError> {
    match status {
        StatusCode::UNAUTHORIZED => Some(ApiError::Unauthorized(
            "Unauthorized: Invalid API token".into(),
        )),
        StatusCode::FORBIDDEN => {
            let msg = if use_public_proxy {
                "Forbidden: This patch is only available to paid subscribers. \
                 Sign up at https://socket.dev to access paid patches."
            } else {
                "Forbidden: Access denied. This may be a paid patch or \
                 you may not have access to this organization."
            };
            Some(ApiError::Forbidden(msg.into()))
        }
        StatusCode::TOO_MANY_REQUESTS => Some(ApiError::RateLimited(
            "Rate limit exceeded. Please try again later.".into(),
        )),
        _ => None,
    }
}

/// The public proxy's permanent "Patch API is not configured" 503
/// (patch endpoints disabled on that deployment). Not throttling: no JSON
/// path retries it, and it stays the plain [`ApiError::Other`] status
/// error it always was.
fn is_patch_api_unconfigured(status: StatusCode, body: &str) -> bool {
    status == StatusCode::SERVICE_UNAVAILABLE && body.contains("Patch API is not configured")
}

/// The error for a 429 / 503 the retry loop left final: 429 →
/// [`ApiError::RateLimited`], an over-capacity 503 →
/// [`ApiError::ServiceUnavailable`] with the status and body, naming why
/// the loop stopped (`gave_up`, e.g. "gave up after 3 retries") when
/// retries were on. The permanent "not configured" 503 keeps its
/// pre-retry [`ApiError::Other`].
fn throttled_error(
    status: StatusCode,
    text: &str,
    use_public_proxy: bool,
    gave_up: Option<String>,
) -> ApiError {
    match (classify_auth_error(status, use_public_proxy), gave_up) {
        (Some(ApiError::RateLimited(_)), Some(why)) => ApiError::RateLimited(format!(
            "Rate limit exceeded (HTTP 429, {why}). Please try again later."
        )),
        (Some(err), _) => err,
        (None, why) => {
            let msg = status_error("API request failed with status", status, text);
            if is_patch_api_unconfigured(status, text) {
                return ApiError::Other(msg);
            }
            ApiError::ServiceUnavailable(match why {
                Some(why) => format!("{msg} ({why})"),
                None => msg,
            })
        }
    }
}

/// Decide whether a public-proxy response to `POST /patch/batch` means the
/// endpoint is unsupported on that deployment, in which case
/// [`ApiClient::search_patches_batch`] degrades to per-package GETs (which
/// every proxy supports and which are CDN-cacheable).
///
/// The `"Unsupported endpoint"` marker is a cross-repo contract with the
/// Socket API proxy: its catch-all answers unknown routes with
/// `400 {"error":"Unsupported endpoint",...}`. Batch validation failures
/// use different wording and are deliberately NOT matched here — the
/// caller (`proxy_batch_post`) still degrades them to the per-package
/// path, but logs them as a chunk-validation rejection rather than a
/// missing endpoint. For 503, only the "Patch API is not configured"
/// body (patch endpoints disabled) degrades — an over-capacity 503
/// ("Service temporarily over capacity") surfaces rather than amplifying
/// load tenfold via the per-package fallback.
fn is_batch_unsupported(status: StatusCode, body: &str) -> bool {
    match status {
        StatusCode::BAD_REQUEST => body.contains("Unsupported endpoint"),
        StatusCode::SERVICE_UNAVAILABLE => is_patch_api_unconfigured(status, body),
        // A deployment / CDN layer with no route for POST /patch/batch.
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => true,
        _ => false,
    }
}

/// Choose an org slug from the list returned by `/v0/organizations`.
///
/// Returns an error when the list is empty, the sole slug when there is
/// exactly one, and the first slug (with a warning) when there are several.
///
/// `resolve_org_slug` collects from a `HashMap`, so the upstream order is
/// not stable across runs. We sort by slug first so the chosen org *and* the
/// warning text are deterministic — otherwise a token with multiple orgs
/// could silently operate against a different org on each invocation.
fn select_org_slug(mut orgs: Vec<crate::api::types::OrganizationInfo>) -> Result<String, ApiError> {
    orgs.sort_by(|a, b| a.slug.cmp(&b.slug));
    match orgs.len() {
        0 => Err(ApiError::Other(
            "No organizations found for this API token.".into(),
        )),
        1 => Ok(orgs
            .into_iter()
            .next()
            .expect("this match arm guarantees exactly one org")
            .slug),
        _ => {
            let slugs: Vec<_> = orgs.iter().map(|o| o.slug.as_str()).collect();
            let first = orgs[0].slug.clone();
            notice_once(Notice::Info, &MULTI_ORG_SHOWN, || {
                format!(
                    "Multiple organizations found: {}. Using \"{}\". \
                     Pass --org to select a different one.",
                    slugs.join(", "),
                    first
                )
            });
            Ok(first)
        }
    }
}

// ── Helpers ───────────────────────────────────────────────────────────

/// Percent-encode a string for use in URL path segments.
fn urlencoding_encode(input: &str) -> String {
    // Encode everything that is not unreserved per RFC 3986.
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => {
                out.push('%');
                out.push_str(&format!("{:02X}", byte));
            }
        }
    }
    out
}

/// Truncate a string to at most `max_chars` characters, appending "..." if truncated.
/// Unlike byte slicing (`&s[..n]`), this is safe for multi-byte UTF-8 characters.
fn truncate_to_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let truncated: String = s.chars().take(max_chars).collect();
    format!("{}...", truncated)
}

/// Convert a `PatchSearchResult` into a `BatchPatchInfo`, extracting
/// CVE/GHSA IDs and computing the highest severity.
fn convert_search_result_to_batch_info(patch: PatchSearchResult) -> BatchPatchInfo {
    let mut cve_ids: Vec<String> = Vec::new();
    let mut ghsa_ids: Vec<String> = Vec::new();
    let mut highest_severity: Option<String> = None;
    let mut title = String::new();

    let mut seen_cves: HashSet<String> = HashSet::new();

    // `vulnerabilities` is a HashMap, so iterate in a stable (GHSA-id) order.
    // Otherwise the chosen `title` (first non-empty summary) — and the
    // first-seen tie-break for equal severities — would vary across runs.
    let mut entries: Vec<(&String, &VulnerabilityResponse)> =
        patch.vulnerabilities.iter().collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));

    for (ghsa_id, vuln) in entries {
        ghsa_ids.push(ghsa_id.clone());

        for cve in &vuln.cves {
            if seen_cves.insert(cve.clone()) {
                cve_ids.push(cve.clone());
            }
        }

        // Track highest severity (lower order number = higher severity)
        let current_order = get_severity_order(highest_severity.as_deref());
        let vuln_order = get_severity_order(Some(&vuln.severity));
        if vuln_order < current_order {
            highest_severity = Some(vuln.severity.clone());
        }

        // Use first non-empty summary as title
        if title.is_empty() && !vuln.summary.is_empty() {
            title = truncate_to_chars(&vuln.summary, 97);
        }
    }

    // Use description as fallback title
    if title.is_empty() && !patch.description.is_empty() {
        title = truncate_to_chars(&patch.description, 97);
    }

    cve_ids.sort();
    ghsa_ids.sort();

    BatchPatchInfo {
        uuid: patch.uuid,
        purl: patch.purl,
        tier: patch.tier,
        cve_ids,
        ghsa_ids,
        severity: highest_severity,
        title,
        // Carry the timestamp through. The batch shape does not require it,
        // but dropping it here would cost this path its recency ordering in
        // `ranking` (the tiebreak after severity and advisory count) — and
        // it is the one path where we definitely have it.
        published_at: Some(patch.published_at),
    }
}

/// Put every package's patch list into canonical best-first order, and the
/// packages themselves into PURL order.
///
/// Applied to every [`BatchSearchResponse`] the client returns, so server
/// ordering — or, on the fallback path, `JoinSet` completion order — never
/// reaches a caller. `scan` renders `packages[].patches` straight to the
/// operator and treats the leading entry as the patch apply will install;
/// both only hold because of this.
pub fn sort_batch_response(response: &mut BatchSearchResponse) {
    for pkg in &mut response.packages {
        pkg.patches.sort_by(cmp_batch_infos);
    }
    response.packages.sort_by(|a, b| a.purl.cmp(&b.purl));
}

/// Assemble a [`BatchSearchResponse`] from the per-PURL [`SearchResponse`]s
/// gathered by the public-proxy fallback (one GET per package).
///
/// A `None` entry is a purl the service refused as one it does not serve:
/// it lists no patches. (A lookup that got no answer is not passed here;
/// the caller reports it as unanswered.) The
/// `can_access_paid_patches` capability is OR-aggregated across **every**
/// successful response — independent of whether that response carried any
/// patches — because it is a global capability signal, not a per-package
/// one. The empty-patches check only governs whether a package is added to
/// the `packages` list (an empty package would be noise), so it must run
/// *after* the flag is observed; folding it into the same skip would drop a
/// `canAccessPaidPatches: true` that arrived alongside an empty patch list.
fn assemble_batch_from_individual(
    results: Vec<(String, Option<SearchResponse>)>,
) -> BatchSearchResponse {
    let mut packages: Vec<BatchPackagePatches> = Vec::new();
    let mut can_access_paid_patches = false;

    for (purl, response) in results {
        let Some(response) = response else { continue };

        if response.can_access_paid_patches {
            can_access_paid_patches = true;
        }

        if response.patches.is_empty() {
            continue;
        }

        let batch_patches: Vec<BatchPatchInfo> = response
            .patches
            .into_iter()
            .map(convert_search_result_to_batch_info)
            .collect();

        packages.push(BatchPackagePatches {
            purl,
            patches: batch_patches,
        });
    }

    BatchSearchResponse {
        packages,
        can_access_paid_patches,
        unanswered: Vec::new(),
    }
}

// ── Error type ────────────────────────────────────────────────────────

/// Errors returned by [`ApiClient`] methods.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("{0}")]
    Network(String),

    #[error("{0}")]
    Parse(String),

    #[error("{0}")]
    Unauthorized(String),

    #[error("{0}")]
    Forbidden(String),

    #[error("{0}")]
    RateLimited(String),

    /// An HTTP 503 (over capacity, maintenance) still failing after the
    /// bounded retry ([`crate::api::retry`]). The text is the plain status
    /// error (`API request failed with status 503: <body>`, plus the retry
    /// note). The proxy's permanent "Patch API is not configured" 503 is
    /// [`ApiError::Other`] instead: it is not throttling.
    #[error("{0}")]
    ServiceUnavailable(String),

    #[error("{0}")]
    InvalidHash(String),

    /// An HTTP 400 in the patch service's own error shape: it understood
    /// the request and refused what was asked (a PURL of a type it does
    /// not serve, a malformed advisory id). The text is the plain status
    /// error. Unlike every other failure this IS an answer — the service
    /// has nothing for that input — which is why the legacy per-package
    /// path counts such a package as checked.
    #[error("{0}")]
    InvalidRequest(String),

    #[error("{0}")]
    Other(String),
}

// ── Patch API seam ────────────────────────────────────────────────────

/// A boxed, `Send` future returned by [`PatchApi`] methods.
pub type ApiFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, ApiError>> + Send + 'a>>;

/// The registry snapshots a Bundler lock takes gems from, by patch uuid:
/// the key each such remote names
/// ([`crate::patch::redirect::gem_project_snapshot_keys`]), a short string
/// of lowercase hexadecimal digits.
///
/// A reference request presents the key of each patch it asks about
/// (`gemSnapshotKeys`). The patch service reads a key only while a gem
/// that patch's registry lists is being built again. A request whose key
/// is the key of the registry as it stands is then answered that registry,
/// so the lock is left as it is. One that presents another key is told the
/// patch is not ready (`pending_build`). One with no key is answered as a
/// client that asks for no list is: the ruby gem's registry alone.
/// Outside a rebuild the key changes no answer.
pub type GemSnapshotKeys = std::collections::BTreeMap<String, String>;

/// The entries of `held` for the patches `uuids` (in any case): what one
/// reference request about `uuids` presents.
pub fn gem_snapshots_for(uuids: &[String], held: &GemSnapshotKeys) -> GemSnapshotKeys {
    let asked = |uuid: &&String| uuids.iter().any(|u| u.eq_ignore_ascii_case(uuid));
    held.iter()
        .filter(|(uuid, _)| asked(uuid))
        .map(|(uuid, key)| (uuid.clone(), key.clone()))
        .collect()
}

/// The request a host's provider is handed for
/// [`PatchApi::fetch_registry_references`], which is the v0 API's body:
/// the patches asked about, `gemBuilds` (the hosted engine reads each gem
/// patch's list of builds, and the service reads a snapshot key only on
/// such a request), and the registry snapshots `held` names for `uuids`
/// (`gemSnapshotKeys`, left out when it names none).
pub fn provider_references_request(uuids: &[String], held: &GemSnapshotKeys) -> serde_json::Value {
    let request = PackageVendorRequest::new(uuids, false, gem_snapshots_for(uuids, held));
    serde_json::json!(request)
}

/// The patch-data calls the hosted flow makes, as an object-safe trait so an
/// embedding host (the in-memory engine, a napi addon) can serve them
/// in-process. [`ApiClient`] implements it by forwarding to its inherent
/// methods, so existing callers are unaffected.
pub trait PatchApi: Send + Sync {
    /// Whether calls go to the public patch proxy (free patches only).
    fn uses_public_proxy(&self) -> bool;

    /// `POST …/patches/batch` for up to 500 purls, normalized through
    /// [`sort_batch_response`]. A purl that could not be checked must not
    /// be left out silently: fail the call, or list it in
    /// [`BatchSearchResponse::unanswered`].
    fn search_patches_batch<'a>(
        &'a self,
        purls: &'a [String],
    ) -> ApiFuture<'a, BatchSearchResponse>;

    /// `GET …/patches/by-package/<purl>`, results best-first.
    fn search_patches_by_package<'a>(&'a self, purl: &'a str) -> ApiFuture<'a, SearchResponse>;

    /// `POST …/patches/package` (hosted reference grants), keyed by uuid.
    /// `gem_snapshots` are the registry snapshots the project's Bundler
    /// lock takes gems from ([`GemSnapshotKeys`]): a host passes the
    /// entries for `uuids` on with its request.
    fn fetch_registry_references<'a>(
        &'a self,
        uuids: &'a [String],
        gem_snapshots: &'a GemSnapshotKeys,
    ) -> ApiFuture<'a, std::collections::HashMap<String, PackageVendorResult>>;

    /// Download a grant-tokenized artifact URL, refusing bodies over
    /// `max_bytes`.
    fn download_artifact<'a>(&'a self, url: &'a str, max_bytes: u64) -> ApiFuture<'a, Vec<u8>>;
}

impl PatchApi for ApiClient {
    fn uses_public_proxy(&self) -> bool {
        self.route.is_proxy()
    }

    fn search_patches_batch<'a>(
        &'a self,
        purls: &'a [String],
    ) -> ApiFuture<'a, BatchSearchResponse> {
        Box::pin(ApiClient::search_patches_batch(self, purls))
    }

    fn search_patches_by_package<'a>(&'a self, purl: &'a str) -> ApiFuture<'a, SearchResponse> {
        Box::pin(ApiClient::search_patches_by_package(self, purl))
    }

    fn fetch_registry_references<'a>(
        &'a self,
        uuids: &'a [String],
        gem_snapshots: &'a GemSnapshotKeys,
    ) -> ApiFuture<'a, std::collections::HashMap<String, PackageVendorResult>> {
        Box::pin(ApiClient::fetch_registry_references(
            self,
            uuids,
            gem_snapshots,
        ))
    }

    fn download_artifact<'a>(&'a self, url: &'a str, max_bytes: u64) -> ApiFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let outcome = self
                .retry_vendor(url, "artifact download", None, || {
                    self.serve_get_once(url, max_bytes, "artifact")
                })
                .await;
            artifact_download_result(outcome, url)
        })
    }
}

/// Never prints the bearer token: an `ApiClient` can end up in a panic
/// message or an error's `{:?}`.
impl std::fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiClient")
            .field("api_url", &self.api_url)
            .field("api_token", &self.api_token.as_ref().map(|_| "<redacted>"))
            .field("route", &self.route)
            .field("vendor_retry", &self.vendor_retry)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod patch_api_seam_tests {
    use super::*;

    #[test]
    fn debug_redacts_the_token() {
        let client = ApiClient::new(ApiClientOptions {
            api_url: "https://api.example".into(),
            api_token: Some("sktsec_secret_value_api".into()),
            route: ApiRoute::org("org"),
        });
        let rendered = format!("{client:?}");
        assert!(!rendered.contains("sktsec_secret_value_api"), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
    }

    #[test]
    fn trait_reports_the_proxy_flag() {
        let client = ApiClient::new(ApiClientOptions {
            api_url: "https://api.example".into(),
            api_token: None,
            route: ApiRoute::Proxy,
        });
        let api: &dyn PatchApi = &client;
        assert!(api.uses_public_proxy());
    }

    #[tokio::test]
    async fn trait_forwards_to_the_inherent_batch_search() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/org/patches/batch"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "packages": [
                    {"purl": "pkg:npm/b@1", "patches": []},
                    {"purl": "pkg:npm/a@1", "patches": []}
                ],
                "canAccessPaidPatches": true
            })))
            .mount(&server)
            .await;
        let client = ApiClient::new(ApiClientOptions {
            api_url: server.uri(),
            api_token: Some("t".into()),
            route: ApiRoute::org("org"),
        });
        let api: &dyn PatchApi = &client;
        let purls = vec!["pkg:npm/a@1".to_string(), "pkg:npm/b@1".to_string()];
        let response = api.search_patches_batch(&purls).await.unwrap();
        assert!(response.can_access_paid_patches);
        let order: Vec<&str> = response.packages.iter().map(|p| p.purl.as_str()).collect();
        assert_eq!(order, vec!["pkg:npm/a@1", "pkg:npm/b@1"]);
    }

    #[tokio::test]
    async fn trait_download_enforces_the_callers_byte_cap() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/a.whl"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![7u8; 64]))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/gone.whl"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let client = ApiClient::new(ApiClientOptions {
            api_url: server.uri(),
            api_token: Some("t".into()),
            route: ApiRoute::org("org"),
        });
        let api: &dyn PatchApi = &client;
        let url = format!("{}/a.whl", server.uri());
        assert_eq!(
            api.download_artifact(&url, 64).await.unwrap(),
            vec![7u8; 64]
        );
        let err = api.download_artifact(&url, 63).await.unwrap_err();
        assert!(err.to_string().contains("63-byte limit"), "{err}");
        let gone = format!("{}/gone.whl", server.uri());
        let err = api.download_artifact(&gone, 64).await.unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");
        assert!(api
            .download_artifact("file:///etc/passwd", 64)
            .await
            .is_err());
    }

    /// An error body is read under the caller's cap (at most 64 KiB): its
    /// message shows when it fits, and an oversized one is dropped unread.
    #[tokio::test]
    async fn trait_download_error_body_is_capped() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/err.whl"))
            .respond_with(ResponseTemplate::new(500).set_body_string(r#"{"message":"store down"}"#))
            .mount(&server)
            .await;
        let client = ApiClient::new(ApiClientOptions {
            api_url: server.uri(),
            api_token: None,
            route: ApiRoute::Proxy,
        })
        .with_vendor_retry(VendorRetryPolicy::none());
        let api: &dyn PatchApi = &client;
        let url = format!("{}/err.whl", server.uri());
        let err = api.download_artifact(&url, 64).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "artifact download failed with status 500: store down"
        );
        let err = api.download_artifact(&url, 8).await.unwrap_err();
        assert_eq!(err.to_string(), "artifact download failed with status 500");
    }

    /// An error body over 64 KiB is dropped even under a large caller cap,
    /// so a hostile or broken server can't make the message huge.
    #[tokio::test]
    async fn trait_download_error_body_is_capped_at_64_kib() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/err.whl"))
            .respond_with(ResponseTemplate::new(500).set_body_string("x".repeat(70 * 1024)))
            .mount(&server)
            .await;
        let client = ApiClient::new(ApiClientOptions {
            api_url: server.uri(),
            api_token: None,
            route: ApiRoute::Proxy,
        })
        .with_vendor_retry(VendorRetryPolicy::none());
        let api: &dyn PatchApi = &client;
        let url = format!("{}/err.whl", server.uri());
        let err = api.download_artifact(&url, 1 << 20).await.unwrap_err();
        assert_eq!(err.to_string(), "artifact download failed with status 500");
    }

    /// A stalled error body is dropped at the body timeout instead of
    /// holding the attempt open.
    #[tokio::test]
    async fn trait_download_stalled_error_body_is_bounded_in_time() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 100\r\n\r\npartial",
                )
                .await;
            tokio::time::sleep(Duration::from_secs(20)).await;
        });
        let client = ApiClient::new(ApiClientOptions {
            api_url: format!("http://{addr}"),
            api_token: None,
            route: ApiRoute::Proxy,
        })
        .with_vendor_retry(VendorRetryPolicy {
            body_timeout: Duration::from_millis(300),
            ..VendorRetryPolicy::none()
        });
        let api: &dyn PatchApi = &client;
        let started = std::time::Instant::now();
        let err = api
            .download_artifact(&format!("http://{addr}/err.whl"), 1 << 20)
            .await
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(err.to_string(), "artifact download failed with status 503");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// `SOCKET_NO_API_TOKEN` must veto an env-supplied token: the client
    /// falls back to the public proxy exactly as if no token were set.
    /// Serialized: SOCKET_* env is process-global (the socket_cli_config
    /// suite touches SOCKET_NO_CONFIG concurrently otherwise).
    #[tokio::test]
    #[serial_test::serial]
    async fn no_api_token_veto_forces_public_proxy() {
        let saved_token = std::env::var("SOCKET_API_TOKEN").ok();
        std::env::set_var("SOCKET_API_TOKEN", "sktsec_ambient_api");
        std::env::set_var("SOCKET_NO_API_TOKEN", "1");
        let (client, use_public_proxy) =
            get_api_client_with_overrides(ApiClientEnvOverrides::default()).await;
        std::env::remove_var("SOCKET_NO_API_TOKEN");
        match saved_token {
            Some(v) => std::env::set_var("SOCKET_API_TOKEN", v),
            None => std::env::remove_var("SOCKET_API_TOKEN"),
        }
        assert!(use_public_proxy, "vetoed env token must select the proxy");
        assert!(client.api_token.is_none());
    }

    /// Explicit values — the flag, or the env var the CLI folds into the
    /// same field — are used verbatim, never overridden by a lower layer.
    #[test]
    #[serial_test::serial]
    fn resolve_ambient_credentials_prefers_explicit_values() {
        assert_eq!(
            resolve_ambient_credentials(
                Some("sktsec_flag_api".to_string()),
                Some("flag-org".to_string())
            ),
            (
                Some("sktsec_flag_api".to_string()),
                Some("flag-org".to_string())
            )
        );
    }

    /// Empty means "unset" repo-wide, so an empty value must never be
    /// forwarded: `Some("")` would build a malformed `/v0/orgs//telemetry`
    /// URL and an empty `Bearer ` header.
    #[test]
    #[serial_test::serial]
    fn resolve_ambient_credentials_treats_empty_as_unset() {
        let (api_token, org_slug) =
            resolve_ambient_credentials(Some(String::new()), Some(String::new()));
        assert_ne!(api_token.as_deref(), Some(""));
        assert_ne!(org_slug.as_deref(), Some(""));
    }

    /// The veto suppresses the ambient token layers (env here) but leaves an
    /// explicit token — and the org, which it never governs — alone.
    #[test]
    #[serial_test::serial]
    fn resolve_ambient_credentials_veto_drops_only_ambient_tokens() {
        let saved_token = std::env::var("SOCKET_API_TOKEN").ok();
        std::env::set_var("SOCKET_API_TOKEN", "sktsec_ambient_api");
        std::env::set_var("SOCKET_NO_API_TOKEN", "1");
        let vetoed = resolve_ambient_credentials(None, Some("org".to_string()));
        let explicit = resolve_ambient_credentials(Some("sktsec_flag_api".to_string()), None);
        std::env::remove_var("SOCKET_NO_API_TOKEN");
        match saved_token {
            Some(v) => std::env::set_var("SOCKET_API_TOKEN", v),
            None => std::env::remove_var("SOCKET_API_TOKEN"),
        }
        assert_eq!(vetoed, (None, Some("org".to_string())));
        assert_eq!(explicit.0.as_deref(), Some("sktsec_flag_api"));
    }

    /// An explicit override (the `--api-token` flag) survives the veto —
    /// `SOCKET_NO_API_TOKEN` suppresses only ambient sources. The org
    /// override skips auto-resolution so no network fires.
    #[tokio::test]
    #[serial_test::serial]
    async fn explicit_token_override_survives_veto() {
        std::env::set_var("SOCKET_NO_API_TOKEN", "1");
        let raw = format!("sktsec_{}_api", "x".repeat(44));
        let (client, use_public_proxy) = get_api_client_with_overrides(ApiClientEnvOverrides {
            api_token: Some(raw.clone()),
            org_slug: Some("test-org".to_string()),
            ..ApiClientEnvOverrides::default()
        })
        .await;
        std::env::remove_var("SOCKET_NO_API_TOKEN");
        assert!(!use_public_proxy, "an explicit token must authenticate");
        assert_eq!(client.api_token.as_deref(), Some(raw.as_str()));
    }

    #[test]
    fn test_urlencoding_basic() {
        assert_eq!(urlencoding_encode("hello"), "hello");
        assert_eq!(urlencoding_encode("a b"), "a%20b");
        assert_eq!(
            urlencoding_encode("pkg:npm/lodash@4.17.21"),
            "pkg%3Anpm%2Flodash%404.17.21"
        );
    }

    #[test]
    fn test_is_valid_sha256_hex() {
        let valid = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert!(is_hex(valid, 64));

        // Too short
        assert!(!is_hex("abcdef", 64));
        // Non-hex
        assert!(!is_hex(
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            64
        ));
    }

    #[test]
    fn test_severity_order() {
        assert!(get_severity_order(Some("critical")) < get_severity_order(Some("high")));
        assert!(get_severity_order(Some("high")) < get_severity_order(Some("medium")));
        assert!(get_severity_order(Some("medium")) < get_severity_order(Some("low")));
        assert!(get_severity_order(Some("low")) < get_severity_order(None));
        assert_eq!(
            get_severity_order(Some("unknown")),
            get_severity_order(None)
        );
    }

    #[test]
    fn test_severity_order_moderate_is_medium_tier() {
        // Regression: GHSA emits `moderate` for the medium tier (the same
        // convention the CLI's `ui::severity` and get.rs `severity_rank`
        // already follow). The moderate-blind ordering lumped it in with
        // "unknown" (rank 4), ranking it *below* low.
        assert_eq!(
            get_severity_order(Some("moderate")),
            get_severity_order(Some("medium"))
        );
        assert!(get_severity_order(Some("moderate")) < get_severity_order(Some("low")));
        // Case-insensitive like every other tier.
        assert_eq!(
            get_severity_order(Some("MODERATE")),
            get_severity_order(Some("medium"))
        );
    }

    #[test]
    fn test_convert_search_result_to_batch_info() {
        let mut vulns = HashMap::new();
        vulns.insert(
            "GHSA-1234-5678-9abc".to_string(),
            VulnerabilityResponse {
                cves: vec!["CVE-2024-0001".into()],
                summary: "Test vulnerability".into(),
                severity: "high".into(),
                description: "A test vuln".into(),
            },
        );

        let patch = PatchSearchResult {
            uuid: "uuid-1".into(),
            purl: "pkg:npm/test@1.0.0".into(),
            published_at: "2024-01-01".into(),
            description: "A patch".into(),
            license: "MIT".into(),
            tier: "free".into(),
            vulnerabilities: vulns,
        };

        let info = convert_search_result_to_batch_info(patch);
        assert_eq!(info.uuid, "uuid-1");
        assert_eq!(info.cve_ids, vec!["CVE-2024-0001"]);
        assert_eq!(info.ghsa_ids, vec!["GHSA-1234-5678-9abc"]);
        assert_eq!(info.severity, Some("high".into()));
        assert_eq!(info.title, "Test vulnerability");
    }

    #[tokio::test]
    async fn test_get_api_client_from_env_no_token() {
        // Clear token to ensure public proxy mode
        std::env::remove_var("SOCKET_API_TOKEN");
        let (client, is_public) = get_api_client_from_env(None).await;
        assert!(is_public);
        assert!(client.uses_public_proxy());
    }

    #[tokio::test]
    async fn empty_org_slug_override_does_not_become_empty_slug() {
        // Regression: an empty org slug (override or `SOCKET_ORG_SLUG=""`)
        // must be treated as "not provided" and trigger auto-resolution —
        // not be taken verbatim as an explicit slug, which would build broken
        // `/v0/orgs//patches/...` URLs. Auto-resolution here targets an
        // unreachable URL, so it fails and the run uses the public proxy
        // (never `Some("")`). The buggy code skipped resolution and yielded
        // `Some("")`.
        std::env::remove_var("SOCKET_ORG_SLUG");
        std::env::remove_var("SOCKET_API_URL");
        let (client, is_public) = get_api_client_with_overrides(ApiClientEnvOverrides {
            api_url: Some("http://127.0.0.1:1".to_string()),
            api_token: Some("sktsec_token_placeholder_value".to_string()),
            org_slug: Some(String::new()),
            proxy_url: None,
        })
        .await;
        assert!(
            is_public,
            "failed resolution must route the run to the proxy"
        );
        assert_eq!(client.route(), &ApiRoute::Proxy);
        assert_ne!(
            client.org_slug().map(String::as_str),
            Some(""),
            "empty slug must never propagate as an explicit org segment"
        );
        assert!(
            client.org_slug().is_none(),
            "failed auto-resolution has no slug, got {:?}",
            client.org_slug()
        );
    }

    /// `fetch_blob` must reject a malformed hash *before* any network I/O:
    /// the client points at a closed port, so a regression that bypasses the
    /// `is_hex(hash, 64)` guard surfaces as `ApiError::Network` instead
    /// of `InvalidHash` (mirrors `invalid_uuid_is_failed_without_network`).
    #[tokio::test]
    async fn fetch_blob_invalid_hash_rejected_without_network() {
        let client = ApiClient::new(ApiClientOptions {
            api_url: "http://127.0.0.1:1".into(),
            api_token: None,
            route: ApiRoute::Proxy,
        });
        let err = client.fetch_blob("not-a-hash").await.unwrap_err();
        assert!(
            matches!(err, ApiError::InvalidHash(_)),
            "expected InvalidHash, got {err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("Invalid hash format"), "got: {msg}");
        assert!(msg.contains("64 hex"), "got: {msg}");
    }

    /// A token whose org resolution fails yields a proxy client whose
    /// `api_url` is the proxy base (`SOCKET_PROXY_URL` here, trailing slash
    /// trimmed), so `binary_url` targets the proxy with `use_auth == false`
    /// and the bearer is never sent. Nothing re-derives the base later.
    #[tokio::test]
    #[serial_test::serial]
    async fn binary_url_uses_the_resolved_proxy_when_org_resolution_fails() {
        const HASH: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let _env = isolate_org_resolution_env();
        let _proxy =
            crate::test_env::EnvGuard::set("SOCKET_PROXY_URL", "http://env-proxy.test:9999/");

        let (client, use_public_proxy) = get_api_client_with_overrides(ApiClientEnvOverrides {
            api_url: Some("http://127.0.0.1:1".into()),
            api_token: Some(format!("sktsec_{}_api", "x".repeat(44))),
            ..ApiClientEnvOverrides::default()
        })
        .await;

        // The base is fixed at construction: changing the env afterwards
        // must not move it.
        std::env::remove_var("SOCKET_PROXY_URL");
        let (url, use_auth) = client.binary_url("blob", HASH);

        assert!(use_public_proxy);
        assert!(client.api_token().is_none(), "a proxy client has no bearer");
        assert_eq!(url, format!("http://env-proxy.test:9999/patch/blob/{HASH}"));
        assert!(!use_auth, "the bearer must never target the proxy");
    }

    /// Forces the "no ambient slug / offline flag / socket-cli config"
    /// state for the env vars that can short-circuit org auto-resolution;
    /// the returned guard restores them on drop (panic included). Keeps
    /// the resolution tests below honest on a dev machine with `socket
    /// login` state or ambient SOCKET_* vars.
    fn isolate_org_resolution_env() -> crate::test_env::EnvGuard {
        crate::test_env::EnvGuard::many([
            ("SOCKET_ORG_SLUG", None),
            ("SOCKET_OFFLINE", None),
            ("SOCKET_NO_CONFIG", Some("1")),
        ])
    }

    /// The network half of `resolve_org_slug`: `GET /v0/organizations`
    /// answering 404 (e.g. `--api-url` pointed at the wrong host) yields an
    /// empty org list → `select_org_slug` errors → the run's route is the
    /// public proxy, anonymous, with the reason recorded for `--json`. The
    /// mock's `.expect(1)` proves resolution fired exactly once.
    #[tokio::test]
    #[serial_test::serial]
    async fn org_auto_resolution_404_routes_the_run_to_the_proxy() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _env = isolate_org_resolution_env();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v0/organizations"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        let token = format!("sktsec_{}_api", "x".repeat(44));
        let (client, use_public_proxy) = get_api_client_with_overrides(ApiClientEnvOverrides {
            api_url: Some(server.uri()),
            api_token: Some(token.clone()),
            ..ApiClientEnvOverrides::default()
        })
        .await;

        assert!(use_public_proxy, "failed resolution → public proxy");
        assert_eq!(client.route(), &ApiRoute::Proxy);
        assert!(client.org_slug().is_none());
        assert!(
            client.api_token().is_none(),
            "the proxy client is anonymous"
        );
        let reason = client.org_unresolved().expect("downgrade reason recorded");
        assert!(
            reason.contains("Pass --org or set SOCKET_ORG_SLUG"),
            "{reason}"
        );
        assert!(!reason.starts_with("Warning:"), "{reason}");
    }

    /// A 401 on the org auto-resolution round-trip with a hash-shaped token
    /// exercises the `Unauthorized` + `looks_like_token_hash` hint arm (the
    /// "you configured the sha512- storage hash, not the token" UX path).
    /// The run's route is the public proxy, anonymous. (The hint's stderr
    /// text is pinned by the CLI's `cli/api_client_org_fallback.rs`.)
    #[tokio::test]
    #[serial_test::serial]
    async fn org_auto_resolution_401_with_hash_shaped_token_hint_arm() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _env = isolate_org_resolution_env();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v0/organizations"))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&server)
            .await;

        let hash_token = "sha512-deadbeefdeadbeef".to_string();
        let (client, use_public_proxy) = get_api_client_with_overrides(ApiClientEnvOverrides {
            api_url: Some(server.uri()),
            api_token: Some(hash_token.clone()),
            ..ApiClientEnvOverrides::default()
        })
        .await;

        assert!(use_public_proxy, "a 401 during resolution → public proxy");
        assert_eq!(client.route(), &ApiRoute::Proxy);
        assert!(client.org_slug().is_none());
        assert!(
            client.api_token().is_none(),
            "the (mis)configured token is never sent to the proxy"
        );
        let reason = client.org_unresolved().expect("downgrade reason recorded");
        assert!(reason.contains("stored hash format"), "{reason}");
    }

    /// Every URL a run builds — patch view, batch search, blob, diff,
    /// vendor package reference and telemetry — follows the one route the
    /// client was built with: all org-scoped with the bearer, or all
    /// `/patch/*` on the proxy without it. Covers a given slug, a failed
    /// org resolution (500 and 401), an offline run, and no token.
    #[tokio::test]
    #[serial_test::serial]
    async fn route_decides_every_url() {
        use crate::telemetry::TelemetryAuth;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const HASH: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        const UUID: &str = "11111111-2222-4333-8444-555555555555";
        let _env = isolate_org_resolution_env();
        let token = format!("sktsec_{}_api", "x".repeat(44));
        let proxy = "http://proxy.example.test";

        /// Assert every URL of `client` sits on one route.
        fn assert_one_route(case: &str, client: &ApiClient, org: Option<&str>) {
            let urls = [
                client.patches_path(&format!("view/{UUID}")),
                client.patches_path("batch"),
                client.binary_url("blob", HASH).0,
                client.binary_url("diff", UUID).0,
                client.vendor_package_url(None).0,
                TelemetryAuth::for_client(client).url().to_string(),
            ];
            let auth = [
                client.binary_url("blob", HASH).1,
                client.binary_url("diff", UUID).1,
                client.vendor_package_url(None).1,
                TelemetryAuth::for_client(client).is_authenticated(),
            ];
            match org {
                Some(slug) => {
                    let scope = format!("/v0/orgs/{slug}/");
                    for url in &urls {
                        assert!(url.contains(&scope), "{case}: {url} is not org-scoped");
                    }
                    assert!(
                        auth.iter().all(|a| *a),
                        "{case}: org calls carry the bearer"
                    );
                    assert!(client.api_token().is_some(), "{case}");
                    assert_eq!(client.route(), &ApiRoute::org(slug), "{case}");
                }
                None => {
                    for url in &urls {
                        assert!(
                            url.contains("/patch/") && !url.contains("/v0/orgs/"),
                            "{case}: {url} is not a proxy route"
                        );
                    }
                    assert!(
                        auth.iter().all(|a| !*a),
                        "{case}: proxy calls are anonymous"
                    );
                    assert!(client.api_token().is_none(), "{case}");
                    assert!(client.uses_public_proxy(), "{case}");
                }
            }
        }

        // Token + slug: org route, no resolution round-trip.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v0/organizations"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let (client, public) = get_api_client_with_overrides(ApiClientEnvOverrides {
            api_url: Some(server.uri()),
            api_token: Some(token.clone()),
            org_slug: Some("acme".into()),
            proxy_url: Some(proxy.into()),
        })
        .await;
        assert!(!public);
        assert_one_route("token + slug", &client, Some("acme"));
        drop(server);

        // Token, resolution fails (500, then 401): proxy route for everything.
        for status in [500, 401] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/v0/organizations"))
                .respond_with(ResponseTemplate::new(status))
                .expect(1)
                .mount(&server)
                .await;
            let (client, public) = get_api_client_with_overrides(ApiClientEnvOverrides {
                api_url: Some(server.uri()),
                api_token: Some(token.clone()),
                proxy_url: Some(proxy.into()),
                ..ApiClientEnvOverrides::default()
            })
            .await;
            assert!(public, "resolve {status}");
            assert!(client.org_unresolved().is_some(), "resolve {status}");
            assert_one_route(&format!("resolve {status}"), &client, None);
            assert!(
                client.binary_url("blob", HASH).0.starts_with(proxy),
                "the proxy override is the base"
            );
        }

        // Token, no slug, offline: proxy route, no network, no warning text.
        std::env::set_var("SOCKET_OFFLINE", "1");
        let (client, public) = get_api_client_with_overrides(ApiClientEnvOverrides {
            api_url: Some("http://127.0.0.1:1".into()),
            api_token: Some(token.clone()),
            proxy_url: Some(proxy.into()),
            ..ApiClientEnvOverrides::default()
        })
        .await;
        std::env::remove_var("SOCKET_OFFLINE");
        assert!(public);
        assert!(client.org_unresolved().is_none());
        assert_one_route("offline", &client, None);

        // No token: proxy route on the override.
        std::env::set_var("SOCKET_NO_API_TOKEN", "1");
        let (client, public) = get_api_client_with_overrides(ApiClientEnvOverrides {
            proxy_url: Some(proxy.into()),
            ..ApiClientEnvOverrides::default()
        })
        .await;
        std::env::remove_var("SOCKET_NO_API_TOKEN");
        assert!(public);
        assert_one_route("no token", &client, None);
    }

    // ── Group 6: convert_search_result_to_batch_info edge cases ──────

    fn make_vuln(summary: &str, severity: &str, cves: Vec<&str>) -> VulnerabilityResponse {
        VulnerabilityResponse {
            cves: cves.into_iter().map(String::from).collect(),
            summary: summary.into(),
            severity: severity.into(),
            description: "desc".into(),
        }
    }

    fn make_patch(
        vulns: HashMap<String, VulnerabilityResponse>,
        description: &str,
    ) -> PatchSearchResult {
        PatchSearchResult {
            uuid: "uuid-1".into(),
            purl: "pkg:npm/test@1.0.0".into(),
            published_at: "2024-01-01".into(),
            description: description.into(),
            license: "MIT".into(),
            tier: "free".into(),
            vulnerabilities: vulns,
        }
    }

    #[test]
    fn test_convert_no_vulnerabilities() {
        let patch = make_patch(HashMap::new(), "A patch description");
        let info = convert_search_result_to_batch_info(patch);
        assert!(info.cve_ids.is_empty());
        assert!(info.ghsa_ids.is_empty());
        assert_eq!(info.title, "A patch description");
        assert!(info.severity.is_none());
    }

    #[test]
    fn test_convert_multiple_vulns_picks_highest_severity() {
        let mut vulns = HashMap::new();
        vulns.insert(
            "GHSA-1111".into(),
            make_vuln("Medium vuln", "medium", vec!["CVE-2024-0001"]),
        );
        vulns.insert(
            "GHSA-2222".into(),
            make_vuln("Critical vuln", "critical", vec!["CVE-2024-0002"]),
        );
        let patch = make_patch(vulns, "desc");
        let info = convert_search_result_to_batch_info(patch);
        assert_eq!(info.severity, Some("critical".into()));
    }

    #[test]
    fn test_convert_all_moderate_vulns_report_moderate_severity() {
        // Regression: a patch whose vulns are all GHSA-`moderate` reported
        // `severity: None` — the moderate-blind order gave it rank 4, equal
        // to the `None` starting point, so the highest-severity tracker
        // never fired. Tokenless `scan` (public-proxy batch fallback) then
        // showed these patches with no severity at all.
        let mut vulns = HashMap::new();
        vulns.insert(
            "GHSA-1111".into(),
            make_vuln("Moderate vuln", "MODERATE", vec!["CVE-2024-0001"]),
        );
        let patch = make_patch(vulns, "desc");
        let info = convert_search_result_to_batch_info(patch);
        assert_eq!(
            info.severity,
            Some("MODERATE".into()),
            "all-moderate patch must report moderate, not None"
        );
    }

    #[test]
    fn test_convert_moderate_outranks_low() {
        // `moderate` (GHSA medium tier) must outrank `low`, so a
        // moderate+low patch reports `moderate` as its highest severity.
        let mut vulns = HashMap::new();
        vulns.insert(
            "GHSA-1111".into(),
            make_vuln("Low vuln", "low", vec!["CVE-2024-0001"]),
        );
        vulns.insert(
            "GHSA-2222".into(),
            make_vuln("Moderate vuln", "moderate", vec!["CVE-2024-0002"]),
        );
        let patch = make_patch(vulns, "desc");
        let info = convert_search_result_to_batch_info(patch);
        assert_eq!(info.severity, Some("moderate".into()));
    }

    #[test]
    fn test_convert_duplicate_cves_deduplicated() {
        let mut vulns = HashMap::new();
        vulns.insert(
            "GHSA-1111".into(),
            make_vuln("Vuln A", "high", vec!["CVE-2024-0001"]),
        );
        vulns.insert(
            "GHSA-2222".into(),
            make_vuln("Vuln B", "high", vec!["CVE-2024-0001"]),
        );
        let patch = make_patch(vulns, "desc");
        let info = convert_search_result_to_batch_info(patch);
        // Same CVE in both vulns should only appear once
        let cve_count = info
            .cve_ids
            .iter()
            .filter(|c| *c == "CVE-2024-0001")
            .count();
        assert_eq!(cve_count, 1);
    }

    #[test]
    fn test_convert_title_truncated_at_100() {
        let long_summary = "x".repeat(150);
        let mut vulns = HashMap::new();
        vulns.insert("GHSA-1111".into(), make_vuln(&long_summary, "high", vec![]));
        let patch = make_patch(vulns, "desc");
        let info = convert_search_result_to_batch_info(patch);
        // Should be 97 chars + "..." = 100 chars
        assert_eq!(info.title.len(), 100);
        assert!(info.title.ends_with("..."));
    }

    #[test]
    fn test_convert_title_unicode_truncation() {
        // Create a summary with multi-byte chars that would panic with byte slicing
        // Each emoji is 4 bytes, so 30 emojis = 120 bytes but only 30 chars
        let emoji_summary = "\u{1F600}".repeat(30);
        let mut vulns = HashMap::new();
        vulns.insert(
            "GHSA-1111".into(),
            make_vuln(&emoji_summary, "high", vec![]),
        );
        let patch = make_patch(vulns, "desc");
        // This should NOT panic (validates the UTF-8 truncation fix)
        let info = convert_search_result_to_batch_info(patch);
        assert!(!info.title.is_empty());

        // Also test with description fallback
        let patch2 = make_patch(HashMap::new(), &"\u{1F600}".repeat(120));
        let info2 = convert_search_result_to_batch_info(patch2);
        assert!(info2.title.ends_with("..."));
    }

    #[test]
    fn test_convert_title_falls_back_to_description() {
        let mut vulns = HashMap::new();
        vulns.insert("GHSA-1111".into(), make_vuln("", "high", vec![]));
        let patch = make_patch(vulns, "Fallback desc");
        let info = convert_search_result_to_batch_info(patch);
        assert_eq!(info.title, "Fallback desc");
    }

    #[test]
    fn test_convert_empty_summary_and_description() {
        let mut vulns = HashMap::new();
        vulns.insert("GHSA-1111".into(), make_vuln("", "high", vec![]));
        let patch = make_patch(vulns, "");
        let info = convert_search_result_to_batch_info(patch);
        assert!(info.title.is_empty());
    }

    #[test]
    fn test_convert_cves_and_ghsas_sorted() {
        let mut vulns = HashMap::new();
        vulns.insert(
            "GHSA-cccc".into(),
            make_vuln("V1", "high", vec!["CVE-2024-0003"]),
        );
        vulns.insert(
            "GHSA-aaaa".into(),
            make_vuln("V2", "high", vec!["CVE-2024-0001"]),
        );
        vulns.insert(
            "GHSA-bbbb".into(),
            make_vuln("V3", "high", vec!["CVE-2024-0002"]),
        );
        let patch = make_patch(vulns, "desc");
        let info = convert_search_result_to_batch_info(patch);
        // Both should be sorted alphabetically
        let mut sorted_cves = info.cve_ids.clone();
        sorted_cves.sort();
        assert_eq!(info.cve_ids, sorted_cves);
        let mut sorted_ghsas = info.ghsa_ids.clone();
        sorted_ghsas.sort();
        assert_eq!(info.ghsa_ids, sorted_ghsas);
    }

    // ── Group 7: urlencoding + SHA256 edge cases ─────────────────────

    #[test]
    fn test_urlencoding_unicode() {
        // Multi-byte UTF-8: 'é' = 0xC3 0xA9
        let encoded = urlencoding_encode("café");
        assert_eq!(encoded, "caf%C3%A9");
    }

    #[test]
    fn test_urlencoding_empty() {
        assert_eq!(urlencoding_encode(""), "");
    }

    #[test]
    fn test_urlencoding_all_safe_chars() {
        // Unreserved chars should pass through
        let safe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~";
        assert_eq!(urlencoding_encode(safe), safe);
    }

    #[test]
    fn test_urlencoding_slash_and_at() {
        assert_eq!(urlencoding_encode("/"), "%2F");
        assert_eq!(urlencoding_encode("@"), "%40");
    }

    #[test]
    fn test_sha256_uppercase_valid() {
        let upper = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
        assert!(is_hex(upper, 64));
    }

    #[test]
    fn test_sha256_65_chars_invalid() {
        let too_long = "a".repeat(65);
        assert!(!is_hex(&too_long, 64));
    }

    #[test]
    fn test_sha256_63_chars_invalid() {
        let too_short = "a".repeat(63);
        assert!(!is_hex(&too_short, 64));
    }

    #[test]
    fn test_sha256_empty_invalid() {
        assert!(!is_hex("", 64));
    }

    #[test]
    fn test_sha256_mixed_case_valid() {
        let mixed = "aAbBcCdDeEfF0123456789aAbBcCdDeEfF0123456789aAbBcCdDeEfF01234567";
        assert_eq!(mixed.len(), 64);
        assert!(is_hex(mixed, 64));
    }

    // ── UUID validation tests ───────────────────────────────────────

    #[test]
    fn test_is_uuid_shaped_accepts_standard_form() {
        assert!(is_uuid_shaped("80630680-4da6-45f9-bba8-b888e0ffd58c"));
        assert!(is_uuid_shaped("00000000-0000-0000-0000-000000000000"));
        // Uppercase hex is acceptable.
        assert!(is_uuid_shaped("ABCDEF01-2345-6789-ABCD-EF0123456789"));
    }

    #[test]
    fn test_is_uuid_shaped_rejects_malformed() {
        assert!(!is_uuid_shaped(""));
        assert!(!is_uuid_shaped("not-a-uuid"));
        // Wrong segment count.
        assert!(!is_uuid_shaped("80630680-4da6-45f9-bba8"));
        // Wrong length on first segment.
        assert!(!is_uuid_shaped("8063068-4da6-45f9-bba8-b888e0ffd58c"));
        // Non-hex character.
        assert!(!is_uuid_shaped("80630680-4da6-45f9-bba8-b888e0ffd58z"));
        // No dashes.
        assert!(!is_uuid_shaped("80630680xxxxx"));
    }

    // ── Token shape validation ─────────────────────────────────────────

    #[test]
    fn validate_token_shape_accepts_canonical_api_token() {
        // 7-char prefix + 44 random chars + 4-char `_api` suffix = 55 chars,
        // matching the server's SOCKET_TOKEN_REGEXP.
        let raw = format!("sktsec_{}_api", "x".repeat(44));
        assert_eq!(raw.len(), 55);
        assert!(validate_token_shape(&raw, TokenSource::Env).is_none());
    }

    #[test]
    fn validate_token_shape_accepts_agent_token() {
        let raw = format!("sktsec_{}_agent", "x".repeat(44));
        assert!(validate_token_shape(&raw, TokenSource::Env).is_none());
    }

    #[test]
    fn validate_token_shape_flags_sha512_hash() {
        let hash = "sha512-7aegAloeNsCqF1mpNL2J9MJ2dpIxQEwgKvXPml8XY2rrV2Za+\
                    bfj0yhG7RcqvqqLZ4iAH/drJjHjOqFkTGhddg==";
        let msg = validate_token_shape(hash, TokenSource::Env).expect("hash must be flagged");
        assert!(
            msg.contains("does not look like a Socket API token"),
            "missing core warning; got: {msg}"
        );
        assert!(
            msg.contains("SRI-format hash"),
            "missing sha-hash hint; got: {msg}"
        );
        assert!(
            msg.contains("sktsec_"),
            "warning must point users at the correct prefix; got: {msg}"
        );
        // Token preview must not leak the whole value.
        assert!(
            !msg.contains("7RcqvqqLZ4iAH"),
            "middle of the value must be redacted; got: {msg}"
        );
    }

    #[test]
    fn validate_token_shape_flags_too_short() {
        let msg = validate_token_shape("sktsec_abc_api", TokenSource::Env)
            .expect("short token must be flagged");
        assert!(msg.contains("does not look like a Socket API token"));
        assert!(!msg.contains("SRI-format hash"));
    }

    #[test]
    fn validate_token_shape_flags_missing_suffix() {
        let raw = format!("sktsec_{}", "x".repeat(50));
        assert!(validate_token_shape(&raw, TokenSource::Env).is_some());
    }

    #[test]
    fn validate_token_shape_names_the_token_source() {
        for (source, head) in [
            (TokenSource::Flag, "Warning: --api-token does not look like"),
            (
                TokenSource::Env,
                "Warning: SOCKET_API_TOKEN does not look like",
            ),
            (
                TokenSource::Config,
                "Warning: The socket-cli login token (`socket login`) does not look like",
            ),
        ] {
            let msg = validate_token_shape("sktsec_abc_api", source).expect("flagged");
            assert!(msg.starts_with(head), "{msg}");
        }
    }

    #[tokio::test]
    async fn network_error_detail_keeps_the_root_cause() {
        // A port that was just free: connecting is refused, deterministically.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let err = reqwest::Client::new()
            .get(format!("http://127.0.0.1:{port}/"))
            .send()
            .await
            .expect_err("nothing listens there");
        let top = err.to_string();
        let detail = network_error_detail(&err);
        assert!(detail.starts_with(&top), "{detail}");
        assert!(
            detail.len() > top.len(),
            "the cause chain must be appended: {detail}"
        );
        assert!(
            detail.to_lowercase().contains("refused"),
            "the actionable cause must survive: {detail}"
        );
        // No cause is repeated.
        let parts: Vec<&str> = detail.split(": ").collect();
        for (i, p) in parts.iter().enumerate() {
            assert!(!parts[i + 1..].contains(p), "{detail}");
        }
    }

    #[test]
    fn status_error_surfaces_the_json_message_not_the_raw_body() {
        let s500 = StatusCode::INTERNAL_SERVER_ERROR;
        assert_eq!(
            status_error(
                "API request failed with status",
                s500,
                r#"{"error":{"message":"Patch store unavailable"}}"#
            ),
            "API request failed with status 500: Patch store unavailable"
        );
        assert_eq!(
            status_error("x", StatusCode::BAD_REQUEST, r#"{"message":" bad purl "}"#),
            "x 400: bad purl"
        );
        assert_eq!(
            status_error("x", StatusCode::BAD_REQUEST, r#"{"error":"nope"}"#),
            "x 400: nope"
        );
        // Not our shape: the body itself, trimmed.
        assert_eq!(
            status_error("x", s500, "  upstream timeout\n"),
            "x 500: upstream timeout"
        );
        assert_eq!(
            status_error("x", s500, r#"{"error":{"code":7}}"#),
            r#"x 500: {"error":{"code":7}}"#
        );
        // Nothing to say: no dangling colon.
        assert_eq!(status_error("x", StatusCode::BAD_GATEWAY, " \n"), "x 502");
    }

    #[test]
    fn validate_token_shape_redacts_by_chars_not_bytes() {
        // Regression: the preview tail and the "(N chars)" count must be
        // measured in *characters*, not bytes: `token.len()` (bytes) would
        // over-report the length and mis-slice the "last 4 chars" tail.
        //
        // 1 multi-byte char ('é', 2 bytes) + 16 ASCII + "WXYZ" = 21 chars /
        // 22 bytes. Correct redaction keeps the last 4 chars ("WXYZ") and
        // reports 21 chars; the byte-based bug yielded "XYZ" and "22 chars".
        let token = format!("é{}WXYZ", "0123456789012345");
        assert_eq!(token.chars().count(), 21);
        assert_ne!(token.len(), token.chars().count(), "must be multi-byte");

        let msg = validate_token_shape(&token, TokenSource::Env)
            .expect("non-canonical token must be flagged");
        assert!(
            msg.contains("(21 chars)"),
            "length must be reported in characters; got: {msg}"
        );
        assert!(
            msg.contains("...WXYZ"),
            "redaction tail must be the last 4 *characters*; got: {msg}"
        );
        assert!(
            !msg.contains("(22 chars)"),
            "byte count must not leak into the char-labeled message; got: {msg}"
        );
    }

    // ── classify_auth_error: shared 401/403/429 classification ──────────
    //
    // Both transport paths (including `fetch_binary`) route through this
    // shared classifier, so an authenticated blob fetch that
    // 401s/403s is recognized by `is_fallback_candidate` and the auth→proxy
    // fallback fires. These pin its contract directly.

    #[test]
    fn classify_auth_error_maps_401_to_unauthorized() {
        let err = classify_auth_error(StatusCode::UNAUTHORIZED, false).expect("401 must classify");
        assert!(matches!(err, ApiError::Unauthorized(_)));
        assert!(
            is_fallback_candidate(&err),
            "401 must drive the proxy fallback"
        );
    }

    #[test]
    fn classify_auth_error_maps_403_to_forbidden_with_proxy_wording() {
        // Proxy path (use_public_proxy = true) → paid-subscriber hint.
        let proxy = classify_auth_error(StatusCode::FORBIDDEN, true).expect("403 classifies");
        assert!(matches!(proxy, ApiError::Forbidden(_)));
        assert!(
            is_fallback_candidate(&proxy),
            "403 must drive the proxy fallback"
        );
        assert!(
            proxy.to_string().contains("paid subscribers"),
            "proxy 403 must carry the paid-subscriber hint; got: {proxy}"
        );

        // Authenticated path (use_public_proxy = false) → org-access wording.
        let auth = classify_auth_error(StatusCode::FORBIDDEN, false).expect("403 classifies");
        assert!(
            auth.to_string().contains("organization"),
            "authenticated 403 must carry the org-access wording; got: {auth}"
        );
    }

    #[test]
    fn classify_auth_error_maps_429_to_rate_limited() {
        let err =
            classify_auth_error(StatusCode::TOO_MANY_REQUESTS, false).expect("429 must classify");
        assert!(matches!(err, ApiError::RateLimited(_)));
        // Rate limits are intentionally *not* a fallback candidate — they
        // surface as-is so the operator sees them.
        assert!(!is_fallback_candidate(&err));
    }

    #[test]
    fn classify_auth_error_returns_none_for_other_statuses() {
        // OK / 404 / 5xx are handled by the caller, not this classifier.
        assert!(classify_auth_error(StatusCode::OK, false).is_none());
        assert!(classify_auth_error(StatusCode::NOT_FOUND, false).is_none());
        assert!(classify_auth_error(StatusCode::INTERNAL_SERVER_ERROR, false).is_none());
        assert!(classify_auth_error(StatusCode::BAD_GATEWAY, true).is_none());
    }

    // ── is_batch_unsupported: legacy-proxy detection for POST /patch/batch ──
    //
    // The proxy-mode batch POST degrades to per-package GETs only when the
    // deployed proxy predates the endpoint. These pin the exact decision
    // table — the 400/503 body markers are a cross-repo contract with the
    // Socket API proxy (see `is_batch_unsupported` docs).

    #[test]
    fn is_batch_unsupported_falls_back_on_legacy_catch_all_400() {
        assert!(is_batch_unsupported(
            StatusCode::BAD_REQUEST,
            r#"{"error":"Unsupported endpoint","message":"Endpoint POST /patch/batch is not supported."}"#,
        ));
    }

    #[test]
    fn is_batch_unsupported_does_not_match_validation_400() {
        // Validation 400s are not "endpoint missing" — the caller still
        // degrades them to the per-package path (all-or-nothing batch
        // validation must not fail a whole scan over one exotic PURL),
        // but via the chunk-validation branch with its own log line.
        assert!(!is_batch_unsupported(
            StatusCode::BAD_REQUEST,
            r#"{"error":"Invalid PURL format"}"#,
        ));
        assert!(!is_batch_unsupported(StatusCode::BAD_REQUEST, ""));
    }

    #[test]
    fn is_batch_unsupported_falls_back_on_patch_api_disabled_503() {
        assert!(is_batch_unsupported(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"Service Unavailable","message":"Patch API is not configured on this server"}"#,
        ));
        // Over-capacity 503s surface instead of amplifying load via the
        // 10-concurrent per-package fallback.
        assert!(!is_batch_unsupported(
            StatusCode::SERVICE_UNAVAILABLE,
            "Service temporarily over capacity",
        ));
    }

    #[test]
    fn is_batch_unsupported_falls_back_on_missing_route_statuses() {
        assert!(is_batch_unsupported(StatusCode::NOT_FOUND, ""));
        assert!(is_batch_unsupported(StatusCode::METHOD_NOT_ALLOWED, ""));
    }

    #[test]
    fn is_batch_unsupported_never_matches_other_statuses() {
        for status in [
            StatusCode::OK,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
        ] {
            assert!(
                !is_batch_unsupported(status, "Unsupported endpoint"),
                "{status} must never trigger the legacy fallback"
            );
        }
    }

    #[test]
    fn batch_search_body_serializes_to_components_shape() {
        // Wire-contract pin: both the authenticated batch endpoint and the
        // proxy's POST /patch/batch expect the CycloneDX-style shape.
        let body = BatchSearchBody {
            components: vec![BatchComponent {
                purl: "pkg:npm/a@1".into(),
            }],
        };
        assert_eq!(
            serde_json::to_string(&body).unwrap(),
            r#"{"components":[{"purl":"pkg:npm/a@1"}]}"#
        );
    }

    #[test]
    fn looks_like_token_hash_recognizes_sri_prefixes() {
        assert!(looks_like_token_hash("sha256-abc"));
        assert!(looks_like_token_hash("sha384-abc"));
        assert!(looks_like_token_hash("sha512-abc"));
        assert!(!looks_like_token_hash("sktsec_xxx_api"));
        assert!(!looks_like_token_hash("hello"));
        assert!(!looks_like_token_hash(""));
    }

    // ── binary_url: proxy override must reach blob fetches ──
    //
    // `fetch_binary` must use the client's configured `api_url`, not
    // re-derive the proxy base from `SOCKET_PROXY_URL`/default, so a
    // `--proxy-url` override (which sets `api_url` but no env var) reaches
    // downloads as well as searches.

    fn proxy_client(api_url: &str) -> ApiClient {
        ApiClient::new(ApiClientOptions {
            api_url: api_url.into(),
            api_token: None,
            route: ApiRoute::Proxy,
        })
    }

    #[test]
    fn binary_url_proxy_uses_configured_api_url() {
        let client = proxy_client("https://custom.proxy.example");
        let (url, use_auth) = client.binary_url("blob", "deadbeef");
        assert!(!use_auth);
        assert_eq!(url, "https://custom.proxy.example/patch/blob/deadbeef");
    }

    #[test]
    fn binary_url_proxy_trims_trailing_slash() {
        // `new()` trims the trailing slash on api_url; binary_url also trims
        // defensively so the path never ends up with a doubled separator.
        let client = proxy_client("https://custom.proxy.example/");
        assert_eq!(
            client.binary_url("blob", "x").0,
            "https://custom.proxy.example/patch/blob/x"
        );
    }

    #[test]
    fn binary_url_authenticated_uses_org_path() {
        let client = ApiClient::new(ApiClientOptions {
            api_url: "https://api.socket.dev".into(),
            api_token: Some("sktsec_x_api".into()),
            route: ApiRoute::org("my-org"),
        });
        let (url, use_auth) = client.binary_url("blob", "deadbeef");
        assert!(use_auth);
        assert_eq!(
            url,
            "https://api.socket.dev/v0/orgs/my-org/patches/blob/deadbeef"
        );
    }

    // ── vendor_package_url: package-reference POST target ───────────────
    //
    // Regression (pre-route): an authenticated client *without* an org slug
    // built the proxy route on the auth host's `api_url`, a path that host
    // does not serve. A token whose org cannot be resolved now yields a
    // proxy client whose `api_url` is the proxy host.

    #[tokio::test]
    #[serial_test::serial]
    async fn vendor_package_url_after_failed_org_resolution_targets_proxy_host() {
        let _env = isolate_org_resolution_env();
        let (client, _) = get_api_client_with_overrides(ApiClientEnvOverrides {
            api_url: Some("http://127.0.0.1:1".into()),
            api_token: Some("sktsec_x_api".into()),
            proxy_url: Some("https://proxy.example.test/".into()),
            ..ApiClientEnvOverrides::default()
        })
        .await;
        let (url, use_auth) = client.vendor_package_url(None);
        assert!(!use_auth, "no org → unauthenticated proxy request");
        assert_eq!(url, "https://proxy.example.test/patch/package");
    }

    #[test]
    fn vendor_package_url_proxy_client_uses_configured_api_url() {
        // A public-proxy client's api_url IS the proxy — an explicit
        // `--proxy-url` override must be honored, not re-read from env.
        let client = proxy_client("https://custom.proxy.example");
        let (url, use_auth) = client.vendor_package_url(None);
        assert!(!use_auth);
        assert_eq!(url, "https://custom.proxy.example/patch/package");
    }

    #[test]
    fn vendor_package_url_authenticated_uses_org_path() {
        let client = ApiClient::new(ApiClientOptions {
            api_url: "https://api.socket.dev".into(),
            api_token: Some("sktsec_x_api".into()),
            route: ApiRoute::org("my-org"),
        });
        let (url, use_auth) = client.vendor_package_url(None);
        assert!(use_auth);
        assert_eq!(url, "https://api.socket.dev/v0/orgs/my-org/patches/package");
    }

    /// A vendoring run that overrides the vendor service's host reads a
    /// patch's record from that host, where it reads the patch's
    /// reference, and never from the API host it was given. Without the
    /// override the record is the API host's.
    #[tokio::test]
    async fn vendor_patch_summary_is_asked_of_the_vendor_url() {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        const UUID: &str = "0c0ffee0-0000-4000-8000-000000000001";
        let (api, vendor) = (MockServer::start().await, MockServer::start().await);
        let record = serde_json::json!({
            "uuid": UUID, "purl": "pkg:gem/nokogiri@1.19.3?platform=arm64-darwin",
            "publishedAt": "2026-01-01T00:00:00Z", "files": {}, "vulnerabilities": {},
            "description": "", "license": "MIT", "tier": "free"
        });
        Mock::given(method("GET"))
            .and(path(format!("/v0/orgs/my-org/patches/view/{UUID}")))
            .and(query_param("include_blobs", "false"))
            .respond_with(ResponseTemplate::new(200).set_body_json(record))
            .mount(&vendor)
            .await;
        let client = ApiClient::new(ApiClientOptions {
            api_url: api.uri(),
            api_token: Some("sktsec_x_api".into()),
            route: ApiRoute::org("my-org"),
        });
        let overridden = format!("{}/", vendor.uri());
        let read = client
            .fetch_vendor_patch_summary(UUID, Some(&overridden))
            .await
            .unwrap();
        assert_eq!(read.map(|view| view.uuid).as_deref(), Some(UUID));
        assert!(api.received_requests().await.unwrap().is_empty());

        let read = client.fetch_vendor_patch_summary(UUID, None).await.unwrap();
        assert!(read.is_none(), "the API host has no such record");
        assert_eq!(api.received_requests().await.unwrap().len(), 1);
        assert_eq!(vendor.received_requests().await.unwrap().len(), 1);
    }

    #[test]
    fn vendor_package_url_vendor_url_overrides_base() {
        // The staging override wins for both routes.
        let auth = ApiClient::new(ApiClientOptions {
            api_url: "https://api.socket.dev".into(),
            api_token: Some("sktsec_x_api".into()),
            route: ApiRoute::org("my-org"),
        });
        assert_eq!(
            auth.vendor_package_url(Some("http://localhost:9099/")).0,
            "http://localhost:9099/v0/orgs/my-org/patches/package"
        );
        let no_org = proxy_client("https://patches-api.socket.dev");
        assert_eq!(
            no_org.vendor_package_url(Some("http://localhost:9099")).0,
            "http://localhost:9099/patch/package"
        );
    }

    // ── select_org_slug: deterministic org selection ────────────────────

    fn org(slug: &str) -> crate::api::types::OrganizationInfo {
        crate::api::types::OrganizationInfo {
            id: format!("id-{slug}"),
            name: Some(slug.to_string()),
            image: None,
            plan: "free".into(),
            slug: slug.into(),
        }
    }

    #[test]
    fn select_org_slug_errors_when_empty() {
        assert!(matches!(select_org_slug(vec![]), Err(ApiError::Other(_))));
    }

    #[test]
    fn select_org_slug_returns_sole_org() {
        assert_eq!(select_org_slug(vec![org("acme")]).unwrap(), "acme");
    }

    #[test]
    fn select_org_slug_is_deterministic_for_multiple() {
        // Regardless of the (HashMap-derived) input order, the
        // lexicographically-first slug is chosen so repeated runs agree.
        let a = select_org_slug(vec![org("zeta"), org("alpha"), org("mid")]).unwrap();
        let b = select_org_slug(vec![org("mid"), org("zeta"), org("alpha")]).unwrap();
        assert_eq!(a, "alpha");
        assert_eq!(b, "alpha");
    }

    // ── assemble_batch_from_individual: proxy-fallback aggregation ──────

    fn search_response(
        purl: &str,
        can_access_paid_patches: bool,
        patch_uuids: &[&str],
    ) -> SearchResponse {
        SearchResponse {
            patches: patch_uuids
                .iter()
                .map(|uuid| PatchSearchResult {
                    uuid: (*uuid).into(),
                    purl: purl.into(),
                    published_at: "2024-01-01".into(),
                    description: "desc".into(),
                    license: "MIT".into(),
                    tier: "free".into(),
                    vulnerabilities: HashMap::new(),
                })
                .collect(),
            can_access_paid_patches,
        }
    }

    #[test]
    fn assemble_batch_collects_patches_per_purl() {
        let results = vec![
            (
                "pkg:npm/a@1".to_string(),
                Some(search_response("pkg:npm/a@1", false, &["uuid-a"])),
            ),
            (
                "pkg:npm/b@1".to_string(),
                Some(search_response(
                    "pkg:npm/b@1",
                    false,
                    &["uuid-b1", "uuid-b2"],
                )),
            ),
        ];
        let batch = assemble_batch_from_individual(results);
        assert_eq!(batch.packages.len(), 2);
        assert!(!batch.can_access_paid_patches);
        let a = batch
            .packages
            .iter()
            .find(|p| p.purl == "pkg:npm/a@1")
            .unwrap();
        assert_eq!(a.patches.len(), 1);
        let b = batch
            .packages
            .iter()
            .find(|p| p.purl == "pkg:npm/b@1")
            .unwrap();
        assert_eq!(b.patches.len(), 2);
    }

    #[test]
    fn assemble_batch_skips_refused_and_empty_responses() {
        // None = the service refused the purl; an empty patch list
        // contributes no package.
        let results = vec![
            ("pkg:npm/err@1".to_string(), None),
            (
                "pkg:npm/empty@1".to_string(),
                Some(search_response("pkg:npm/empty@1", false, &[])),
            ),
            (
                "pkg:npm/ok@1".to_string(),
                Some(search_response("pkg:npm/ok@1", false, &["uuid-ok"])),
            ),
        ];
        let batch = assemble_batch_from_individual(results);
        // Only the package with at least one patch is listed.
        assert_eq!(batch.packages.len(), 1);
        assert_eq!(batch.packages[0].purl, "pkg:npm/ok@1");
    }

    #[test]
    fn assemble_batch_aggregates_paid_flag_across_all_responses() {
        // OR-aggregation: any response with the flag set flips the aggregate.
        let results = vec![
            (
                "pkg:npm/a@1".to_string(),
                Some(search_response("pkg:npm/a@1", false, &["uuid-a"])),
            ),
            (
                "pkg:npm/b@1".to_string(),
                Some(search_response("pkg:npm/b@1", true, &["uuid-b"])),
            ),
        ];
        let batch = assemble_batch_from_individual(results);
        assert!(batch.can_access_paid_patches);
    }

    #[test]
    fn assemble_batch_keeps_paid_flag_from_empty_patch_response() {
        // Regression: the capability flag must survive even when the response
        // that carries it has *no* patches. The empty-patch response must not
        // be listed as a package, but its `canAccessPaidPatches: true` must
        // still flip the aggregate flag — a fused skip would have dropped it.
        let results = vec![
            (
                "pkg:npm/free@1".to_string(),
                Some(search_response("pkg:npm/free@1", false, &["uuid-free"])),
            ),
            (
                "pkg:npm/paid-only@1".to_string(),
                Some(search_response("pkg:npm/paid-only@1", true, &[])),
            ),
        ];
        let batch = assemble_batch_from_individual(results);
        assert!(
            batch.can_access_paid_patches,
            "paid-access flag from an empty-patch response was dropped"
        );
        // The empty-patch package must not appear in the listing.
        assert_eq!(batch.packages.len(), 1);
        assert_eq!(batch.packages[0].purl, "pkg:npm/free@1");
    }

    // ── convert: title selection is deterministic ───────────────────────

    #[test]
    fn test_convert_title_deterministic_across_iteration_order() {
        // Two vulns, each with a non-empty summary. The title must always be
        // drawn from the lexicographically-first GHSA id so the value is
        // stable across runs (HashMap iteration order is not).
        let mut vulns = HashMap::new();
        vulns.insert("GHSA-zzzz".into(), make_vuln("Z summary", "high", vec![]));
        vulns.insert("GHSA-aaaa".into(), make_vuln("A summary", "high", vec![]));
        let patch = make_patch(vulns, "desc");
        let info = convert_search_result_to_batch_info(patch);
        assert_eq!(info.title, "A summary");
    }
}

#[cfg(test)]
mod vendor_package_tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{body_partial_json, method, path};
    use wiremock::{Match, Mock, MockServer, Request, ResponseTemplate};

    const UUID: &str = "11111111-1111-1111-1111-111111111111";
    const SERVE_PATH: &str = "/patch/npm/lodash/4.17.21/tok/uuid/lodash-4.17.21.tgz";
    const TARBALL: &[u8] = b"prebuilt deterministic tarball bytes";

    /// Matches a request that carries NO `Authorization` header — proves the
    /// proxy POST and the grant-tokenized serve GET never leak the bearer.
    struct NoAuthorizationHeader;
    impl Match for NoAuthorizationHeader {
        fn matches(&self, request: &Request) -> bool {
            !request.headers.contains_key("authorization")
        }
    }

    fn auth_client(uri: String) -> ApiClient {
        ApiClient::new(ApiClientOptions {
            api_url: uri,
            api_token: Some("sktsec_token_placeholder_value_api".into()),
            route: ApiRoute::org("acme"),
        })
    }

    fn proxy_client(uri: String) -> ApiClient {
        ApiClient::new(ApiClientOptions {
            api_url: uri,
            api_token: None,
            route: ApiRoute::Proxy,
        })
    }

    /// A `granted` body whose tarball artifact points at `serve_url`.
    fn granted_body(serve_url: &str, sha512: &str) -> serde_json::Value {
        json!({
            "results": {
                UUID: {
                    "status": "granted",
                    "url": serve_url,
                    "purl": "pkg:npm/lodash@4.17.21",
                    "artifacts": [{
                        "kind": "tarball",
                        "url": serve_url,
                        "contentType": "application/gzip",
                        "sizeBytes": TARBALL.len(),
                        "integrity": { "sha512": sha512, "sha1": "deadbeef" }
                    }]
                }
            }
        })
    }

    async fn mount_status(server: &MockServer, status: &str) {
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: { "status": status, "url": null, "artifacts": [] } }
            })))
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn granted_authenticated_downloads_and_returns_bytes() {
        let server = MockServer::start().await;
        let serve_url = format!("{}{SERVE_PATH}", server.uri());
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .and(body_partial_json(
                json!({ "uuids": [UUID], "gemBuilds": true }),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(granted_body(&serve_url, "sha512-ABC123==")),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(SERVE_PATH))
            .and(NoAuthorizationHeader)
            .respond_with(ResponseTemplate::new(200).set_body_bytes(TARBALL.to_vec()))
            .expect(1)
            .mount(&server)
            .await;

        let outcome = auth_client(server.uri())
            .fetch_vendor_package(UUID, false, None, None)
            .await;
        match outcome {
            VendorServiceOutcome::Ready(pkg) => {
                assert_eq!(pkg.tarball, TARBALL);
                assert_eq!(pkg.integrity_sri, "sha512-ABC123==");
                assert_eq!(pkg.source_url, serve_url);
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn proxy_path_posts_to_patch_route_without_auth_and_forces_free_only() {
        let server = MockServer::start().await;
        let serve_url = format!("{}{SERVE_PATH}", server.uri());
        Mock::given(method("POST"))
            .and(path("/patch/package"))
            .and(NoAuthorizationHeader)
            .and(body_partial_json(
                json!({ "uuids": [UUID], "freeOnly": true, "gemBuilds": true }),
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(granted_body(&serve_url, "sha512-ZZ==")),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(SERVE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(TARBALL.to_vec()))
            .expect(1)
            .mount(&server)
            .await;

        // free_only=true (public-proxy contract).
        let outcome = proxy_client(server.uri())
            .fetch_vendor_package(UUID, true, None, None)
            .await;
        assert!(matches!(outcome, VendorServiceOutcome::Ready(_)));
    }

    #[tokio::test]
    async fn bare_sha512_is_normalized_to_sri() {
        let server = MockServer::start().await;
        let serve_url = format!("{}{SERVE_PATH}", server.uri());
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(granted_body(&serve_url, "BAREB64==")),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(SERVE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(TARBALL.to_vec()))
            .mount(&server)
            .await;

        match auth_client(server.uri())
            .fetch_vendor_package(UUID, false, None, None)
            .await
        {
            VendorServiceOutcome::Ready(pkg) => assert_eq!(pkg.integrity_sri, "sha512-BAREB64=="),
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn patch_server_url_rewrites_the_download_host() {
        let server = MockServer::start().await;
        // The server bakes an UNREACHABLE host into the URL; --patch-server-url
        // redirects the GET at the mock while preserving the path.
        let baked = format!("https://patch.socket.dev{SERVE_PATH}");
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(granted_body(&baked, "sha512-AA==")),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(SERVE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(TARBALL.to_vec()))
            .expect(1)
            .mount(&server)
            .await;

        let outcome = auth_client(server.uri())
            .fetch_vendor_package(UUID, false, None, Some(&server.uri()))
            .await;
        match outcome {
            VendorServiceOutcome::Ready(pkg) => {
                assert!(pkg.source_url.starts_with(&server.uri()), "host rewritten");
                assert!(pkg.source_url.ends_with(SERVE_PATH), "path preserved");
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn pending_build_status_skips_download_and_is_pending() {
        let server = MockServer::start().await;
        mount_status(&server, "pending_build").await;
        // No GET mock mounted: a download attempt would 404 the server's
        // catch-all (no mock) — but more importantly we never get there.
        let outcome = auth_client(server.uri())
            .fetch_vendor_package(UUID, false, None, None)
            .await;
        assert!(matches!(outcome, VendorServiceOutcome::Pending));
    }

    #[tokio::test]
    async fn serve_408_is_pending() {
        let server = MockServer::start().await;
        let serve_url = format!("{}{SERVE_PATH}", server.uri());
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(granted_body(&serve_url, "sha512-AA==")),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(SERVE_PATH))
            .respond_with(ResponseTemplate::new(408))
            .mount(&server)
            .await;
        let outcome = auth_client(server.uri())
            .fetch_vendor_package(UUID, false, None, None)
            .await;
        assert!(matches!(outcome, VendorServiceOutcome::Pending));
    }

    #[tokio::test]
    async fn terminal_statuses_are_unavailable() {
        for status in ["build_failed", "withdrawn", "not_found"] {
            let server = MockServer::start().await;
            mount_status(&server, status).await;
            let outcome = auth_client(server.uri())
                .fetch_vendor_package(UUID, false, None, None)
                .await;
            assert!(
                matches!(outcome, VendorServiceOutcome::Unavailable(_)),
                "status {status} must be Unavailable",
            );
        }
    }

    #[tokio::test]
    async fn forbidden_status_is_failed() {
        let server = MockServer::start().await;
        mount_status(&server, "forbidden").await;
        let outcome = auth_client(server.uri())
            .fetch_vendor_package(UUID, false, None, None)
            .await;
        assert!(matches!(
            outcome,
            VendorServiceOutcome::Failed(ApiError::Forbidden(_))
        ));
    }

    #[tokio::test]
    async fn serve_404_and_403_and_5xx_map_correctly() {
        // 404 → Unavailable
        for (code, expect_failed) in [(404u16, false), (410, false), (403, true), (503, true)] {
            let server = MockServer::start().await;
            let serve_url = format!("{}{SERVE_PATH}", server.uri());
            Mock::given(method("POST"))
                .and(path("/v0/orgs/acme/patches/package"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(granted_body(&serve_url, "sha512-AA==")),
                )
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(SERVE_PATH))
                .respond_with(ResponseTemplate::new(code))
                .mount(&server)
                .await;
            let outcome = auth_client(server.uri())
                .fetch_vendor_package(UUID, false, None, None)
                .await;
            if expect_failed {
                assert!(
                    matches!(outcome, VendorServiceOutcome::Failed(_)),
                    "serve {code} must be Failed",
                );
            } else {
                assert!(
                    matches!(outcome, VendorServiceOutcome::Unavailable(_)),
                    "serve {code} must be Unavailable",
                );
            }
        }
    }

    #[tokio::test]
    async fn no_tarball_artifact_is_unavailable() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: {
                    "status": "granted",
                    "url": null,
                    "artifacts": [{ "kind": "yarn-berry-zip", "url": "https://x/y.zip",
                                    "integrity": { "yarnBerry10c0": "10c0/abc" } }]
                }}
            })))
            .mount(&server)
            .await;
        let outcome = auth_client(server.uri())
            .fetch_vendor_package(UUID, false, None, None)
            .await;
        assert!(matches!(outcome, VendorServiceOutcome::Unavailable(_)));
    }

    #[tokio::test]
    async fn tarball_without_sha512_is_unavailable() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: {
                    "status": "granted",
                    "url": "https://x/y.tgz",
                    "artifacts": [{ "kind": "tarball", "url": "https://x/y.tgz",
                                    "integrity": { "sha1": "deadbeef" } }]
                }}
            })))
            .mount(&server)
            .await;
        let outcome = auth_client(server.uri())
            .fetch_vendor_package(UUID, false, None, None)
            .await;
        assert!(matches!(outcome, VendorServiceOutcome::Unavailable(_)));
    }

    #[tokio::test]
    async fn invalid_uuid_is_failed_without_network() {
        // No server: an early UUID-shape rejection must not make any request.
        let client = auth_client("http://127.0.0.1:1".into());
        let outcome = client
            .fetch_vendor_package("not-a-uuid", false, None, None)
            .await;
        assert!(matches!(
            outcome,
            VendorServiceOutcome::Failed(ApiError::InvalidHash(_))
        ));
    }

    /// The request a host's provider gets says what the engine needs:
    /// the list of each gem's builds, and the snapshots of the patches it
    /// asks about, in any case of the uuid, left out when there is none.
    #[test]
    fn the_provider_request_asks_for_gem_builds_and_presents_the_snapshots() {
        const OTHER: &str = "22222222-2222-4222-8222-222222222222";
        let uuids = [UUID.to_string()];
        let held: GemSnapshotKeys = [
            (UUID.to_uppercase(), "9f3c01".to_string()),
            (OTHER.to_string(), "4a".to_string()),
        ]
        .into();
        assert_eq!(
            provider_references_request(&uuids, &held),
            json!({
                "uuids": [UUID],
                "gemBuilds": true,
                "gemSnapshotKeys": { UUID.to_uppercase(): "9f3c01" },
            })
        );
        assert_eq!(
            provider_references_request(&uuids, &GemSnapshotKeys::new()),
            json!({ "uuids": [UUID], "gemBuilds": true })
        );
    }

    // ── fetch_vendor_reference(s) (a gem's platform builds) ────────────

    /// A gem patch's reference read without a download: its archive and
    /// stub as artifacts to fetch later, and the platform gems its
    /// registry lists, each with the patch of its patched build.
    #[tokio::test]
    async fn vendor_reference_reads_the_artifacts_and_the_gem_builds() {
        const BUILD: &str = "22222222-2222-4222-8222-222222222222";
        let server = MockServer::start().await;
        let gem_url = format!("{}/patch/gem/a.gem", server.uri());
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: {
                    "status": "granted",
                    "url": gem_url,
                    "artifacts": [
                        { "kind": "tarball", "integrity": { "sha512": "sha512-GEM==" } },
                        { "kind": "gem-stub-gemspec", "url": "https://x/a.gemspec",
                          "integrity": { "sha512": "STUB==" } },
                        { "kind": "gem-stub-gemspec", "url": null,
                          "integrity": { "sha512": "sha512-NOURL==" } }
                    ],
                    "registryOverride": {
                        "kind": "rubygems-compact-index",
                        "indexUrl": "https://x/patch-registry/gem/t/u/s/2",
                        "identifiers": {
                            "name": "a", "version": "1.0.0",
                            "gemBuilds": [
                                { "platform": "arm64-darwin",
                                  "gemChecksumSha256": "ab".repeat(32), "patchUuid": null },
                                { "platform": "x86_64-linux-gnu",
                                  "gemChecksumSha256": "cd".repeat(32), "patchUuid": BUILD }
                            ]
                        }
                    }
                }}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let outcome = auth_client(server.uri())
            .fetch_vendor_reference(UUID, false, None, None)
            .await;
        let VendorServiceOutcome::Ready(reference) = outcome else {
            panic!("expected Ready, got {outcome:?}");
        };
        // The archive takes the reference's top-level url when it has none
        // of its own; an artifact with no url is not listed.
        let archive = reference.archive.expect("the archive");
        assert_eq!(
            (archive.url.as_str(), archive.integrity_sri.as_str()),
            (gem_url.as_str(), "sha512-GEM==")
        );
        let secondary: Vec<_> = reference
            .secondary
            .iter()
            .map(|a| (a.kind.as_str(), a.url.as_str(), a.integrity_sri.as_str()))
            .collect();
        assert_eq!(
            secondary,
            [("gem-stub-gemspec", "https://x/a.gemspec", "sha512-STUB==")]
        );
        let builds: Vec<_> = reference
            .gem_builds
            .as_deref()
            .expect("the list")
            .iter()
            .map(|b| (b.platform.as_str(), b.patch_uuid.as_deref()))
            .collect();
        assert_eq!(
            builds,
            [("arm64-darwin", None), ("x86_64-linux-gnu", Some(BUILD))]
        );
    }

    /// The references of several patches come from ONE request and are
    /// answered in the order asked, each by its own status; a uuid the
    /// response leaves out is a failure of that uuid alone. A request that
    /// fails is `Err`: nothing is known of any of them. A malformed uuid
    /// is refused before any request.
    #[tokio::test]
    async fn vendor_references_are_asked_for_in_one_request() {
        const A: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        const B: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        const C: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .and(body_partial_json(json!({ "uuids": [B, A, C] })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": {
                    A: { "status": "granted", "url": "https://x/a.gem",
                         "artifacts": [{ "kind": "tarball", "url": "https://x/a.gem",
                                         "integrity": { "sha512": "sha512-A==" } }] },
                    B: { "status": "pending_build", "url": null, "artifacts": [] }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
        let client = auth_client(server.uri());
        let uuids = [B.to_string(), A.to_string(), C.to_string()];
        let outcomes = client
            .fetch_vendor_references(&uuids, false, None, None)
            .await
            .expect("one answer for all three");
        assert_eq!(outcomes.len(), 3);
        assert!(matches!(outcomes[0], VendorServiceOutcome::Pending));
        match &outcomes[1] {
            VendorServiceOutcome::Ready(reference) => {
                let archive = reference.archive.as_ref().expect("the archive");
                assert_eq!(archive.url, "https://x/a.gem");
                assert!(reference.gem_builds.is_none());
            }
            other => panic!("expected Ready, got {other:?}"),
        }
        match &outcomes[2] {
            VendorServiceOutcome::Failed(ApiError::Other(msg)) => {
                assert!(msg.contains(C), "{msg}")
            }
            other => panic!("expected Failed, got {other:?}"),
        }

        let refused = client
            .fetch_vendor_references(&[A.to_string(), "not-a-uuid".into()], false, None, None)
            .await;
        assert!(
            matches!(refused, Err(ApiError::InvalidHash(_))),
            "{refused:?}"
        );

        let down = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&down)
            .await;
        let down_client = auth_client(down.uri()).with_vendor_retry(VendorRetryPolicy::none());
        let failed = down_client
            .fetch_vendor_references(&uuids, false, None, None)
            .await;
        assert!(failed.is_err(), "{failed:?}");
        assert_eq!(
            down_client.vendor_outage.load(Ordering::Relaxed),
            1,
            "the circuit breaker counts the failed request once"
        );
    }

    // ── fetch_registry_references (hosted-mode scan resolution) ────────

    /// `fetch_registry_references` with no UUIDs must return an empty map
    /// with zero I/O — the client points at a closed port, so a regression
    /// that fires the POST surfaces as `Err(Network)`, never a vacuous pass
    /// (this guards the offline-scan contract: crawler output can be empty).
    #[tokio::test]
    async fn fetch_registry_references_empty_uuids_makes_no_request() {
        let map = proxy_client("http://127.0.0.1:1".into())
            .fetch_registry_references(&[], &GemSnapshotKeys::new())
            .await
            .expect("empty input is a local no-op, never a network call");
        assert!(map.is_empty());
    }

    /// Matches a request whose JSON body has NO `freeOnly` key at all.
    /// `fetch_registry_references` omits it (`skip_serializing_if`) on
    /// every route — unlike `request_vendor_package`, which forces
    /// `freeOnly: true` on the proxy — so this pins the wire shape.
    struct BodyLacksFreeOnlyKey;
    impl Match for BodyLacksFreeOnlyKey {
        fn matches(&self, request: &Request) -> bool {
            serde_json::from_slice::<serde_json::Value>(&request.body)
                .map(|v| v.get("freeOnly").is_none())
                .unwrap_or(false)
        }
    }

    /// The anonymous hosted-mode `scan` route: `fetch_registry_references`
    /// on a public-proxy client POSTs `/patch/package` with no bearer and
    /// no `freeOnly` key, and returns the UUID → reference map.
    #[tokio::test]
    async fn fetch_registry_references_proxy_route_posts_anonymously() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/patch/package"))
            .and(NoAuthorizationHeader)
            .and(BodyLacksFreeOnlyKey)
            // Every reference request asks for the complete list of a
            // gem's builds: the service answers one without the flag as
            // a release that knows no such list expects.
            .and(body_partial_json(
                json!({ "uuids": [UUID], "gemBuilds": true }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: { "status": "granted", "url": null, "artifacts": [] } }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let map = proxy_client(server.uri())
            .fetch_registry_references(&[UUID.to_string()], &GemSnapshotKeys::new())
            .await
            .expect("proxy package-reference resolution must succeed");
        assert_eq!(map.len(), 1);
        assert_eq!(map[UUID].status, "granted");
    }

    /// The endpoint rejects more than [`MAX_REFERENCE_BATCH`] uuids per
    /// request (400), so a larger scan goes out in capped chunks whose
    /// results are merged.
    #[tokio::test]
    async fn fetch_registry_references_chunks_at_the_endpoint_cap() {
        struct EchoGranted;
        impl wiremock::Respond for EchoGranted {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let uuids = body["uuids"].as_array().unwrap();
                if uuids.len() > MAX_REFERENCE_BATCH {
                    return ResponseTemplate::new(400);
                }
                let results: serde_json::Map<String, serde_json::Value> = uuids
                    .iter()
                    .map(|u| {
                        (
                            u.as_str().unwrap().to_string(),
                            json!({ "status": "granted", "url": null, "artifacts": [] }),
                        )
                    })
                    .collect();
                ResponseTemplate::new(200).set_body_json(json!({ "results": results }))
            }
        }
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/patch/package"))
            .respond_with(EchoGranted)
            .expect(2)
            .mount(&server)
            .await;
        let uuids: Vec<String> = (0..=MAX_REFERENCE_BATCH)
            .map(|i| format!("{i:08x}-0000-4000-8000-{i:012x}"))
            .collect();
        let map = proxy_client(server.uri())
            .fetch_registry_references(&uuids, &GemSnapshotKeys::new())
            .await
            .expect("chunked resolution succeeds");
        assert_eq!(map.len(), uuids.len());
    }

    // ── fetch_vendor_package grant / artifact edge arms ───────────────

    /// Forward-compat contract: an unrecognized vendor status must degrade
    /// to `Unavailable` (local-build fallback under `auto`), naming the
    /// status — never crash or hard-fail.
    #[tokio::test]
    async fn unknown_vendor_status_is_unavailable_naming_the_status() {
        let server = MockServer::start().await;
        mount_status(&server, "shipped_to_mars").await;
        let outcome = auth_client(server.uri())
            .fetch_vendor_package(UUID, false, None, None)
            .await;
        match outcome {
            VendorServiceOutcome::Unavailable(reason) => assert!(
                reason.contains("unknown status `shipped_to_mars`"),
                "reason must name the unknown status, got: {reason}"
            ),
            other => panic!("expected Unavailable, got {other:?}"),
        }
    }

    /// A `granted` result carrying a sha512-bearing tarball artifact but NO
    /// download URL anywhere (artifact url null, top-level url null) is a
    /// malformed service response → `Unavailable`, not a crash.
    #[tokio::test]
    async fn granted_without_any_download_url_is_unavailable() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: {
                    "status": "granted",
                    "url": null,
                    "artifacts": [{ "kind": "tarball", "url": null,
                                    "integrity": { "sha512": "sha512-AA==" } }]
                }}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let outcome = auth_client(server.uri())
            .fetch_vendor_package(UUID, false, None, None)
            .await;
        match outcome {
            VendorServiceOutcome::Unavailable(reason) => {
                assert!(reason.contains("no download url"), "got: {reason}")
            }
            other => panic!("expected Unavailable, got {other:?}"),
        }
    }

    /// A typo'd `--patch-server-url` must surface as `Failed` (hard error
    /// under `service`, operator-visible under `auto`) — a distinct outcome
    /// from `Unavailable` — and must not attempt any download.
    #[tokio::test]
    async fn malformed_patch_server_url_is_failed_before_any_download() {
        let server = MockServer::start().await;
        let baked = format!("https://patch.socket.dev{SERVE_PATH}");
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(granted_body(&baked, "sha512-AA==")),
            )
            .expect(1)
            .mount(&server)
            .await;
        // No GET mock mounted: the rewrite fails before step 2.
        let outcome = auth_client(server.uri())
            .fetch_vendor_package(UUID, false, None, Some("not a url"))
            .await;
        match outcome {
            VendorServiceOutcome::Failed(ApiError::Other(msg)) => {
                assert!(msg.contains("malformed --patch-server-url"), "got: {msg}")
            }
            other => panic!("expected Failed(Other), got {other:?}"),
        }
        let reqs = server
            .received_requests()
            .await
            .expect("wiremock must record received requests");
        assert_eq!(
            reqs.len(),
            1,
            "the failed rewrite must not attempt the download GET"
        );
    }

    /// A 200 whose results map lacks the requested UUID (server answered
    /// for a different uuid / empty map) is a service-contract violation →
    /// `Failed(Other)` naming the missing uuid.
    #[tokio::test]
    async fn missing_uuid_in_package_response_is_failed() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "results": {} })))
            .expect(1)
            .mount(&server)
            .await;
        let outcome = auth_client(server.uri())
            .fetch_vendor_package(UUID, false, None, None)
            .await;
        match outcome {
            VendorServiceOutcome::Failed(ApiError::Other(msg)) => assert!(
                msg.contains(&format!("package response missing a result for {UUID}")),
                "got: {msg}"
            ),
            other => panic!("expected Failed(Other), got {other:?}"),
        }
    }

    /// A 401 on the grant POST classifies as `Unauthorized` — the variant
    /// `is_fallback_candidate` keys on — so the hosted-get auth→proxy
    /// fallback stays wired for the vendor flow.
    #[tokio::test]
    async fn grant_401_is_failed_unauthorized_and_fallback_candidate() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&server)
            .await;
        let outcome = auth_client(server.uri())
            .fetch_vendor_package(UUID, false, None, None)
            .await;
        match outcome {
            VendorServiceOutcome::Failed(err) => {
                assert!(matches!(err, ApiError::Unauthorized(_)), "got {err:?}");
                assert!(
                    is_fallback_candidate(&err),
                    "grant 401 must remain an auth→proxy fallback candidate"
                );
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    /// A 401 to an authenticated request is remembered on the client and
    /// on its clones, whichever kind of request met it: here the package
    /// reference POST, which the JSON reader never sees. A 403 is about
    /// one patch and is not remembered, and neither is a 401 of the public
    /// proxy, which is sent no credential.
    #[tokio::test]
    async fn a_refused_credential_is_remembered_whichever_request_met_it() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v0/orgs/acme/patches/view/{UUID}")))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/patch/view/{UUID}")))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;

        let client = auth_client(server.uri());
        let clone = client.clone();
        let forbidden = client.fetch_patch_summary(UUID).await;
        assert!(matches!(forbidden, Err(ApiError::Forbidden(_))));
        assert!(!client.credential_refused(), "a 403 is about one patch");
        let proxy = proxy_client(server.uri());
        let unauthorized = proxy.fetch_patch_summary(UUID).await;
        assert!(matches!(unauthorized, Err(ApiError::Unauthorized(_))));
        assert!(!proxy.credential_refused(), "the proxy is sent none");

        let outcome = client.fetch_vendor_package(UUID, false, None, None).await;
        assert!(matches!(
            outcome,
            VendorServiceOutcome::Failed(ApiError::Unauthorized(_))
        ));
        assert!(client.credential_refused() && clone.credential_refused());
    }

    /// Secondary (non-tarball) artifact edge arms: an entry missing its
    /// sha512 is skipped, one whose URL can't be host-rewritten is skipped
    /// (Err → continue), and the survivor gets its host rewritten at
    /// `--patch-server-url` with its bare sha512 normalized to SRI form —
    /// the fields the gem stub-gemspec flow depends on.
    #[tokio::test]
    async fn secondary_artifacts_skip_unusable_and_rewrite_host() {
        let server = MockServer::start().await;
        let baked_tarball = format!("https://patch.socket.dev{SERVE_PATH}");
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: {
                    "status": "granted",
                    "url": null,
                    "artifacts": [
                        { "kind": "tarball", "url": baked_tarball,
                          "integrity": { "sha512": "sha512-AA==" } },
                        // Survivor: host rewritten + bare sha512 → SRI.
                        { "kind": "gem-stub-gemspec",
                          "url": "https://patch.socket.dev/patch/gem/x/stub.gemspec",
                          "integrity": { "sha512": "BARE==" } },
                        // No sha512 → skipped.
                        { "kind": "gem-stub-gemspec",
                          "url": "https://patch.socket.dev/x2",
                          "integrity": { "sha1": "aa" } },
                        // Unrewritable URL → skipped (Err → continue).
                        { "kind": "gem-stub-gemspec", "url": "::not-a-url",
                          "integrity": { "sha512": "CC==" } }
                    ]
                }}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(SERVE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(TARBALL.to_vec()))
            .expect(1)
            .mount(&server)
            .await;

        let outcome = auth_client(server.uri())
            .fetch_vendor_package(UUID, false, None, Some(&server.uri()))
            .await;
        match outcome {
            VendorServiceOutcome::Ready(pkg) => {
                assert_eq!(
                    pkg.secondary_artifacts.len(),
                    1,
                    "exactly the sha512-bearing rewritable secondary survives: {:?}",
                    pkg.secondary_artifacts
                );
                let s = &pkg.secondary_artifacts[0];
                assert_eq!(s.kind, "gem-stub-gemspec");
                assert!(
                    s.url.starts_with(&server.uri()),
                    "secondary host must be rewritten at --patch-server-url: {}",
                    s.url
                );
                assert!(
                    s.url.ends_with("/patch/gem/x/stub.gemspec"),
                    "secondary path preserved: {}",
                    s.url
                );
                assert_eq!(s.integrity_sri, "sha512-BARE==", "bare sha512 → SRI");
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    // ── download_artifact (promised-secondary fetch) arm mapping ──────

    /// The SSRF/file-scheme guard: `download_artifact` refuses a
    /// non-http(s) URL outright with zero I/O (closed-port client), and the
    /// refusal flows through the `Failed` passthrough arm.
    #[tokio::test]
    async fn download_artifact_refuses_non_http_url_without_io() {
        let err = auth_client("http://127.0.0.1:1".into())
            .download_artifact("file:///etc/passwd")
            .await
            .expect_err("file: URLs must be refused");
        match err {
            ApiError::Other(msg) => {
                assert!(
                    msg.contains("refusing non-http(s) artifact URL"),
                    "got: {msg}"
                );
                assert!(
                    msg.contains("file:///etc/passwd"),
                    "must name the refused URL: {msg}"
                );
            }
            other => panic!("expected Other, got {other:?}"),
        }
    }

    /// The artifact errors quote the grant URL redacted: neither the grant
    /// token nor userinfo reaches the error a caller shows.
    #[tokio::test]
    async fn download_artifact_errors_never_carry_a_credential() {
        const GRANT: &str = "grant-level";
        const UUID: &str = "7c8d9e0f-1a2b-4a1b-8c2d-3e4f5a6b7c8d";
        let grant_path = format!("/patch/pypi/a/1.0.0/{GRANT}/{UUID}/a.whl");
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(grant_path.as_str()))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let client = auth_client(server.uri());
        for url in [
            format!("ftp://u:pw@h.example{grant_path}"),
            format!(
                "{}{grant_path}",
                server.uri().replace("http://", "http://u:pw@")
            ),
        ] {
            let msg = match client.download_artifact(&url).await {
                Err(ApiError::Other(msg)) => msg,
                other => panic!("expected Other, got {other:?}"),
            };
            assert!(!msg.contains(GRANT) && !msg.contains("u:pw"), "{msg}");
            assert!(msg.contains(&format!("/<redacted>/{UUID}/")), "{msg}");
        }
    }

    /// A serve URL can answer with a redirect to another host (a patch
    /// registry may send a client to the upstream registry for a gem it
    /// has no patched build of). The download follows it, and the request
    /// to that host carries no `Referer`: the URL it came from holds the
    /// grant token.
    #[tokio::test]
    async fn download_artifact_follows_a_redirect_without_naming_the_grant_url() {
        const GRANT: &str = "grant-level";
        let registry = MockServer::start().await;
        let elsewhere = MockServer::start().await;
        let file = format!("/patch-registry/gem/{GRANT}/u/s/4f/gems/a-1.0.0-java.gem");
        Mock::given(method("GET"))
            .and(path(file.as_str()))
            .respond_with(ResponseTemplate::new(302).insert_header(
                "Location",
                format!("{}/gems/a.gem", elsewhere.uri()).as_str(),
            ))
            .mount(&registry)
            .await;
        Mock::given(method("GET"))
            .and(path("/gems/a.gem"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"upstream".to_vec()))
            .mount(&elsewhere)
            .await;
        let client = auth_client(registry.uri());
        let bytes = client
            .download_artifact(&format!("{}{file}", registry.uri()))
            .await
            .expect("the redirect is followed");
        assert_eq!(bytes, b"upstream");
        let received = elsewhere.received_requests().await.unwrap_or_default();
        let [request] = received.as_slice() else {
            panic!("one request to the other host: {received:?}");
        };
        assert!(
            request.headers.get("referer").is_none(),
            "the other host is told where the request came from: {:?}",
            request.headers
        );
        let sent = format!("{:?} {}", request.headers, request.url);
        assert!(!sent.contains(GRANT), "the grant token: {sent}");
    }

    /// Upstream's own gem of a patch registry is taken from that registry
    /// alone: a redirect it answers is not followed, and is the gem not
    /// being served. The file itself downloads as any artifact does.
    #[tokio::test]
    async fn download_registry_gem_follows_no_redirect() {
        let registry = MockServer::start().await;
        let elsewhere = MockServer::start().await;
        let redirected = "/patch-registry/gem/tok/u/s/4f/gems/a-1.0.0-java.gem";
        let relayed = "/patch-registry/gem/tok/u/s/4f/gems/a-1.0.0-x86_64-linux.gem";
        Mock::given(method("GET"))
            .and(path(redirected))
            .respond_with(ResponseTemplate::new(302).insert_header(
                "Location",
                format!("{}/gems/a.gem", elsewhere.uri()).as_str(),
            ))
            .mount(&registry)
            .await;
        Mock::given(method("GET"))
            .and(path(relayed))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"upstream".to_vec()))
            .mount(&registry)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"elsewhere".to_vec()))
            .mount(&elsewhere)
            .await;
        let client = auth_client(registry.uri());
        let err = client
            .download_registry_gem(&format!("{}{redirected}", registry.uri()))
            .await
            .expect_err("a redirect is the gem not being served");
        assert!(err.to_string().contains("artifact not found"), "{err}");
        let asked = elsewhere.received_requests().await.unwrap_or_default();
        assert!(asked.is_empty(), "the redirect was followed: {asked:?}");
        let bytes = client
            .download_registry_gem(&format!("{}{relayed}", registry.uri()))
            .await
            .expect("the registry's own file");
        assert_eq!(bytes, b"upstream");

        // The client that follows redirects answers a redirect it cannot
        // follow (no `Location`) as it always did: a failed download, with
        // its status, and not a file that is not served.
        let odd = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(302))
            .mount(&odd)
            .await;
        let client = auth_client(odd.uri()).with_vendor_retry(VendorRetryPolicy::none());
        let err = client
            .download_artifact(&format!("{}/patch/gem/a.gem", odd.uri()))
            .await
            .expect_err("a redirect with nowhere to go");
        let said = err.to_string();
        assert!(
            said.contains("download failed with status") && !said.contains("artifact not found"),
            "{said}"
        );
    }

    /// A promised secondary that 404s must ERROR ("artifact not found"),
    /// and a still-building 408 maps to "artifact still building" — the
    /// arms encoding the no-soft-skip policy for promised artifacts.
    #[tokio::test]
    async fn download_artifact_maps_not_found_and_pending_to_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/gone"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/building"))
            .respond_with(ResponseTemplate::new(408))
            .expect(1)
            .mount(&server)
            .await;
        let client = auth_client(server.uri());

        let gone = client
            .download_artifact(&format!("{}/gone", server.uri()))
            .await
            .expect_err("a promised artifact that 404s must error, not soft-skip");
        assert!(
            matches!(&gone, ApiError::Other(m) if m.contains("artifact not found")),
            "got: {gone:?}"
        );

        let building = client
            .download_artifact(&format!("{}/building", server.uri()))
            .await
            .expect_err("a still-building artifact must error");
        assert!(
            matches!(&building, ApiError::Other(m) if m.contains("artifact still building")),
            "got: {building:?}"
        );
    }

    /// A transport failure on the serve GET maps to `ApiError::Network`
    /// (closed-port idiom — any success or hang here is the regression).
    #[tokio::test]
    async fn download_artifact_network_error_maps_to_network() {
        let err = auth_client("http://127.0.0.1:1".into())
            .download_artifact("http://127.0.0.1:1/x")
            .await
            .expect_err("closed port must be a network error");
        assert!(
            matches!(&err, ApiError::Network(m) if m.contains("Network error fetching vendor package")),
            "got: {err:?}"
        );
    }
}

#[cfg(test)]
mod vendor_retry_tests {
    //! Retry + circuit breaker for the vendoring service's two round trips.
    use super::*;
    use base64::Engine as _;
    use sha2::{Digest as _, Sha512};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const UUID_A: &str = "11111111-1111-4111-8111-111111111111";
    const UUID_B: &str = "22222222-2222-4222-8222-222222222222";
    const UUID_C: &str = "33333333-3333-4333-8333-333333333333";
    const POST_PATH: &str = "/v0/orgs/acme/patches/package";
    const SERVE: &str = "/serve/pkg.tgz";
    const BYTES: &[u8] = b"prebuilt bytes";

    /// A fast policy: three attempts, millisecond delays.
    fn fast() -> VendorRetryPolicy {
        VendorRetryPolicy {
            attempts: 3,
            base: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            ..VendorRetryPolicy::default()
        }
    }

    fn client(uri: &str, policy: VendorRetryPolicy) -> ApiClient {
        ApiClient::new(ApiClientOptions {
            api_url: uri.to_string(),
            api_token: Some("sktsec_placeholder_value_for_tests_api".into()),
            route: ApiRoute::org("acme"),
        })
        .with_vendor_retry(policy)
    }

    /// `download_artifact_first_attempt` settles exactly what
    /// `download_artifact` would return on its first attempt, and defers
    /// (one request, no backoff) wherever `download_artifact` would retry —
    /// unless the policy has no retry to give, where it settles.
    #[tokio::test]
    async fn first_attempt_settles_or_defers_like_download_artifact() {
        let server = MockServer::start().await;
        for (route, status) in [("/ok", 200), ("/gone", 404), ("/busy", 429), ("/down", 503)] {
            Mock::given(method("GET"))
                .and(path(route))
                .respond_with(ResponseTemplate::new(status).set_body_bytes(BYTES.to_vec()))
                .mount(&server)
                .await;
        }
        let url = |route: &str| format!("{}{route}", server.uri());
        let retrying = client(&server.uri(), fast());

        let ok = retrying.download_artifact_first_attempt(&url("/ok")).await;
        assert_eq!(ok.expect("200 settles").expect("200 is Ok"), BYTES);
        let gone = retrying
            .download_artifact_first_attempt(&url("/gone"))
            .await
            .expect("404 is terminal, so it settles")
            .expect_err("404 is an error");
        let full = retrying
            .download_artifact(&url("/gone"))
            .await
            .expect_err("404 is an error");
        assert_eq!(gone.to_string(), full.to_string());
        for route in ["/busy", "/down"] {
            assert!(
                retrying
                    .download_artifact_first_attempt(&url(route))
                    .await
                    .is_err(),
                "{route} is retried by download_artifact, so it defers"
            );
        }
        let gets = |route: &'static str| {
            let server = &server;
            async move {
                server
                    .received_requests()
                    .await
                    .unwrap_or_default()
                    .iter()
                    .filter(|r| r.url.path() == route)
                    .count()
            }
        };
        assert_eq!(gets("/busy").await, 1, "a deferral makes one request");
        assert_eq!(gets("/down").await, 1, "a deferral makes one request");

        let single = client(&server.uri(), VendorRetryPolicy::none());
        let settled = single
            .download_artifact_first_attempt(&url("/down"))
            .await
            .expect("with no retry budget the first attempt is final")
            .expect_err("503 is an error");
        let full = single
            .download_artifact(&url("/down"))
            .await
            .expect_err("503 is an error");
        assert_eq!(settled.to_string(), full.to_string());
    }

    /// A deferral RESUMES the budget: a first attempt plus
    /// `download_artifact_resuming` costs the host exactly the requests one
    /// `download_artifact` costs — never the deferred attempt plus a fresh
    /// budget, which would give a flapping host one extra try and turn the
    /// serial loop's failure into a success.
    #[tokio::test]
    async fn resuming_a_deferral_spends_one_budget_not_two() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/down"))
            .respond_with(ResponseTemplate::new(503).set_body_bytes(BYTES.to_vec()))
            .mount(&server)
            .await;
        let url = format!("{}/down", server.uri());
        let gets = || async {
            server
                .received_requests()
                .await
                .unwrap_or_default()
                .iter()
                .filter(|r| r.url.path() == "/down")
                .count()
        };
        let client = client(&server.uri(), fast());

        let whole = client.download_artifact(&url).await.expect_err("503");
        let serial = gets().await;
        assert_eq!(serial, fast().attempts as usize, "the policy's attempts");

        let deferred = client
            .download_artifact_first_attempt(&url)
            .await
            .expect_err("503 defers");
        let resumed = client
            .download_artifact_resuming(&url, deferred)
            .await
            .expect_err("503");
        assert_eq!(resumed.to_string(), whole.to_string(), "same final error");
        assert_eq!(
            gets().await - serial,
            serial,
            "the split download costs the same budget as the whole one"
        );
    }

    fn granted(server: &MockServer, uuid: &str) -> ResponseTemplate {
        let url = format!("{}{SERVE}", server.uri());
        let sri = format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(Sha512::digest(BYTES))
        );
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": { uuid: { "status": "granted", "url": url,
                "artifacts": [{ "kind": "tarball", "url": url,
                                "integrity": { "sha512": sri } }] } }
        }))
    }

    async fn mount_serve(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path(SERVE))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(BYTES.to_vec()))
            .mount(server)
            .await;
    }

    /// `n` responses of `status` on the POST, then (optionally) a grant.
    async fn mount_post_failures_then(server: &MockServer, status: u16, n: u64, then_grant: bool) {
        Mock::given(method("POST"))
            .and(path(POST_PATH))
            .respond_with(ResponseTemplate::new(status))
            .up_to_n_times(n)
            .with_priority(1)
            .mount(server)
            .await;
        if then_grant {
            Mock::given(method("POST"))
                .and(path(POST_PATH))
                .respond_with(granted(server, UUID_A))
                .with_priority(2)
                .mount(server)
                .await;
        }
    }

    async fn posts(server: &MockServer) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method == wiremock::http::Method::POST)
            .count()
    }

    #[tokio::test]
    async fn post_503_twice_then_200_is_ready_after_three_requests() {
        let server = MockServer::start().await;
        mount_post_failures_then(&server, 503, 2, true).await;
        mount_serve(&server).await;
        let outcome = client(&server.uri(), fast())
            .fetch_vendor_package(UUID_A, false, None, None)
            .await;
        assert!(
            matches!(outcome, VendorServiceOutcome::Ready(ref p) if p.tarball == BYTES),
            "{outcome:?}"
        );
        assert_eq!(posts(&server).await, 3);
    }

    #[tokio::test]
    async fn post_503_three_times_is_failed_after_three_requests() {
        let server = MockServer::start().await;
        mount_post_failures_then(&server, 503, 3, false).await;
        let outcome = client(&server.uri(), fast())
            .fetch_vendor_package(UUID_A, false, None, None)
            .await;
        assert!(
            matches!(outcome, VendorServiceOutcome::Failed(_)),
            "{outcome:?}"
        );
        assert_eq!(posts(&server).await, 3);
    }

    #[tokio::test]
    async fn every_retryable_status_is_retried() {
        for status in [429u16, 500, 502, 503, 504] {
            let server = MockServer::start().await;
            mount_post_failures_then(&server, status, 1, true).await;
            mount_serve(&server).await;
            let outcome = client(&server.uri(), fast())
                .fetch_vendor_package(UUID_A, false, None, None)
                .await;
            assert!(
                matches!(outcome, VendorServiceOutcome::Ready(_)),
                "{status}: {outcome:?}"
            );
            assert_eq!(posts(&server).await, 2, "{status}");
        }
    }

    #[tokio::test]
    async fn get_502_then_200_is_ready() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(POST_PATH))
            .respond_with(granted(&server, UUID_A))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(SERVE))
            .respond_with(ResponseTemplate::new(502))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(SERVE))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(BYTES.to_vec()))
            .with_priority(2)
            .mount(&server)
            .await;
        let outcome = client(&server.uri(), fast())
            .fetch_vendor_package(UUID_A, false, None, None)
            .await;
        assert!(
            matches!(outcome, VendorServiceOutcome::Ready(ref p) if p.tarball == BYTES),
            "{outcome:?}"
        );
        assert_eq!(
            posts(&server).await,
            1,
            "the POST is not repeated for a GET retry"
        );
    }

    #[tokio::test]
    async fn transport_errors_are_retried() {
        // A closed port: every attempt is a connect error.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let uri = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let c = client(&uri, fast());
        let outcome = c.fetch_vendor_package(UUID_A, false, None, None).await;
        assert!(
            matches!(outcome, VendorServiceOutcome::Failed(ApiError::Network(_))),
            "{outcome:?}"
        );
        // A transport failure counts toward the breaker.
        assert_eq!(c.vendor_outage.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn terminal_statuses_are_never_retried() {
        // POST side: auth and other 4xx.
        for status in [401u16, 403, 400, 404] {
            let server = MockServer::start().await;
            mount_post_failures_then(&server, status, 10, false).await;
            let _ = client(&server.uri(), fast())
                .fetch_vendor_package(UUID_A, false, None, None)
                .await;
            assert_eq!(posts(&server).await, 1, "POST {status}");
        }
        // GET side: 404/410 (terminal miss), 408 (pending), 403 (auth).
        for status in [404u16, 410, 408, 403] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path(POST_PATH))
                .respond_with(granted(&server, UUID_A))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(SERVE))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;
            let outcome = client(&server.uri(), fast())
                .fetch_vendor_package(UUID_A, false, None, None)
                .await;
            let gets = server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.method == wiremock::http::Method::GET)
                .count();
            assert_eq!(gets, 1, "GET {status}: {outcome:?}");
        }
    }

    #[tokio::test]
    async fn malformed_200_is_not_retried() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(POST_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
            .mount(&server)
            .await;
        let c = client(&server.uri(), fast());
        let outcome = c.fetch_vendor_package(UUID_A, false, None, None).await;
        assert!(
            matches!(outcome, VendorServiceOutcome::Failed(ApiError::Parse(_))),
            "{outcome:?}"
        );
        assert_eq!(posts(&server).await, 1);
        assert_eq!(
            c.vendor_outage.load(Ordering::Relaxed),
            0,
            "not an availability failure"
        );
    }

    /// `Retry-After` is honored (the pause is at least the header's second,
    /// far above the 1ms base) and capped at `max_delay`.
    #[tokio::test]
    async fn retry_after_is_honored_and_capped() {
        let honoring = VendorRetryPolicy {
            attempts: 2,
            base: Duration::from_millis(1),
            max_delay: Duration::from_secs(5),
            ..VendorRetryPolicy::default()
        };
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(POST_PATH))
            .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "1"))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(POST_PATH))
            .respond_with(granted(&server, UUID_A))
            .with_priority(2)
            .mount(&server)
            .await;
        mount_serve(&server).await;
        let started = std::time::Instant::now();
        let outcome = client(&server.uri(), honoring)
            .fetch_vendor_package(UUID_A, false, None, None)
            .await;
        assert!(
            matches!(outcome, VendorServiceOutcome::Ready(_)),
            "{outcome:?}"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(950),
            "{:?}",
            started.elapsed()
        );

        // Retry-After: 30 with a 20ms cap retries almost immediately.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(POST_PATH))
            .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "30"))
            .mount(&server)
            .await;
        let capped = VendorRetryPolicy {
            attempts: 2,
            base: Duration::from_millis(1),
            max_delay: Duration::from_millis(20),
            ..VendorRetryPolicy::default()
        };
        let started = std::time::Instant::now();
        let _ = client(&server.uri(), capped)
            .fetch_vendor_package(UUID_A, false, None, None)
            .await;
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(posts(&server).await, 2);
    }

    /// A policy whose attempts time out after `timeout`.
    fn timing_out(timeout: Duration) -> VendorRetryPolicy {
        VendorRetryPolicy {
            attempts: 2,
            attempt_timeout: timeout,
            body_timeout: timeout,
            ..fast()
        }
    }

    /// A stalled POST fails the attempt at the per-attempt timeout (and is
    /// retried as a transport failure), so the step's latency is bounded by
    /// attempts × timeout + backoff instead of hanging.
    #[tokio::test]
    async fn stalled_post_times_out_per_attempt_and_is_retried() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(POST_PATH))
            .respond_with(granted(&server, UUID_A).set_delay(Duration::from_secs(30)))
            .mount(&server)
            .await;
        let started = std::time::Instant::now();
        let outcome = client(&server.uri(), timing_out(Duration::from_millis(200)))
            .fetch_vendor_package(UUID_A, false, None, None)
            .await;
        assert!(
            matches!(outcome, VendorServiceOutcome::Failed(ApiError::Network(_))),
            "{outcome:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(posts(&server).await, 2, "the timed-out attempt is retried");
    }

    /// A response can stall after its successful headers arrive. Keep the
    /// transport classification and retry hint while reading package JSON.
    #[tokio::test]
    async fn stalled_post_json_body_is_network_and_retried() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&requests);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let count = Arc::clone(&count);
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buffer = [0u8; 4096];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buffer[..n]),
                        }
                    }
                    count.fetch_add(1, Ordering::Relaxed);
                    if socket
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 100\r\n\r\n{")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    while let Ok(n) = socket.read(&mut buffer).await {
                        if n == 0 {
                            return;
                        }
                    }
                });
            }
        });
        for proxy in [false, true] {
            let before = requests.load(Ordering::Relaxed);
            let api = ApiClient::new(ApiClientOptions {
                api_url: uri.clone(),
                api_token: (!proxy).then(|| "tok".into()),
                route: if proxy {
                    ApiRoute::Proxy
                } else {
                    ApiRoute::org("org")
                },
            })
            .with_vendor_retry(VendorRetryPolicy {
                attempts: 2,
                ..fast()
            })
            .with_api_timeouts(ApiTimeouts {
                connect: Duration::from_secs(5),
                read: Duration::from_millis(100),
            });
            let (error, retryable) = tokio::time::timeout(
                Duration::from_secs(10),
                api.request_vendor_references(&[UUID_A.to_string()], false, None),
            )
            .await
            .expect("body read must be bounded")
            .expect_err("partial JSON body must fail");
            assert!(
                matches!(&error, ApiError::Network(msg) if msg.contains("timed out")),
                "{error:?}"
            );
            assert!(retryable, "body timeout keeps the retry hint");
            // The client can give up on an attempt before this
            // single-threaded runtime polls the server task that reads and
            // counts its request (a starved runner fires the 100 ms timer
            // first). The request bytes are already in the socket buffer,
            // so wait for the server to count both attempts.
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while requests.load(Ordering::Relaxed) - before < 2
                && std::time::Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(requests.load(Ordering::Relaxed) - before, 2);
        }
    }

    /// The archive GET's response headers are bounded the same way.
    #[tokio::test]
    async fn stalled_get_times_out_per_attempt_and_is_retried() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(POST_PATH))
            .respond_with(granted(&server, UUID_A))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(SERVE))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(BYTES.to_vec())
                    .set_delay(Duration::from_secs(30)),
            )
            .mount(&server)
            .await;
        let started = std::time::Instant::now();
        let outcome = client(&server.uri(), timing_out(Duration::from_millis(200)))
            .fetch_vendor_package(UUID_A, false, None, None)
            .await;
        assert!(
            matches!(outcome, VendorServiceOutcome::Failed(ApiError::Network(_))),
            "{outcome:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
        let gets = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method == wiremock::http::Method::GET)
            .count();
        assert_eq!(gets, 2);
    }

    /// A raw HTTP server for the serve GET: connection `i` gets
    /// `responses[min(i, last)]` verbatim and is then closed. Returns the
    /// base URL and the connection counter.
    fn raw_serve(responses: Vec<Vec<u8>>) -> (String, Arc<AtomicU32>) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicU32::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let i = seen.fetch_add(1, Ordering::SeqCst) as usize;
                // Drain the request head.
                let mut buf = [0u8; 4096];
                let mut head = Vec::new();
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = stream.write_all(&responses[i.min(responses.len() - 1)]);
                let _ = stream.flush();
                drop(stream);
            }
        });
        (format!("http://{addr}"), count)
    }

    async fn mount_grant_to(server: &MockServer, serve_base: &str) {
        let url = format!("{serve_base}{SERVE}");
        let sri = format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(Sha512::digest(BYTES))
        );
        Mock::given(method("POST"))
            .and(path(POST_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": { UUID_A: { "status": "granted", "url": url,
                    "artifacts": [{ "kind": "tarball", "url": url,
                                    "integrity": { "sha512": sri } }] } }
            })))
            .mount(server)
            .await;
    }

    /// A body cut off mid-transfer (fewer bytes than `Content-Length`) is a
    /// transport failure: retried, and the second, whole body is Ready.
    #[tokio::test]
    async fn truncated_body_is_retried() {
        let mut cut = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            BYTES.len() + 90
        )
        .into_bytes();
        cut.extend_from_slice(&BYTES[..4]);
        let mut whole = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            BYTES.len()
        )
        .into_bytes();
        whole.extend_from_slice(BYTES);
        let (base, conns) = raw_serve(vec![cut, whole]);
        let server = MockServer::start().await;
        mount_grant_to(&server, &base).await;
        let outcome = client(&server.uri(), fast())
            .fetch_vendor_package(UUID_A, false, None, None)
            .await;
        assert!(
            matches!(outcome, VendorServiceOutcome::Ready(ref p) if p.tarball == BYTES),
            "{outcome:?}"
        );
        assert_eq!(conns.load(Ordering::SeqCst), 2);
    }

    /// A size-cap breach is not retried: the same bytes would breach it
    /// again.
    #[tokio::test]
    async fn cap_breach_is_not_retried() {
        let over = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_VENDOR_PACKAGE_BYTES + 1
        )
        .into_bytes();
        let (base, conns) = raw_serve(vec![over]);
        let server = MockServer::start().await;
        mount_grant_to(&server, &base).await;
        let outcome = client(&server.uri(), fast())
            .fetch_vendor_package(UUID_A, false, None, None)
            .await;
        assert!(
            matches!(outcome, VendorServiceOutcome::Failed(ApiError::Other(ref m))
                if *m == format!("vendor package exceeds the {MAX_VENDOR_PACKAGE_BYTES}-byte limit")),
            "{outcome:?}"
        );
        assert_eq!(conns.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn delay_is_exponential_jittered_and_capped() {
        let p = VendorRetryPolicy::default();
        assert_eq!(p.attempts, 3);
        // Midpoint jitter (0.5) is the nominal exponential value.
        assert_eq!(p.delay(1, None, 0.5), Duration::from_millis(400));
        assert_eq!(p.delay(2, None, 0.5), Duration::from_millis(800));
        // ±25%.
        assert_eq!(p.delay(1, None, 0.0), Duration::from_millis(300));
        assert!(p.delay(1, None, 0.999_999) < Duration::from_millis(500));
        // Capped at max_delay.
        assert_eq!(p.delay(10, None, 0.5), Duration::from_secs(4));
        // Retry-After wins, under the cap.
        assert_eq!(
            p.delay(1, Some(Duration::from_secs(2)), 0.5),
            Duration::from_secs(2)
        );
        assert_eq!(
            p.delay(1, Some(Duration::from_secs(60)), 0.5),
            Duration::from_secs(4)
        );
        assert_eq!(VendorRetryPolicy::none().attempts, 1);
    }

    /// Two uuids exhaust their retries; the third makes NO request and
    /// fails fast. A later success resets the breaker.
    #[tokio::test]
    async fn breaker_opens_after_two_exhausted_fetches_and_resets_on_success() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(POST_PATH))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let c = client(&server.uri(), fast());
        for uuid in [UUID_A, UUID_B] {
            let o = c.fetch_vendor_package(uuid, false, None, None).await;
            assert!(matches!(o, VendorServiceOutcome::Failed(_)), "{o:?}");
        }
        assert_eq!(posts(&server).await, 6);
        let o = c.fetch_vendor_package(UUID_C, false, None, None).await;
        match o {
            VendorServiceOutcome::Failed(ApiError::Other(msg)) => {
                assert!(
                    msg.contains(
                        "not attempted: the service failed for the previous 2 packages in this run"
                    ),
                    "{msg}"
                )
            }
            other => panic!("expected the breaker's Failed, got {other:?}"),
        }
        assert_eq!(posts(&server).await, 6, "the open breaker makes no request");
        // Clones share the breaker (one run, one count).
        let clone = c.clone();
        assert!(matches!(
            clone.fetch_vendor_package(UUID_C, false, None, None).await,
            VendorServiceOutcome::Failed(_)
        ));
        assert_eq!(posts(&server).await, 6);

        // A success resets it.
        c.vendor_outage.store(1, Ordering::Relaxed);
        server.reset().await;
        Mock::given(method("POST"))
            .and(path(POST_PATH))
            .respond_with(granted(&server, UUID_A))
            .mount(&server)
            .await;
        mount_serve(&server).await;
        assert!(matches!(
            c.fetch_vendor_package(UUID_A, false, None, None).await,
            VendorServiceOutcome::Ready(_)
        ));
        assert_eq!(c.vendor_outage.load(Ordering::Relaxed), 0);
    }

    /// An advisory reference read is ONE request, whatever the retry
    /// policy, and stands outside the breaker: its failures are not
    /// counted and cannot open it, so the run's real requests are still
    /// made after any number of them, and its answer resets nothing. With
    /// the breaker already open it asks nothing. A service that accepts
    /// the request and never answers costs the bound of the read, not the
    /// ladder's attempts.
    #[tokio::test]
    async fn an_advisory_reference_read_is_one_attempt_outside_the_breaker() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(POST_PATH))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let c = client(&server.uri(), fast());
        for uuid in [UUID_A, UUID_B, UUID_C] {
            let o = c.fetch_vendor_reference_once(uuid, false, None, None).await;
            assert!(matches!(o, VendorServiceOutcome::Failed(_)), "{o:?}");
        }
        assert_eq!(posts(&server).await, 3, "one request each, never retried");
        assert_eq!(c.vendor_outage_count(), 0, "not counted");
        // The run's real request is made, with its ladder, and counted.
        let o = c.fetch_vendor_reference(UUID_A, false, None, None).await;
        assert!(
            matches!(&o, VendorServiceOutcome::Failed(e) if !e.to_string().contains("not attempted")),
            "{o:?}"
        );
        assert_eq!(posts(&server).await, 6);
        assert_eq!(c.vendor_outage_count(), 1);
        // An open breaker: the service is down for this run.
        c.vendor_outage
            .store(VENDOR_BREAKER_THRESHOLD, Ordering::Relaxed);
        let o = c
            .fetch_vendor_reference_once(UUID_B, false, None, None)
            .await;
        assert!(matches!(o, VendorServiceOutcome::Failed(_)), "{o:?}");
        assert_eq!(posts(&server).await, 6, "nothing is asked");

        // An answer changes the count no more than a failure does.
        c.vendor_outage.store(1, Ordering::Relaxed);
        server.reset().await;
        Mock::given(method("POST"))
            .and(path(POST_PATH))
            .respond_with(granted(&server, UUID_A))
            .mount(&server)
            .await;
        let o = c
            .fetch_vendor_reference_once(UUID_A, false, None, None)
            .await;
        assert!(matches!(o, VendorServiceOutcome::Ready(_)), "{o:?}");
        assert_eq!(c.vendor_outage_count(), 1);

        // No answer at all: the read gives up at its own bound.
        server.reset().await;
        Mock::given(method("POST"))
            .and(path(POST_PATH))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(120)))
            .mount(&server)
            .await;
        let started = std::time::Instant::now();
        let o = c
            .fetch_vendor_reference_once(UUID_A, false, None, None)
            .await;
        let took = started.elapsed();
        assert!(
            matches!(&o, VendorServiceOutcome::Failed(e) if e.to_string().contains("no answer within")),
            "{o:?}"
        );
        assert!(
            took >= ADVISORY_REFERENCE_TIMEOUT && took < ADVISORY_REFERENCE_TIMEOUT * 3,
            "{took:?}"
        );
        assert_eq!(c.vendor_outage_count(), 1);
    }

    /// Pending / Unavailable answers prove the service is up: they reset
    /// the count, so an isolated failure never opens the breaker.
    #[tokio::test]
    async fn non_failure_answers_reset_the_breaker() {
        for status in ["pending_build", "not_found"] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path(POST_PATH))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "results": { UUID_A: { "status": status, "url": null, "artifacts": [] } }
                })))
                .mount(&server)
                .await;
            let c = client(&server.uri(), fast());
            c.vendor_outage.store(1, Ordering::Relaxed);
            let _ = c.fetch_vendor_package(UUID_A, false, None, None).await;
            assert_eq!(c.vendor_outage.load(Ordering::Relaxed), 0, "{status}");
        }
    }

    /// The server's HTTP-date `Retry-After` and the clock reading 2 s
    /// before it.
    const RETRY_DATE: &str = "Fri, 27 Mar 2026 19:12:42 GMT";

    /// A client on `policy` whose retry hooks read "now" as 2 s before
    /// [`RETRY_DATE`] and record each backoff instead of sleeping.
    fn hooked(
        uri: &str,
        policy: VendorRetryPolicy,
        seed: u64,
    ) -> (ApiClient, Arc<std::sync::Mutex<Vec<Duration>>>) {
        let now = crate::api::date::parse_timestamp_secs(RETRY_DATE).unwrap() - 2;
        let slept = Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = Arc::clone(&slept);
        let hooks = RetryHooks {
            sleep: Arc::new(move |d| {
                record.lock().unwrap().push(d);
                Box::pin(async {})
            }),
            now_unix_secs: Arc::new(move || now),
            jitter_seed: seed,
            ..RetryHooks::default()
        };
        let c = client(uri, policy).with_api_retry(ApiRetryPolicy::default(), hooks);
        (c, slept)
    }

    /// A policy whose cap (10 s) leaves a 2 s `Retry-After` uncapped.
    fn roomy() -> VendorRetryPolicy {
        VendorRetryPolicy {
            max_delay: Duration::from_secs(10),
            ..fast()
        }
    }

    /// Answer `route` once with `status` and an HTTP-date `Retry-After`,
    /// then with `then`.
    async fn mount_once_then(
        server: &MockServer,
        verb: &str,
        route: &str,
        status: u16,
        then: ResponseTemplate,
    ) {
        Mock::given(method(verb))
            .and(path(route))
            .respond_with(ResponseTemplate::new(status).insert_header("retry-after", RETRY_DATE))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(server)
            .await;
        Mock::given(method(verb))
            .and(path(route))
            .respond_with(then)
            .with_priority(2)
            .mount(server)
            .await;
    }

    /// Every vendor-service retry path (the reference POST, the archive
    /// GET, the capped artifact GET, and a deferred artifact GET resumed)
    /// waits out an HTTP-date `Retry-After` through `api::retry`: 2 s, not
    /// the policy's millisecond backoff. Before the shared parser, each
    /// read delta-seconds only and backed off 1-5 ms here.
    #[tokio::test]
    async fn every_vendor_retry_path_honors_an_http_date_retry_after() {
        let server = MockServer::start().await;
        mount_once_then(&server, "POST", POST_PATH, 429, granted(&server, UUID_A)).await;
        let bytes = || ResponseTemplate::new(200).set_body_bytes(BYTES.to_vec());
        for route in ["/archive", "/capped", "/deferred"] {
            mount_once_then(&server, "GET", route, 503, bytes()).await;
        }
        let url = |route: &str| format!("{}{route}", server.uri());

        let (c, slept) = hooked(&server.uri(), roomy(), 7);
        c.request_vendor_references(&[UUID_A.to_string()], false, None)
            .await
            .expect("the retry after the 429 succeeds");
        assert_eq!(
            *slept.lock().unwrap(),
            [Duration::from_secs(2)],
            "reference POST"
        );

        let (c, slept) = hooked(&server.uri(), roomy(), 7);
        let got = c.download_artifact(&url("/archive")).await;
        assert_eq!(got.expect("the retry succeeds"), BYTES);
        assert_eq!(
            *slept.lock().unwrap(),
            [Duration::from_secs(2)],
            "archive GET"
        );

        let (c, slept) = hooked(&server.uri(), roomy(), 7);
        let got = PatchApi::download_artifact(&c, &url("/capped"), 1 << 20).await;
        assert_eq!(got.expect("the retry succeeds"), BYTES);
        assert_eq!(
            *slept.lock().unwrap(),
            [Duration::from_secs(2)],
            "capped artifact GET"
        );

        let (c, slept) = hooked(&server.uri(), roomy(), 7);
        let deferred = c
            .download_artifact_first_attempt(&url("/deferred"))
            .await
            .expect_err("a 503 defers");
        assert!(slept.lock().unwrap().is_empty(), "a deferral doesn't wait");
        let got = c
            .download_artifact_resuming(&url("/deferred"), deferred)
            .await;
        assert_eq!(got.expect("the resumed retry succeeds"), BYTES);
        assert_eq!(
            *slept.lock().unwrap(),
            [Duration::from_secs(2)],
            "resumed artifact GET"
        );
    }

    /// An HTTP-date `Retry-After` is still capped at the policy's
    /// `max_delay`, as delta-seconds always were.
    #[tokio::test]
    async fn an_http_date_retry_after_is_capped_at_max_delay() {
        let server = MockServer::start().await;
        mount_once_then(&server, "POST", POST_PATH, 503, granted(&server, UUID_A)).await;
        let (c, slept) = hooked(&server.uri(), fast(), 7);
        c.request_vendor_references(&[UUID_A.to_string()], false, None)
            .await
            .expect("the retry succeeds");
        assert_eq!(*slept.lock().unwrap(), [fast().max_delay]);
    }

    /// Without a `Retry-After`, the backoff's ±25% jitter comes from the
    /// hooks' seed: one seed replays the same waits, and every wait stays
    /// inside the policy's spread.
    #[tokio::test]
    async fn vendor_backoff_jitter_replays_from_the_hook_seed() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/down"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let policy = VendorRetryPolicy {
            attempts: 4,
            base: Duration::from_millis(400),
            max_delay: Duration::from_secs(10),
            ..VendorRetryPolicy::default()
        };
        let url = format!("{}/down", server.uri());
        let waits = |seed: u64| {
            let (uri, url) = (server.uri(), url.clone());
            async move {
                let (c, slept) = hooked(&uri, policy, seed);
                c.download_artifact(&url).await.expect_err("always 503");
                let waits = slept.lock().unwrap().clone();
                waits
            }
        };
        let a = waits(1).await;
        assert_eq!(a, waits(1).await, "one seed, one sequence");
        assert_ne!(a, waits(2).await, "another seed, other waits");
        assert_eq!(a.len(), 3);
        for (i, w) in a.iter().enumerate() {
            let nominal = policy.base * (1u32 << i);
            assert!(
                *w >= nominal.mul_f64(0.75) && *w < nominal.mul_f64(1.25),
                "retry {}: {w:?}",
                i + 1
            );
        }
    }
}

#[cfg(test)]
mod authenticated_batch_tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn auth_client(uri: String, slug: &str) -> ApiClient {
        ApiClient::new(ApiClientOptions {
            api_url: uri,
            api_token: Some("sktsec_token_placeholder_value_api".into()),
            route: ApiRoute::org(slug),
        })
    }

    /// A 404 from the authenticated batch COLLECTION route means the org
    /// slug is wrong (or the deployment lacks the route) — the server
    /// expresses "no patches" as 200 with empty `packages` — so it must
    /// surface as an error. Substituting an empty success would mask a
    /// typo'd `--org` / SOCKET_ORG_SLUG as a clean zero-patch scan.
    #[tokio::test]
    async fn authenticated_batch_404_is_an_error_not_empty_success() {
        let server = MockServer::start().await;
        // .expect(1): exactly one POST, no retry / per-package fallback.
        Mock::given(method("POST"))
            .and(path("/v0/orgs/typo-slug/patches/batch"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        let err = auth_client(server.uri(), "typo-slug")
            .search_patches_batch(&["pkg:npm/lodash@4.17.21".to_string()])
            .await
            .expect_err("a 404 on the authenticated batch route must not become an empty success");
        let msg = err.to_string();
        assert!(
            msg.contains("404") && msg.contains("typo-slug"),
            "error must name the status and the org slug: {msg}"
        );
        // A wrong org slug must surface, not silently downgrade the scan
        // to the public proxy's free-only patches.
        assert!(
            !is_fallback_candidate(&err),
            "batch 404 must not trigger the auth→proxy fallback: {msg}"
        );
    }

    /// Guard: the legitimate "no patches" shape (200 + empty packages)
    /// stays a success — only the 404 route-miss is an error.
    #[tokio::test]
    async fn authenticated_batch_200_empty_packages_is_success() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/batch"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "packages": [],
                "canAccessPaidPatches": true
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = auth_client(server.uri(), "acme")
            .search_patches_batch(&["pkg:npm/lodash@4.17.21".to_string()])
            .await
            .expect("200 with empty packages is the legitimate no-patches shape");
        assert!(result.packages.is_empty());
        assert!(result.can_access_paid_patches);
    }
}

#[cfg(test)]
mod lookup_memory_tests {
    //! A client that remembers its lookups answers a search it has the
    //! whole answer to without a request, and asks for everything else as
    //! if it remembered nothing.
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    fn org_client(uri: String) -> ApiClient {
        ApiClient::new(ApiClientOptions {
            api_url: uri,
            api_token: Some("sktsec_token_placeholder_value_api".into()),
            route: ApiRoute::org("acme"),
        })
    }

    fn purls(names: &[&str]) -> Vec<String> {
        names
            .iter()
            .map(|name| format!("pkg:npm/{name}@1.0.0"))
            .collect()
    }

    /// A batch endpoint that reports one patch for every asked purl whose
    /// name starts with `patched`, spelled as it was asked.
    async fn batch_server() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/batch"))
            .respond_with(|request: &Request| {
                let body: serde_json::Value = request.body_json().unwrap();
                let packages: Vec<serde_json::Value> = body["components"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|c| c["purl"].as_str())
                    .filter(|purl| purl.contains("/patched"))
                    .map(|purl| {
                        json!({ "purl": purl, "patches": [{
                            "uuid": "11111111-2222-4333-8444-555555555555",
                            "purl": purl,
                            "tier": "free",
                            "cveIds": ["CVE-2026-0001"],
                            "ghsaIds": [],
                            "severity": "high",
                            "title": "A patch",
                        }]})
                    })
                    .collect();
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "packages": packages, "canAccessPaidPatches": true }))
            })
            .mount(&server)
            .await;
        server
    }

    async fn requests(server: &MockServer) -> usize {
        server.received_requests().await.unwrap_or_default().len()
    }

    #[tokio::test]
    async fn a_batch_search_it_has_the_whole_answer_to_makes_no_request() {
        let server = batch_server().await;
        let client = org_client(server.uri()).remembering_lookups();
        let first = purls(&["plain-a", "patched-b", "plain-c", "patched-d"]);
        let answer = client.search_patches_batch(&first).await.unwrap();
        assert_eq!(answer.packages.len(), 2);
        assert_eq!(requests(&server).await, 1);

        // The same question, a part of it, and its purls in another order:
        // answered from memory, packages in the order asked, with the
        // response's paid flag. A clone shares the memory.
        for asked in [
            first.clone(),
            purls(&["patched-d", "plain-a"]),
            purls(&["patched-d", "patched-b", "patched-d"]),
        ] {
            let again = client.clone().search_patches_batch(&asked).await.unwrap();
            let expected: Vec<&String> = {
                let mut seen = HashSet::new();
                asked
                    .iter()
                    .filter(|purl| purl.contains("/patched") && seen.insert(purl.as_str()))
                    .collect()
            };
            assert_eq!(
                again.packages.iter().map(|p| &p.purl).collect::<Vec<_>>(),
                expected
            );
            assert!(again.can_access_paid_patches);
            assert!(again.unanswered.is_empty());
        }
        assert_eq!(requests(&server).await, 1, "nothing was asked again");

        // A question with a purl it has no answer for is sent whole.
        let wider = purls(&["plain-a", "patched-new"]);
        let answer = client.search_patches_batch(&wider).await.unwrap();
        assert_eq!(answer.packages.len(), 1);
        assert_eq!(requests(&server).await, 2);
        let sent = server.received_requests().await.unwrap();
        let body: serde_json::Value = sent[1].body_json().unwrap();
        assert_eq!(body["components"].as_array().unwrap().len(), 2);
        // And is then remembered too.
        client.search_patches_batch(&wider).await.unwrap();
        assert_eq!(requests(&server).await, 2);
    }

    /// A client is forgetful unless told otherwise: every search is a
    /// request, as it always was.
    #[tokio::test]
    async fn a_plain_client_asks_every_time() {
        let server = batch_server().await;
        let client = org_client(server.uri());
        let asked = purls(&["patched-a"]);
        client.search_patches_batch(&asked).await.unwrap();
        client.search_patches_batch(&asked).await.unwrap();
        assert_eq!(requests(&server).await, 2);
    }

    /// An answer is kept only for exactly the purl it was given for. A
    /// response that names a package by another spelling than it was
    /// asked with keeps nothing: which answer is which question's would be
    /// a guess.
    #[tokio::test]
    async fn a_response_in_another_spelling_is_not_remembered() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/batch"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "packages": [{ "purl": "pkg:npm/@scope/name@1.0.0", "patches": [] }],
                "canAccessPaidPatches": false
            })))
            .mount(&server)
            .await;
        let client = org_client(server.uri()).remembering_lookups();
        let asked = vec!["pkg:npm/%40scope/name@1.0.0".to_string()];
        client.search_patches_batch(&asked).await.unwrap();
        client.search_patches_batch(&asked).await.unwrap();
        assert_eq!(requests(&server).await, 2);
    }

    /// A failed search is not an answer: it is asked again.
    #[tokio::test]
    async fn a_failure_is_not_remembered() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/batch"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/batch"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "packages": [],
                "canAccessPaidPatches": false
            })))
            .mount(&server)
            .await;
        let client = org_client(server.uri()).remembering_lookups();
        let asked = purls(&["plain-a"]);
        assert!(client.search_patches_batch(&asked).await.is_err());
        assert!(client.search_patches_batch(&asked).await.is_ok());
        assert!(client.search_patches_batch(&asked).await.is_ok());
        assert_eq!(requests(&server).await, 2);
    }

    #[tokio::test]
    async fn a_package_search_is_asked_once() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex("^/v0/orgs/acme/patches/by-package/.+"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "patches": [],
                "canAccessPaidPatches": true
            })))
            .mount(&server)
            .await;
        let client = org_client(server.uri()).remembering_lookups();
        for _ in 0..3 {
            let answer = client
                .search_patches_by_package("pkg:npm/a@1.0.0")
                .await
                .unwrap();
            assert!(answer.can_access_paid_patches);
        }
        assert_eq!(requests(&server).await, 1);
        // Another package is another question.
        client
            .search_patches_by_package("pkg:npm/b@1.0.0")
            .await
            .unwrap();
        assert_eq!(requests(&server).await, 2);
        // A plain client asks each time.
        let plain = org_client(server.uri());
        plain
            .search_patches_by_package("pkg:npm/a@1.0.0")
            .await
            .unwrap();
        plain
            .search_patches_by_package("pkg:npm/a@1.0.0")
            .await
            .unwrap();
        assert_eq!(requests(&server).await, 4);
    }
}

#[cfg(test)]
mod platform_gem_patch_tests {
    //! A client made for a hosted or a vendored run answers every search
    //! without the patches of platform gems: asked or remembered, on the
    //! organisation's route and on the public proxy it falls back to. Any
    //! other client is answered in full.
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const GEM: &str = "pkg:gem/nokogiri@1.19.3";
    const LINUX: &str = "pkg:gem/nokogiri@1.19.3?platform=x86_64-linux-gnu";
    /// A gem whose only patch on offer is one platform gem's.
    const FFI: &str = "pkg:gem/ffi@1.17.0";
    const FFI_JAVA: &str = "pkg:gem/ffi@1.17.0?platform=java";

    /// A patch service that answers every search, on the organisation's
    /// routes and on the public proxy's, with the gem's own patch
    /// (`source`) beside the patch of its linux gem (`linux`), and the
    /// batch search with a second gem that only a platform gem's patch
    /// (`java`) is offered for.
    async fn service() -> MockServer {
        let found = |uuid: &str, purl: &str| {
            json!({
                "uuid": uuid, "purl": purl, "publishedAt": "2026-01-01T00:00:00Z",
                "description": "", "license": "MIT", "tier": "free", "vulnerabilities": {},
            })
        };
        let listed = |uuid: &str, purl: &str| {
            json!({
                "uuid": uuid, "purl": purl, "tier": "free", "cveIds": [], "ghsaIds": [],
                "severity": "high", "title": "",
            })
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(
                "^(/v0/orgs/acme/patches|/patch)/by-(package|cve|ghsa)/.+$",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "patches": [found("linux", LINUX), found("source", GEM)],
                "canAccessPaidPatches": true,
            })))
            .mount(&server)
            .await;
        for route in ["/v0/orgs/acme/patches/batch", "/patch/batch"] {
            Mock::given(method("POST"))
                .and(path(route))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "packages": [
                        { "purl": GEM, "patches": [listed("linux", LINUX), listed("source", GEM)] },
                        { "purl": FFI, "patches": [listed("java", FFI_JAVA)] },
                    ],
                    "canAccessPaidPatches": true,
                })))
                .mount(&server)
                .await;
        }
        server
    }

    fn org_client(uri: String) -> ApiClient {
        ApiClient::new(ApiClientOptions {
            api_url: uri,
            api_token: Some("sktsec_token_placeholder_value_api".into()),
            route: ApiRoute::org("acme"),
        })
    }

    /// The uuids of every search of `client`: by package, by CVE, by GHSA,
    /// and each package of the batch search with its patches' uuids, by
    /// purl.
    async fn answers(client: &ApiClient) -> (Vec<Vec<String>>, Vec<(String, Vec<String>)>) {
        let uuids = |answer: SearchResponse| -> Vec<String> {
            assert!(answer.can_access_paid_patches);
            let mut uuids: Vec<String> = answer.patches.into_iter().map(|p| p.uuid).collect();
            uuids.sort();
            uuids
        };
        let searches = vec![
            uuids(client.search_patches_by_package(GEM).await.unwrap()),
            uuids(client.search_patches_by_cve("CVE-2026-0001").await.unwrap()),
            uuids(
                client
                    .search_patches_by_ghsa("GHSA-aaaa-bbbb-cccc")
                    .await
                    .unwrap(),
            ),
        ];
        let asked = [GEM.to_string(), FFI.to_string()];
        let batch = client.search_patches_batch(&asked).await.unwrap();
        assert!(batch.can_access_paid_patches);
        let mut packages: Vec<(String, Vec<String>)> = batch
            .packages
            .into_iter()
            .map(|package| {
                let mut uuids: Vec<String> = package.patches.into_iter().map(|p| p.uuid).collect();
                uuids.sort();
                (package.purl, uuids)
            })
            .collect();
        packages.sort();
        (searches, packages)
    }

    /// What the patch service answers.
    fn all() -> (Vec<Vec<String>>, Vec<(String, Vec<String>)>) {
        let both = vec!["linux".to_string(), "source".to_string()];
        (
            vec![both.clone(); 3],
            vec![
                (FFI.to_string(), vec!["java".to_string()]),
                (GEM.to_string(), both),
            ],
        )
    }

    fn own_patch_alone() -> (Vec<Vec<String>>, Vec<(String, Vec<String>)>) {
        let own = vec!["source".to_string()];
        (vec![own.clone(); 3], vec![(GEM.to_string(), own)])
    }

    async fn requests(server: &MockServer) -> usize {
        server.received_requests().await.unwrap_or_default().len()
    }

    #[tokio::test]
    async fn a_client_for_a_hosted_or_a_vendored_run_answers_no_platform_gem_patch() {
        let server = service().await;
        let client = org_client(server.uri());
        assert_eq!(answers(&client).await, all(), "any other run");
        let narrowed = client.offering_platform_gem_patches(false);
        assert_eq!(answers(&narrowed).await, own_patch_alone());
        // The same client asked for a run in agent mode (another
        // directory of the invocation) answers in full again.
        assert_eq!(
            answers(&narrowed.offering_platform_gem_patches(true)).await,
            all()
        );
    }

    /// What a client remembers is what the patch service answered: the
    /// answer it gives from memory is narrowed as the one it asked for
    /// was, and a clone that was not made for such a run is answered in
    /// full from the same memory, whichever of the two asked.
    #[tokio::test]
    async fn remembered_answers_are_narrowed_like_asked_ones() {
        for narrowed_asks in [true, false] {
            let server = service().await;
            let full = org_client(server.uri()).remembering_lookups();
            let narrowed = full.clone().offering_platform_gem_patches(false);
            let (first, second) = if narrowed_asks {
                (&narrowed, &full)
            } else {
                (&full, &narrowed)
            };
            let expected = |client: &ApiClient| {
                if std::ptr::eq(client, &narrowed) {
                    own_patch_alone()
                } else {
                    all()
                }
            };
            assert_eq!(answers(first).await, expected(first));
            // By package and the batch are remembered; by CVE and by GHSA
            // are asked each time.
            let asked = requests(&server).await;
            assert_eq!(asked, 4);
            assert_eq!(answers(first).await, expected(first));
            assert_eq!(answers(second).await, expected(second));
            assert_eq!(
                requests(&server).await,
                asked + 4,
                "only the advisory searches were asked again"
            );
        }
    }

    /// The public-proxy client a run falls back to answers as the client
    /// it was made from does, on the proxy's own routes.
    #[tokio::test]
    async fn the_proxy_fallback_answers_as_its_client_does() {
        let server = service().await;
        let overrides = ApiClientEnvOverrides {
            proxy_url: Some(server.uri()),
            ..ApiClientEnvOverrides::default()
        };
        let client = org_client("http://127.0.0.1:1".to_string());
        let proxy = client.proxy_fallback(&overrides);
        assert!(proxy.uses_public_proxy());
        assert_eq!(answers(&proxy).await, all());

        let narrowed = client.offering_platform_gem_patches(false);
        let proxy = narrowed.proxy_fallback(&overrides);
        assert!(proxy.uses_public_proxy() && proxy.api_token().is_none());
        assert_eq!(answers(&proxy).await, own_patch_alone());
        let asked: Vec<String> = server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .map(|request| request.url.path().to_string())
            .collect();
        assert!(
            asked.iter().all(|path| path.starts_with("/patch/")),
            "{asked:?}"
        );
    }
}

#[cfg(test)]
mod not_found_tests {
    //! A 404 reads as "not there" only when the patch service says so. A
    //! 404 for an unknown organization or route, or one a different host
    //! wrote, is an error: the question about patches was not answered.
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const UUID: &str = "11111111-2222-4333-8444-555555555555";

    fn org_client(uri: String, slug: &str) -> ApiClient {
        ApiClient::new(ApiClientOptions {
            api_url: uri,
            api_token: Some("sktsec_token_placeholder_value_api".into()),
            route: ApiRoute::org(slug),
        })
    }

    fn proxy_client(uri: String) -> ApiClient {
        ApiClient::new(ApiClientOptions {
            api_url: uri,
            api_token: None,
            route: ApiRoute::Proxy,
        })
    }

    /// The Socket API's error body.
    fn api_error(status: u16, message: &str) -> ResponseTemplate {
        ResponseTemplate::new(status).set_body_json(json!({
            "error": { "message": message, "details": null }
        }))
    }

    fn html_page(status: u16) -> ResponseTemplate {
        ResponseTemplate::new(status).set_body_raw(
            "<!doctype html>\n<html>\n  <body>Not Found</body>\n</html>",
            "text/html",
        )
    }

    async fn answering(template: ResponseTemplate) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(template)
            .mount(&server)
            .await;
        server
    }

    #[test]
    fn service_error_message_reads_only_the_services_shapes() {
        assert_eq!(
            service_error_message(r#"{"error":{"message":"Patch not found","details":null}}"#)
                .as_deref(),
            Some("Patch not found")
        );
        assert_eq!(
            service_error_message(
                r#"{"error":"Unsupported endpoint","message":"Endpoint GET /x is not supported."}"#
            )
            .as_deref(),
            Some("Unsupported endpoint: Endpoint GET /x is not supported.")
        );
        assert_eq!(
            service_error_message(r#"{"error":"Invalid JSON body"}"#).as_deref(),
            Some("Invalid JSON body")
        );
        for foreign in [
            "",
            "Not Found",
            "<html><body>404</body></html>",
            r#"{"message":"Not Found","documentation_url":"https://example.com"}"#,
            r#"{"timestamp":"2026-01-01","status":404,"error":"Not Found","path":"/x"}"#,
            r#"{"error":{"code":404}}"#,
            r#"{"error":null}"#,
            r#"["error"]"#,
        ] {
            assert_eq!(service_error_message(foreign), None, "{foreign}");
        }
    }

    #[test]
    fn route_miss_is_the_organization_or_the_route_never_the_resource() {
        for miss in [
            "Organization not found",
            "API route not found",
            "API method not found",
            "Unsupported endpoint: Endpoint POST /patch/batch is not supported.",
        ] {
            assert!(is_route_miss(miss), "{miss}");
        }
        for answer in ["Patch not found", "Invalid PURL format.", "Not found"] {
            assert!(!is_route_miss(answer), "{answer}");
        }
    }

    #[test]
    fn body_excerpt_is_one_bounded_line() {
        assert_eq!(
            body_excerpt("  <html>\n  <body>x</body>\n"),
            "<html> <body>x</body>"
        );
        let long = "x".repeat(500);
        assert_eq!(body_excerpt(&long).chars().count(), 123);
        assert_eq!(body_excerpt(""), "");
    }

    /// A mistyped `--org`: the API answers every org route with its
    /// "Organization not found". None of the search routes may read that
    /// as "no patches", and the patch view may not read it as "no such
    /// patch"; the error names the slug to check.
    #[tokio::test]
    async fn an_unknown_organization_is_an_error_on_every_route() {
        let server = answering(api_error(404, "Organization not found")).await;
        let client = org_client(server.uri(), "typo-org");
        let errors = [
            client
                .search_patches_by_cve("CVE-2021-23337")
                .await
                .map(|_| ())
                .expect_err("by-cve"),
            client
                .search_patches_by_ghsa("GHSA-aaaa-bbbb-cccc")
                .await
                .map(|_| ())
                .expect_err("by-ghsa"),
            client
                .search_patches_by_package("pkg:npm/lodash@4.17.20")
                .await
                .map(|_| ())
                .expect_err("by-package"),
            client
                .fetch_patch(UUID)
                .await
                .map(|_| ())
                .expect_err("view"),
            client
                .fetch_registry_references(&[UUID.to_string()], &GemSnapshotKeys::new())
                .await
                .map(|_| ())
                .expect_err("package references"),
            client
                .search_patches_batch(&["pkg:npm/lodash@4.17.20".to_string()])
                .await
                .map(|_| ())
                .expect_err("batch"),
        ];
        for err in errors {
            let msg = err.to_string();
            assert!(
                msg.starts_with("API request failed with status 404: Organization not found"),
                "{msg}"
            );
            assert!(
                msg.contains("'typo-org'") && msg.contains("--org / SOCKET_ORG_SLUG"),
                "the error must name the slug to check: {msg}"
            );
            assert!(msg.contains("--api-url"), "{msg}");
            assert!(!is_fallback_candidate(&err), "{msg}");
        }
    }

    /// A wrong `--api-url` / `--proxy-url`: the host answers with its own
    /// 404 page. The error names that host and the setting to check, and
    /// quotes the page on one bounded line.
    #[tokio::test]
    async fn a_404_page_from_another_host_is_an_error_naming_it() {
        let server = answering(html_page(404)).await;
        let host = server.address().to_string();

        let org = org_client(server.uri(), "acme");
        for err in [
            org.search_patches_by_package("pkg:npm/lodash@4.17.20")
                .await
                .map(|_| ())
                .expect_err("by-package"),
            org.fetch_patch(UUID).await.map(|_| ()).expect_err("view"),
        ] {
            let msg = err.to_string();
            assert_eq!(
                msg,
                format!(
                    "API request failed with status 404: {host} did not answer like the \
                     Socket patch API (<!doctype html> <html> <body>Not Found</body> </html>) \
                     — check --api-url / SOCKET_API_URL and the organization slug 'acme' \
                     (--org / SOCKET_ORG_SLUG)"
                )
            );
        }

        let err = proxy_client(server.uri())
            .search_patches_by_cve("CVE-2021-23337")
            .await
            .expect_err("by-cve on the proxy");
        let msg = err.to_string();
        assert!(msg.contains(&host), "{msg}");
        assert!(
            msg.ends_with("— check --proxy-url / SOCKET_PROXY_URL"),
            "{msg}"
        );
    }

    /// A 404 with no body says nothing about who answered. A search route
    /// answers "nothing matched" with a 200, so from a host nothing has
    /// vouched for it is a failed query; a lookup of one patch by id keeps
    /// reading it as "not there".
    #[tokio::test]
    async fn a_bare_404_fails_a_search_but_not_a_lookup_by_id() {
        let server = answering(ResponseTemplate::new(404)).await;
        let host = server.address().to_string();
        let client = proxy_client(server.uri());

        for err in [
            client
                .search_patches_by_package("pkg:npm/lodash@4.17.20")
                .await
                .expect_err("by-package"),
            client
                .search_patches_by_ghsa("GHSA-aaaa-bbbb-cccc")
                .await
                .expect_err("by-ghsa"),
        ] {
            assert_eq!(
                err.to_string(),
                format!(
                    "API request failed with status 404: {host} did not answer like the \
                     Socket patch API — check --proxy-url / SOCKET_PROXY_URL"
                )
            );
        }
        assert!(client.fetch_patch(UUID).await.expect("view").is_none());
        assert!(client
            .fetch_registry_references(&[UUID.to_string()], &GemSnapshotKeys::new())
            .await
            .expect("package references")
            .is_empty());
    }

    /// Once the service has answered the client's batch query, the host is
    /// known: a per-package detail query's 404 with no body is "no
    /// records". The answer is shared with the client's clones; a client
    /// that never got it still fails.
    #[tokio::test]
    async fn a_bare_404_is_an_empty_search_once_the_batch_query_was_answered() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/batch"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "packages": [],
                "canAccessPaidPatches": false
            })))
            .mount(&server)
            .await;
        let purl = "pkg:npm/lodash@4.17.20";
        let client = org_client(server.uri(), "acme");
        let clone = client.clone();

        client
            .search_patches_by_package(purl)
            .await
            .expect_err("nothing has vouched for the host yet");
        client
            .search_patches_batch(&[purl.to_string()])
            .await
            .expect("batch");
        for client in [&client, &clone] {
            let found = client
                .search_patches_by_package(purl)
                .await
                .expect("the service answered the batch query");
            assert!(found.patches.is_empty());
        }
        // A fresh client for the same host starts over.
        org_client(server.uri(), "acme")
            .search_patches_by_package(purl)
            .await
            .expect_err("a new client has no answer to go by");
    }

    /// The service's own 404 is an answer: the patch is not there, and a
    /// search has nothing to list.
    #[tokio::test]
    async fn the_services_own_404_is_not_found() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v0/orgs/acme/patches/view/{UUID}")))
            .respond_with(api_error(404, "Patch not found"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex("^/v0/orgs/acme/patches/by-package/"))
            .respond_with(api_error(404, "Not found"))
            .mount(&server)
            .await;
        let client = org_client(server.uri(), "acme");

        assert!(client.fetch_patch(UUID).await.expect("view").is_none());
        let found = client
            .search_patches_by_package("pkg:npm/lodash@4.17.20")
            .await
            .expect("by-package");
        assert!(found.patches.is_empty());
    }

    /// The service refusing the request's content is `InvalidRequest`; a
    /// 400 some other host wrote is not, and names that host.
    #[tokio::test]
    async fn a_400_is_an_invalid_request_only_in_the_services_shape() {
        let server = answering(api_error(400, "Invalid PURL format.")).await;
        let err = proxy_client(server.uri())
            .search_patches_by_package("pkg:jsr/@std/path@0.220.0")
            .await
            .expect_err("400");
        assert!(matches!(err, ApiError::InvalidRequest(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "API request failed with status 400: Invalid PURL format."
        );

        let server = answering(html_page(400)).await;
        let err = proxy_client(server.uri())
            .search_patches_by_package("pkg:npm/lodash@4.17.20")
            .await
            .expect_err("400");
        assert!(matches!(err, ApiError::Other(_)), "{err:?}");
        let msg = err.to_string();
        assert!(
            msg.contains(&server.address().to_string()) && msg.contains("--proxy-url"),
            "{msg}"
        );
    }

    /// A 5xx is the plain status error: an outage of the right host must
    /// not be blamed on the URL.
    #[tokio::test]
    async fn a_5xx_page_keeps_the_plain_status_error() {
        let server = answering(ResponseTemplate::new(502).set_body_string("Bad Gateway")).await;
        let err = proxy_client(server.uri())
            .search_patches_by_package("pkg:npm/lodash@4.17.20")
            .await
            .expect_err("502");
        assert_eq!(
            err.to_string(),
            "API request failed with status 502: Bad Gateway"
        );
    }
}

#[cfg(test)]
mod proxy_batch_path_cap_tests {
    //! Concurrent `search_patches_batch` calls on one public-proxy client
    //! (scan's batch windows) must share the batch path's in-flight cap,
    //! not multiply it: when every chunk degrades to the legacy per-package
    //! GETs, the proxy sees at most `api_concurrency(true)` of them at
    //! once: the one patch-API pacing policy (#614).
    //!
    //! Serial with the other tests that set `SOCKET_API_CONCURRENCY`: the
    //! client reads it when it is built.
    use super::*;
    use crate::utils::concurrent::API_CONCURRENCY_ENV;
    use std::sync::Mutex;
    use std::time::Instant;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    /// Every by-package answer takes this long, so the requests in flight
    /// at an arrival are exactly those that arrived less than this before.
    const GET_DELAY: Duration = Duration::from_millis(300);

    /// Records each by-package GET's arrival time, then answers it (empty,
    /// after [`GET_DELAY`]).
    struct Arrivals(Arc<Mutex<Vec<Instant>>>);

    impl Respond for Arrivals {
        fn respond(&self, _: &Request) -> ResponseTemplate {
            self.0.lock().unwrap().push(Instant::now());
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({
                    "patches": [],
                    "canAccessPaidPatches": false,
                }))
                .set_delay(GET_DELAY)
        }
    }

    /// Most GETs whose arrivals fall inside one window shorter than
    /// [`GET_DELAY`] — a lower bound on the peak in flight that a capped
    /// run cannot exceed (a slot frees only when its answer, `GET_DELAY`
    /// after its arrival, is back).
    fn peak_in_flight(arrivals: &[Instant]) -> usize {
        let mut sorted = arrivals.to_vec();
        sorted.sort();
        let window = GET_DELAY.mul_f32(0.8);
        (0..sorted.len())
            .map(|i| {
                sorted[i..]
                    .iter()
                    .take_while(|t| t.duration_since(sorted[i]) < window)
                    .count()
            })
            .max()
            .unwrap_or(0)
    }

    /// A public-proxy client built while [`API_CONCURRENCY_ENV`] is
    /// `value` (`None` unsets it). The client reads the variable only when
    /// it is built, so it is restored right away rather than left set
    /// while the requests run.
    fn proxy_client_under(uri: String, value: Option<&str>) -> ApiClient {
        let orig = std::env::var(API_CONCURRENCY_ENV).ok();
        match value {
            Some(v) => std::env::set_var(API_CONCURRENCY_ENV, v),
            None => std::env::remove_var(API_CONCURRENCY_ENV),
        }
        let client = ApiClient::new(ApiClientOptions {
            api_url: uri,
            api_token: None,
            route: ApiRoute::Proxy,
        });
        match orig {
            Some(v) => std::env::set_var(API_CONCURRENCY_ENV, v),
            None => std::env::remove_var(API_CONCURRENCY_ENV),
        }
        client
    }

    /// `windows` concurrent [`ApiClient::search_patches_batch`] calls of
    /// `per_window` PURLs on one public-proxy client built under
    /// [`API_CONCURRENCY_ENV`] = `value`, every chunk rejected by a
    /// validation 400 and degraded to per-package GETs. Returns the peak
    /// number of GETs in flight.
    async fn fallback_peak_in_flight(
        value: Option<&str>,
        windows: usize,
        per_window: usize,
    ) -> usize {
        let server = MockServer::start().await;
        // A validation 400 for every chunk: each degrades to per-package
        // GETs (one exotic PURL per chunk is enough in the wild).
        Mock::given(method("POST"))
            .and(path("/patch/batch"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": { "message": "Invalid PURL format.", "details": null }
            })))
            .mount(&server)
            .await;
        let arrivals = Arc::new(Mutex::new(Vec::new()));
        Mock::given(method("GET"))
            .and(path_regex("^/patch/by-package/"))
            .respond_with(Arrivals(Arc::clone(&arrivals)))
            .mount(&server)
            .await;

        let client = proxy_client_under(server.uri(), value);
        let chunks: Vec<Vec<String>> = (0..windows)
            .map(|c| {
                (0..per_window)
                    .map(|i| format!("pkg:npm/cap-{c}-{i}@1.0.0"))
                    .collect()
            })
            .collect();
        let results = futures_util::future::join_all(
            chunks
                .iter()
                .map(|chunk| client.search_patches_batch(chunk)),
        )
        .await;
        for result in results {
            let response = result.expect("the per-package path swallows nothing here");
            assert!(response.packages.is_empty());
        }

        let arrivals = arrivals.lock().unwrap();
        assert_eq!(arrivals.len(), windows * per_window, "one GET per PURL");
        peak_in_flight(&arrivals)
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn concurrent_batches_share_the_legacy_fallback_cap() {
        let cap = crate::utils::concurrent::PROXY_API_CONCURRENCY;
        // Four windows of 10 PURLs, as scan's proxy batch windows run them.
        let peak = fallback_peak_in_flight(None, 4, 10).await;
        assert!(
            peak <= cap,
            "{peak} by-package GETs in flight at once; the cap is {cap}"
        );
        // And the cap is reached, not undershot: the calls still overlap.
        assert_eq!(peak, cap);
    }

    /// `SOCKET_API_CONCURRENCY=1` makes the per-package fallback serial,
    /// like every other patch-API window (#614).
    #[tokio::test]
    #[serial_test::serial]
    async fn the_legacy_fallback_honors_the_concurrency_override() {
        assert_eq!(fallback_peak_in_flight(Some("1"), 2, 3).await, 1);
    }
}
