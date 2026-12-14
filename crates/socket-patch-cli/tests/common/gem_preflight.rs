//! Shared by the hosted and vendored Bundler production proofs.

use socket_patch_core::api::client::{ApiClient, ApiClientOptions, ApiError, ApiRoute};

const REPIN: &str = "Verify a published replacement and update both Bundler production proofs. \
    Follow docs/testing/hosted-production-e2e.md#if-a-required-patch-is-withdrawn.";

// A failed package lookup can include a response body. Report the cause
// without copying registry URLs or grant details into CI logs.
fn cause(error: ApiError) -> &'static str {
    match error {
        ApiError::Network(_) => "network failure",
        ApiError::Parse(_) => "invalid response",
        ApiError::Unauthorized(_) => "unauthorized (401)",
        ApiError::Forbidden(_) => "forbidden (403)",
        ApiError::RateLimited(_) => "rate limited (429)",
        ApiError::ServiceUnavailable(_) => "service unavailable (503)",
        ApiError::InvalidHash(_) => "invalid digest",
        ApiError::InvalidRequest(_) => "invalid request (400)",
        ApiError::Other(_) => "unexpected API error",
    }
}

/// A patch can stay in the catalog after its package reference is withdrawn.
/// Ask about the top-ranked free patch for the pure Ruby fixture. Native
/// builds of the same gem do not apply to this lock.
pub(super) async fn check(proxy: &str, purl: &str, accepted: &[&str]) -> Result<(), String> {
    let client = ApiClient::new(ApiClientOptions {
        api_url: proxy.to_string(),
        api_token: None,
        route: ApiRoute::Proxy,
    });
    let catalog = client
        .search_patches_by_package(purl)
        .await
        .map_err(|err| format!("{purl}: catalog lookup failed ({})", cause(err)))?;
    let ruby = format!("{purl}?platform=ruby");
    let selected = catalog
        .patches
        .iter()
        .find(|patch| patch.tier == "free" && (patch.purl == purl || patch.purl == ruby))
        .ok_or_else(|| format!("{purl}: no free pure Ruby patch is published. {REPIN}"))?;
    let uuid = &selected.uuid;
    if !accepted.contains(&uuid.as_str()) {
        return Err(format!(
            "{purl}: the top-ranked free patch {uuid} is outside {accepted:?}. {REPIN}"
        ));
    }
    let references = client
        .fetch_registry_references(std::slice::from_ref(uuid))
        .await
        .map_err(|err| {
            format!(
                "{purl}: package reference lookup failed for {uuid} ({})",
                cause(err)
            )
        })?;
    let status = references
        .get(uuid)
        .map_or("missing", |r| r.status.as_str());
    match status {
        "granted" | "reused" => Ok(()),
        _ => Err(format!(
            "{purl}: top-ranked free patch {uuid} is listed but its package reference is {status}. {REPIN}"
        )),
    }
}
