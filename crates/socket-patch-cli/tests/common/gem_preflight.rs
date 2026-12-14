//! Shared by the hosted and vendored Bundler production proofs.

use socket_patch_core::api::client::{ApiClient, ApiClientOptions, ApiRoute};

/// A patch can stay in the catalog after its package reference is withdrawn.
/// Ask about the same top-ranked free patch that a fresh scan would request.
pub(super) async fn check(proxy: &str, purl: &str, accepted: &[&str]) -> Result<(), String> {
    let client = ApiClient::new(ApiClientOptions {
        api_url: proxy.to_string(),
        api_token: None,
        route: ApiRoute::Proxy,
    });
    let catalog = client
        .search_patches_by_package(purl)
        .await
        .map_err(|err| format!("{purl}: catalog lookup failed: {err}"))?;
    let selected = catalog
        .patches
        .iter()
        .find(|patch| patch.tier == "free")
        .ok_or_else(|| format!("{purl}: no free patch is published"))?;
    let uuid = &selected.uuid;
    if !accepted.contains(&uuid.as_str()) {
        return Err(format!(
            "{purl}: the top-ranked free patch {uuid} is outside {accepted:?}. \
             Verify its files and update both Bundler production proofs."
        ));
    }
    let references = client
        .fetch_registry_references(std::slice::from_ref(uuid))
        .await
        .map_err(|_| format!("{purl}: package reference lookup failed for {uuid}"))?;
    let status = references
        .get(uuid)
        .map_or("missing", |r| r.status.as_str());
    match status {
        "granted" | "reused" => Ok(()),
        _ => Err(format!(
            "{purl}: top-ranked free patch {uuid} is listed but its package reference is {status}"
        )),
    }
}
