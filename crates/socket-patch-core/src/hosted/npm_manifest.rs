//! The served npm tarball's own `package.json`, for the yarn berry hosted
//! pin: yarn builds a tarball entry's `bin:` from that manifest, not from
//! the registry metadata the locked `npm:` entry came from (#718). The
//! patch API can state it in the reference ([`reference_npm_manifest`]).
//! With usable text and a valid sha512 if supplied, no tarball is needed
//! (#2625). Otherwise the disk flow uses [`fetch_hosted_npm_manifest`] and the
//! in-memory engine downloads through its provider and decodes with
//! [`decode_hosted_npm_manifest`].

use crate::api::client::ApiClient;

/// The served tarball's `package.json` text, checked against the grant's
/// sha512 when it carries one. Yarn verifies the installed bytes through
/// the pin's own cache checksum, so the manifest only decides what the pin
/// writes, never what gets installed.
pub fn decode_hosted_npm_manifest(bytes: &[u8], sha512: Option<&str>) -> Result<String, String> {
    if let Some(sri) = sha512 {
        crate::vendor::registry_fetch::verify_sri(bytes, sri)
            .map_err(|_| "hosted tarball does not match its published sha512".to_string())?;
    }
    let manifest = crate::patch::package::read_archive_member(bytes, "package.json")
        .map_err(|error| format!("hosted tarball is not a readable npm package: {error}"))?
        .ok_or_else(|| "hosted tarball has no package/package.json".to_string())?;
    let text = std::str::from_utf8(&manifest)
        .map_err(|_| "hosted tarball package.json is not UTF-8".to_string())?;
    manifest_text(text)
}

/// A served `package.json` as the rewriters read it: `text` past one
/// leading byte order mark, which must be a JSON object.
fn manifest_text(text: &str) -> Result<String, String> {
    let text = crate::formats::text::strip_bom(text);
    if !serde_json::from_str::<serde_json::Value>(text).is_ok_and(|v| v.is_object()) {
        return Err("hosted tarball package.json is not a JSON object".to_string());
    }
    Ok(text.to_string())
}

/// The served tarball's `package.json` text from the one the patch API's
/// reference states (`npmPackageJson`), read exactly as
/// [`decode_hosted_npm_manifest`] reads the tarball's member. Oversized
/// fields and values other than JSON objects return `None` so the caller
/// can download the tarball.
///
/// The reference is also where the sha512 a download is checked against
/// comes from, so its text is trusted as far as the tarball's would be.
pub fn reference_npm_manifest(text: &str) -> Option<String> {
    if text.len() > super::MAX_REFERENCE_FIELD_BYTES {
        return None;
    }
    manifest_text(text).ok()
}

/// Download the served tarball and decode its `package.json`.
pub async fn fetch_hosted_npm_manifest(
    client: &ApiClient,
    url: &str,
    sha512: Option<&str>,
) -> Result<String, String> {
    let bytes = client
        .download_artifact(url)
        .await
        .map_err(|error| format!("cannot fetch the hosted tarball: {error}"))?;
    decode_hosted_npm_manifest(&bytes, sha512)
}

/// What a yarn classic hosted pin reads from the served npm tarball.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedClassicArtifact {
    /// The tarball's sha1 (hex), for the pin's `resolved "<url>#<sha1>"`
    /// fragment when the grant carries none (#558). Yarn 1 names its cache
    /// slot after that fragment, so a fragmentless URL shares the slot of
    /// any fragmentless upstream copy of the same version.
    pub sha1: String,
    /// The tarball's own `package.json` text: yarn 1 installs the
    /// dependencies the lock block's sub-maps name, so a patch that
    /// changes them needs the block rewritten, and every new descriptor
    /// locked (#591).
    pub manifest: String,
}

/// [`HostedClassicArtifact`] from the served bytes, which must match the
/// grant's sha512: that is what the pin's `integrity` line names, and a
/// sha1 taken from any other bytes would pin a tarball yarn then refuses.
pub fn decode_hosted_classic_artifact(
    bytes: &[u8],
    sha512: &str,
) -> Result<HostedClassicArtifact, String> {
    crate::vendor::registry_fetch::verify_sri(bytes, sha512)
        .map_err(|_| "hosted tarball does not match its published sha512".to_string())?;
    Ok(HostedClassicArtifact {
        sha1: crate::utils::digest::sha1_hex_of(bytes),
        manifest: decode_hosted_npm_manifest(bytes, None)?,
    })
}

/// Download the served tarball and decode it
/// ([`decode_hosted_classic_artifact`]).
pub async fn fetch_hosted_classic_artifact(
    client: &ApiClient,
    url: &str,
    sha512: &str,
) -> Result<HostedClassicArtifact, String> {
    let bytes = client
        .download_artifact(url)
        .await
        .map_err(|error| format!("cannot fetch the hosted tarball: {error}"))?;
    decode_hosted_classic_artifact(&bytes, sha512)
}

/// The parts of a verified npm archive required by the project's locks.
/// Combining them allows one request even when a workspace has both.
#[derive(Clone, Copy, Debug, Default)]
pub struct NpmArtifactNeeds {
    pub yarn_classic: bool,
    pub pnpm_tar: bool,
}

#[derive(Clone, Debug)]
pub struct HostedNpmArtifact {
    /// A URL alone does not identify which grant authenticated these bytes.
    pub(crate) verified_sha512: String,
    pub(crate) classic: Option<HostedClassicArtifact>,
    pub(crate) tar_sha512: Option<String>,
}

pub(crate) fn decode_hosted_npm_artifact(
    bytes: &[u8],
    sha512: &str,
    needs: NpmArtifactNeeds,
) -> Result<HostedNpmArtifact, String> {
    let classic = if needs.yarn_classic {
        Some(decode_hosted_classic_artifact(bytes, sha512)?)
    } else {
        // A pnpm tar SRI is computed locally. Authenticate the compressed
        // bytes against the grant before inflating any of them.
        crate::vendor::registry_fetch::verify_sri(bytes, sha512)
            .map_err(|_| "hosted tarball does not match its published sha512".to_string())?;
        None
    };
    let tar_sha512 = needs
        .pnpm_tar
        .then(|| crate::utils::digest::tar_sha512_sri(bytes))
        .transpose()?;
    Ok(HostedNpmArtifact {
        verified_sha512: sha512.to_owned(),
        classic,
        tar_sha512,
    })
}

pub async fn fetch_hosted_npm_artifact(
    client: &ApiClient,
    url: &str,
    sha512: &str,
    needs: NpmArtifactNeeds,
) -> Result<HostedNpmArtifact, String> {
    let bytes = client
        .download_artifact(url)
        .await
        .map_err(|error| format!("cannot fetch the hosted tarball: {error}"))?;
    decode_hosted_npm_artifact(&bytes, sha512, needs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::digest::sha512_sri_of;

    fn tgz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        for (path, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, path, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn classic_artifact_is_read_from_bytes_matching_the_sha512() {
        let manifest = br#"{"name":"left-pad","dependencies":{"is-odd":"^3.0.0"}}"#;
        let bytes = tgz(&[("package/package.json", manifest)]);
        let sri = sha512_sri_of(&bytes);
        let artifact = decode_hosted_classic_artifact(&bytes, &sri).unwrap();
        assert_eq!(artifact.sha1, crate::utils::digest::sha1_hex_of(&bytes));
        assert_eq!(artifact.manifest.as_bytes(), manifest);
        let other = sha512_sri_of(b"other bytes");
        assert!(decode_hosted_classic_artifact(&bytes, &other).is_err());
        let no_manifest = tgz(&[("package/index.js", b"1")]);
        assert!(
            decode_hosted_classic_artifact(&no_manifest, &sha512_sri_of(&no_manifest)).is_err()
        );
    }

    #[test]
    fn pnpm_tar_integrity_verifies_the_resource_before_hashing_the_archive() {
        use crate::vendor::lock_inventory::LockIntegrity;
        use crate::vendor::registry_fetch::artifact_matches_integrity;
        use std::io::Read;
        let bytes = tgz(&[("package/package.json", br#"{"name":"example"}"#)]);
        let sri = sha512_sri_of(&bytes);
        let mut tar = Vec::new();
        flate2::read::GzDecoder::new(&bytes[..])
            .read_to_end(&mut tar)
            .unwrap();
        let expected = sha512_sri_of(&tar);
        assert_ne!(sri, expected);
        for (yarn_classic, pnpm_tar) in [(false, true), (true, true), (true, false)] {
            let needs = NpmArtifactNeeds {
                yarn_classic,
                pnpm_tar,
            };
            let artifact = decode_hosted_npm_artifact(&bytes, &sri, needs).unwrap();
            assert_eq!(artifact.classic.is_some(), yarn_classic);
            assert_eq!(artifact.tar_sha512.as_ref(), pnpm_tar.then_some(&expected));
            assert!(decode_hosted_npm_artifact(&bytes, &expected, needs).is_err());
        }
        let pin = LockIntegrity::TarSri(expected);
        assert!(artifact_matches_integrity(&bytes, "example", &pin).is_ok());
        assert!(artifact_matches_integrity(&tar, "example", &pin).is_ok());
        assert!(
            artifact_matches_integrity(&bytes, "example", &LockIntegrity::TarSri(sri)).is_err()
        );
        assert!(artifact_matches_integrity(&bytes[..bytes.len() - 4], "example", &pin).is_err());
    }

    #[test]
    fn decodes_the_manifest_and_checks_the_sha512() {
        let manifest = br#"{"name":"uuid","bin":{"uuid":"./dist/bin/uuid"}}"#;
        let bytes = tgz(&[("package/package.json", manifest)]);
        let sri = sha512_sri_of(&bytes);
        assert_eq!(
            decode_hosted_npm_manifest(&bytes, Some(&sri))
                .unwrap()
                .as_bytes(),
            manifest
        );
        assert_eq!(
            decode_hosted_npm_manifest(&bytes, None).unwrap().as_bytes(),
            manifest
        );
        let other = sha512_sri_of(b"other");
        assert!(decode_hosted_npm_manifest(&bytes, Some(&other))
            .unwrap_err()
            .contains("sha512"));
    }

    #[test]
    fn refuses_a_tarball_without_a_usable_manifest() {
        let none = tgz(&[("package/index.js", b"x")]);
        assert!(decode_hosted_npm_manifest(&none, None)
            .unwrap_err()
            .contains("no package/package.json"));
        let array = tgz(&[("package/package.json", b"[]")]);
        assert!(decode_hosted_npm_manifest(&array, None)
            .unwrap_err()
            .contains("not a JSON object"));
        assert!(decode_hosted_npm_manifest(b"not gzip", None).is_err());
    }

    /// The reference's text is read like the tarball's member: one BOM
    /// stripped, a JSON object required.
    #[test]
    fn reference_manifest_reads_like_the_tarball_member() {
        let manifest = r#"{"name":"uuid","bin":{"uuid":"./dist/bin/uuid"}}"#;
        let bytes = tgz(&[("package/package.json", manifest.as_bytes())]);
        assert_eq!(
            reference_npm_manifest(manifest),
            decode_hosted_npm_manifest(&bytes, None).ok()
        );
        assert_eq!(
            reference_npm_manifest(&format!("\u{feff}{manifest}")).as_deref(),
            Some(manifest)
        );
        let mut large = format!(
            "{{}}{}",
            " ".repeat(crate::hosted::MAX_REFERENCE_FIELD_BYTES - 2)
        );
        assert_eq!(
            reference_npm_manifest(&large).as_deref(),
            Some(large.as_str())
        );
        large.push(' ');
        assert!(reference_npm_manifest(&large).is_none());
        for unusable in ["", "[]", "null", "{", "\u{feff}\u{feff}{}"] {
            assert_eq!(reference_npm_manifest(unusable), None, "{unusable:?}");
        }
    }

    /// One leading BOM is encoding (npm strips it); a second is content
    /// and leaves the manifest unparseable, as for every `formats::text`
    /// reader.
    #[test]
    fn reads_past_one_bom_only() {
        let one = tgz(&[(
            "package/package.json",
            "\u{feff}{\"name\":\"uuid\"}".as_bytes(),
        )]);
        assert_eq!(
            decode_hosted_npm_manifest(&one, None).unwrap(),
            "{\"name\":\"uuid\"}"
        );
        let two = tgz(&[(
            "package/package.json",
            "\u{feff}\u{feff}{\"name\":\"uuid\"}".as_bytes(),
        )]);
        assert!(decode_hosted_npm_manifest(&two, None)
            .unwrap_err()
            .contains("not a JSON object"));
    }
}
