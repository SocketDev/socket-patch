//! pnpm's PEP 751 subset keeps the wheel it actually selected for each
//! environment. It rejects archive and path entries. Keep the filename,
//! markers and resolution inputs, and change only that wheel's URL and hash.

use super::{artifact_filename, ArtifactSource};
use crate::crawlers::python_crawler::canonicalize_pypi_name;
use crate::utils::requirements::parse_requirement;
use crate::vendor::lock_inventory::pypi::socket_reference_coords;
use crate::vendor::pypi_distribution;
use toml_edit::{Item, Table, TableLike, Value};

pub(crate) fn is_pnpm(doc: &Table) -> bool {
    doc.contains_key("lock-version")
        && (doc.get("created-by").and_then(Item::as_str) == Some("pnpm") || inputs(doc).is_some())
}

fn inputs(doc: &Table) -> Option<&dyn TableLike> {
    doc.get("tool")?.get("pnpm")?.as_table_like()
}

/// pnpm reads requirements.txt only in the absence of a project or
/// a declared uv workspace. A tools-only pyproject does not shadow it.
pub(crate) fn uses_requirements(pyproject: Option<&str>) -> bool {
    pyproject.is_none_or(|text| {
        text.parse::<toml_edit::DocumentMut>().is_ok_and(|doc| {
            !doc.contains_key("project")
                && doc
                    .get("tool")
                    .and_then(|t| t.get("uv"))
                    .and_then(|uv| uv.get("workspace"))
                    .is_none()
        })
    })
}

fn replace(value: &mut Value, text: &str) {
    if value.as_str() != Some(text) {
        let decor = value.decor().clone();
        *value = Value::from(text);
        *value.decor_mut() = decor;
    }
}

/// pnpm compares normalized PEP 508 strings during a frozen install.
/// Reuse pnpm's spelling for extras and markers. On rollback only a
/// direct input validated by wheel() can belong to this patch.
pub(crate) fn change_requirement(
    doc: &mut Table,
    name: &str,
    version: &str,
    location: Option<&str>,
) -> Result<(), String> {
    let name = canonicalize_pypi_name(name);
    let requirements = doc
        .get_mut("tool")
        .and_then(|t| t.get_mut("pnpm"))
        .and_then(|t| t.get_mut("requirements"))
        .and_then(Item::as_array_mut)
        .ok_or("missing pnpm requirements")?;
    let mut matches = requirements.iter_mut().filter_map(|value| {
        let req = parse_requirement(value.as_str()?)?;
        if canonicalize_pypi_name(req.name) != name
            || (location.is_none() && req.direct_reference.is_none())
        {
            return None;
        }
        let extras = req.extras.map_or(String::new(), |e| format!("[{e}]"));
        let marker = req.marker.map_or(String::new(), |m| format!(" ; {m}"));
        let new = match location {
            Some(url) => format!("{name}{extras} @ {url}{marker}"),
            None => format!("{name}{extras}=={version}{marker}"),
        };
        Some((value, new))
    });
    match (matches.next(), matches.next()) {
        (Some((value, new)), None) => {
            replace(value, &new);
            Ok(())
        }
        (None, None) if location.is_none() => Ok(()),
        _ => Err(format!(
            "cannot identify a unique pnpm requirement for {name}"
        )),
    }
}

/// Older pins use the patch registry path, without the package's
/// coordinates in the URL. Require the Socket host and exact wheel leaf.
pub(crate) fn registry_wheel(url: &str) -> bool {
    let Some(patch) = crate::origin::OriginPolicy::new(&[]).hosted_patch(url) else {
        return false;
    };
    patch.served_path().is_some_and(|path| {
        matches!(path.as_slice(), [root, ecosystem, _, _, leaf]
            if root == "patch-registry" && ecosystem == "pypi" && leaf.ends_with(".whl"))
    })
}

/// Check the same selection on redirect and rollback. A registry patch
/// must cover every installable artifact for this entry. Another wheel
/// (a second platform) or a source build might still install upstream.
pub(crate) fn wheel<'a>(
    doc: &Table,
    package: &'a Table,
    name: &str,
    version: &str,
) -> Result<(&'a str, &'a str), String> {
    if doc.get("lock-version").and_then(Item::as_str) != Some("1.0") {
        return Err("unsupported pnpm Python lock version".into());
    }
    let settings = inputs(doc).ok_or("pnpm's pylock is missing its [tool.pnpm] inputs")?;
    if !matches!(
        settings
            .get("index")
            .and_then(Item::as_str)
            .map(|s| s.trim_end_matches('/')),
        Some("https://pypi.org/simple" | "https://pypi.python.org/simple")
    ) {
        return Err(
            "pnpm's Python index is not public PyPI, so rollback cannot recover the wheel".into(),
        );
    }
    if settings
        .get("extra-indexes")
        .is_some_and(|i| i.as_array().is_none_or(|a| !a.is_empty()))
        || settings
            .get("registry-packages")
            .is_some_and(|i| i.as_table_like().is_none_or(|t| !t.is_empty()))
    {
        return Err("pnpm's Python indexes do not uniquely identify public PyPI".into());
    }
    let unsupported = || {
        format!(
            "pnpm needs one locked wheel for {name}=={version} with its filename, URL and SHA-256"
        )
    };
    let wheel: &dyn TableLike = match package.get("wheels") {
        Some(Item::ArrayOfTables(items)) if items.len() == 1 => {
            items.get(0).ok_or_else(unsupported)?
        }
        Some(Item::Value(Value::Array(items))) if items.len() == 1 => items
            .get(0)
            .and_then(Value::as_inline_table)
            .ok_or_else(unsupported)?,
        _ => return Err(unsupported()),
    };
    // pnpm rejects unknown fields in both tables, including a path
    // beside a wheel URL. The marker belongs to the package.
    if package
        .iter()
        .any(|(key, _)| !matches!(key, "name" | "version" | "marker" | "wheels"))
        || wheel
            .iter()
            .any(|(key, _)| !matches!(key, "name" | "url" | "hashes"))
        || wheel
            .get("hashes")
            .and_then(Item::as_table_like)
            .is_none_or(|t| t.len() != 1)
        || wheel
            .get("hashes")
            .and_then(|h| h.get("sha256"))
            .and_then(Item::as_str)
            .and_then(crate::utils::digest::sha256_hex)
            .is_none()
    {
        return Err(unsupported());
    }
    let filename = wheel
        .get("name")
        .and_then(Item::as_str)
        .ok_or_else(unsupported)?;
    let url = wheel
        .get("url")
        .and_then(Item::as_str)
        .ok_or_else(unsupported)?;
    if !filename.ends_with(".whl")
        || !pypi_distribution::matches(filename, name, version)
        || artifact_filename(url) != filename
    {
        return Err(unsupported());
    }
    // A direct input is the user's own source unless it is the same
    // hosted pin that we wrote to a paired requirements.txt.
    let requirements = settings
        .get("requirements")
        .and_then(Item::as_array)
        .ok_or_else(unsupported)?;
    for value in requirements {
        let Some(req) = parse_requirement(value.as_str().ok_or_else(unsupported)?) else {
            continue;
        };
        if let Some(reference) = req.direct_reference {
            if canonicalize_pypi_name(req.name) == name
                && (reference.split('#').next() != Some(url)
                    || !(registry_wheel(url)
                        || socket_reference_coords(reference)
                            .is_some_and(|(n, v)| n == name && v == version)))
            {
                return Err(format!(
                    "pnpm resolves {name} from a direct Python requirement"
                ));
            }
        }
    }
    Ok((filename, url))
}

pub(super) fn check(
    doc: &Table,
    package: &Table,
    name: &str,
    version: &str,
    artifact: ArtifactSource<'_>,
) -> Result<(), String> {
    let ArtifactSource::Url(url) = artifact else {
        return Err("pnpm requires HTTP(S) Python wheels in pylock.toml and cannot install a vendored wheel path. Use --mode hosted --ecosystems pypi".into());
    };
    let (filename, old) = wheel(doc, package, name, version)?;
    if artifact_filename(url) != filename {
        return Err(format!(
            "the patched wheel does not match pnpm's locked wheel {filename}"
        ));
    }
    if !reqwest::Url::parse(url).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https") && u.username().is_empty() && u.password().is_none()
    }) {
        return Err("pnpm requires HTTP(S) Python wheel URLs without embedded credentials".into());
    }
    if !old.starts_with("https://files.pythonhosted.org/")
        && old != url
        && !crate::utils::python_script::same_hosted_artifact(old, url, name, version)
    {
        return Err(format!(
            "pnpm's locked wheel for {name}=={version} is not from PyPI or this patch server"
        ));
    }
    Ok(())
}

/// The plan or the rollback has already checked the shape with wheel().
pub(crate) fn repoint(package: &mut Table, url: &str, sha256: &str) {
    let wheel: &mut dyn TableLike = match package.get_mut("wheels") {
        Some(Item::ArrayOfTables(items)) => items.get_mut(0).expect("one selected wheel"),
        Some(Item::Value(Value::Array(items))) => items
            .get_mut(0)
            .and_then(Value::as_inline_table_mut)
            .expect("one selected wheel"),
        _ => unreachable!("checked pnpm wheel array"),
    };
    let replace = |slot: &mut Item, text: &str| {
        replace(slot.as_value_mut().expect("checked wheel field"), text)
    };
    replace(wheel.get_mut("url").expect("checked URL"), url);
    replace(
        wheel
            .get_mut("hashes")
            .and_then(|v| v.get_mut("sha256"))
            .expect("checked SHA-256"),
        sha256,
    );
}

#[cfg(test)]
mod tests {
    use super::registry_wheel;

    #[test]
    fn an_old_registry_wheel_needs_the_socket_origin_and_exact_artifact_path() {
        let url = "https://patch.socket.dev/patch-registry/pypi/grant/41041041-0410-4410-8410-410410410410/six-1.16.0-py2.py3-none-any.whl";
        assert!(registry_wheel(url));
        for other in [
            url.replace("patch.socket.dev", "registry.example"),
            url.replace("patch-registry", "patch"),
            url.replace("/pypi/", "/npm/"),
            url.replace("/grant/", "/extra/grant/"),
            url.replace("41041041-", "bad-"),
            url.replace(".whl", ".tar.gz"),
        ] {
            assert!(!registry_wheel(&other), "{other}");
        }
    }
}
