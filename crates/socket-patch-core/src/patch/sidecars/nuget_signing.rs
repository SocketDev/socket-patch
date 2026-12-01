//! Strong-name and Authenticode signatures of the assemblies an in-place
//! NuGet patch replaces (#2198).
//!
//! A NuGet patch replaces a compiled assembly. Two signatures can cover
//! such a file, and both are made over its bytes:
//!
//! * a **strong-name signature**: the CLI header carries the
//!   `COMIMAGE_FLAGS_STRONGNAMESIGNED` flag and names a signature blob. A
//!   public-signed assembly has the flag over an all-zero blob, and a
//!   delay-signed one has the blob without the flag: neither is signed.
//! * an **Authenticode signature**: a non-empty Certificate Table (data
//!   directory 4, whose "RVA" is a file offset).
//!
//! Whether a signature still verifies cannot be checked here without the
//! key maths, so the claim is limited to what a byte comparison proves. The
//! original is read before the write ([`snapshot`]) and the patched file
//! after it ([`signature_record`]). A signature is reported as no longer
//! valid when the original carried one and the patched file either carries
//! none, or carries the same signature bytes over different signed content.
//! A patched file with a DIFFERENT signature was signed again by whoever
//! built it (a publisher may publish its strong-name key) and is not
//! judged.
//!
//! Nothing here can fail a patch: every read error, and every file this
//! reader does not understand, only means less is reported.

use std::ops::Range;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::{SidecarAdvisory, SidecarAdvisoryCode, SidecarRecord, SidecarSeverity};
use crate::patch::apply::{is_safe_relative_subpath, normalize_file_path};

/// `COMIMAGE_FLAGS_STRONGNAMESIGNED` of the CLI header's `Flags`.
const STRONG_NAME_SIGNED: u32 = 0x8;

/// A file larger than this is not read (no assembly is).
const MAX_ASSEMBLY_BYTES: u64 = 256 * 1024 * 1024;

/// Section headers read from one file (the format allows 96).
const MAX_SECTIONS: usize = 96;

/// File names listed in the advisory before a `+N more` tail.
const MAX_LISTED: usize = 3;

/// Where the signatures of a PE file lie, as file byte ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PeSignatures {
    /// The optional header's `CheckSum`: no signature covers it.
    checksum: Range<usize>,
    /// The Certificate Table's data directory entry (empty when the file
    /// has fewer than five directories): no signature covers it.
    certificate_entry: Range<usize>,
    /// The strong-name signature blob of an assembly whose CLI header has
    /// the signed flag. It may still be all zeros (public signing).
    strong_name: Option<Range<usize>>,
    /// The Certificate Table: the Authenticode signature.
    certificate: Option<Range<usize>>,
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let raw = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let raw = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

/// Read the signature locations of a PE image, `None` for anything that is
/// not one this reader understands. Every offset in the file is untrusted:
/// each read is bounds-checked and each sum overflow-checked, so a
/// truncated or hostile file yields `None` or ranges inside `bytes`.
fn read_pe(bytes: &[u8]) -> Option<PeSignatures> {
    if bytes.get(..2)? != b"MZ" {
        return None;
    }
    let pe = usize::try_from(u32_at(bytes, 0x3c)?).ok()?;
    if bytes.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let coff = pe.checked_add(4)?;
    let section_count = usize::from(u16_at(bytes, coff.checked_add(2)?)?).min(MAX_SECTIONS);
    let optional_size = usize::from(u16_at(bytes, coff.checked_add(16)?)?);
    let optional = coff.checked_add(20)?;
    let optional_end = optional.checked_add(optional_size)?;
    if optional_end > bytes.len() {
        return None;
    }
    // PE32 and PE32+ differ in where the data directories start.
    let (directories, count_at) = match u16_at(bytes, optional)? {
        0x10b => (optional.checked_add(96)?, optional.checked_add(92)?),
        0x20b => (optional.checked_add(112)?, optional.checked_add(108)?),
        _ => return None,
    };
    let checksum = optional.checked_add(64)?..optional.checked_add(68)?;
    if checksum.end > optional_end || count_at.checked_add(4)? > optional_end {
        return None;
    }
    let directory_count = usize::try_from(u32_at(bytes, count_at)?).ok()?;
    // Data directory `index`: its own range, then its address and size.
    let directory = |index: usize| -> Option<(Range<usize>, u32, u32)> {
        if index >= directory_count {
            return None;
        }
        let at = directories.checked_add(index.checked_mul(8)?)?;
        let end = at.checked_add(8)?;
        if end > optional_end {
            return None;
        }
        Some((at..end, u32_at(bytes, at)?, u32_at(bytes, at + 4)?))
    };

    // (virtual address, raw size, raw offset) of each section.
    let mut sections = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let at = optional_end.checked_add(index.checked_mul(40)?)?;
        sections.push((
            u32_at(bytes, at.checked_add(12)?)?,
            u32_at(bytes, at.checked_add(16)?)?,
            u32_at(bytes, at.checked_add(20)?)?,
        ));
    }
    // The file range of `size` bytes at `rva`: inside one section's raw
    // data and inside the file.
    let file_range = |rva: u32, size: u32| -> Option<Range<usize>> {
        sections
            .iter()
            .find_map(|&(address, raw_size, raw_offset)| {
                let delta = rva.checked_sub(address)?;
                if delta.checked_add(size)? > raw_size {
                    return None;
                }
                let start = usize::try_from(raw_offset.checked_add(delta)?).ok()?;
                let end = start.checked_add(usize::try_from(size).ok()?)?;
                (end <= bytes.len()).then_some(start..end)
            })
    };

    // The Certificate Table is the one directory addressed by file offset.
    // Eight bytes are the header of one (empty) certificate entry.
    let (certificate_entry, certificate) = match directory(4) {
        Some((entry, offset, size)) => {
            let table = usize::try_from(offset).ok().and_then(|start| {
                let end = start.checked_add(usize::try_from(size).ok()?)?;
                (start != 0 && size >= 8 && end <= bytes.len()).then_some(start..end)
            });
            (entry, table)
        }
        None => (0..0, None),
    };

    // The CLI header: `Flags` at +16, `StrongNameSignature` at +32.
    let strong_name = directory(14).and_then(|(_, rva, size)| {
        if rva == 0 || size < 40 {
            return None;
        }
        let header = file_range(rva, 40)?;
        let flags = u32_at(bytes, header.start + 16)?;
        let blob_rva = u32_at(bytes, header.start + 32)?;
        let blob_size = u32_at(bytes, header.start + 36)?;
        if flags & STRONG_NAME_SIGNED == 0 || blob_rva == 0 || blob_size == 0 {
            return None;
        }
        file_range(blob_rva, blob_size)
    });

    Some(PeSignatures {
        checksum,
        certificate_entry,
        strong_name,
        certificate,
    })
}

/// One signature of a file: its own bytes and the content it covers, each
/// as a SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Signature {
    blob: [u8; 32],
    content: [u8; 32],
}

/// A byte range a signature does not cover.
enum Uncovered<'a> {
    /// A field left where it is (the checksum, a directory entry, the
    /// strong-name blob): its position is part of the content, so two
    /// layouts never hash alike.
    Field(&'a Range<usize>),
    /// The certificate table, which a signing tool appends or drops whole:
    /// a file with and without it has the same content.
    Table(&'a Range<usize>),
}

/// SHA-256 of `bytes` without the `uncovered` ranges.
fn content_digest(bytes: &[u8], uncovered: &[Uncovered<'_>]) -> [u8; 32] {
    let mut ranges: Vec<(Range<usize>, bool)> = uncovered
        .iter()
        .map(|range| match range {
            Uncovered::Field(range) => (*range, true),
            Uncovered::Table(range) => (*range, false),
        })
        .filter(|(range, _)| range.start < range.end)
        .map(|(range, field)| {
            (
                range.start.min(bytes.len())..range.end.min(bytes.len()),
                field,
            )
        })
        .collect();
    ranges.sort_by_key(|(range, _)| range.start);
    let mut hasher = Sha256::new();
    let mut cursor = 0usize;
    for (range, field) in ranges {
        if range.start > cursor {
            hasher.update(&bytes[cursor..range.start]);
        }
        if field {
            hasher.update((range.start as u64).to_le_bytes());
            hasher.update((range.end as u64).to_le_bytes());
        }
        cursor = cursor.max(range.end);
    }
    hasher.update(&bytes[cursor..]);
    hasher.finalize().into()
}

/// What signs a file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Signatures {
    strong_name: Option<Signature>,
    authenticode: Option<Signature>,
    /// The signed flag over an all-zero signature (public signing): no
    /// strong-name signature, but not the delay-signed shape either.
    blank_strong_name: bool,
}

/// The strong-name and Authenticode signatures of `bytes`, `None` each
/// when the file is not signed that way (or is not a PE image at all).
fn signatures_of(bytes: &[u8]) -> Signatures {
    let Some(pe) = read_pe(bytes) else {
        return Signatures::default();
    };
    let empty = 0..0;
    let certificate = pe.certificate.as_ref().unwrap_or(&empty);
    // Authenticode covers everything but the checksum, the table's
    // directory entry and the table. A strong-name signature leaves those
    // out too, and its own blob.
    let authenticode = pe.certificate.as_ref().map(|table| Signature {
        blob: Sha256::digest(&bytes[table.clone()]).into(),
        content: content_digest(
            bytes,
            &[
                Uncovered::Field(&pe.checksum),
                Uncovered::Field(&pe.certificate_entry),
                Uncovered::Table(table),
            ],
        ),
    });
    // All zeros: public signing, which reserves the blob unsigned.
    let signed_blob = pe
        .strong_name
        .as_ref()
        .filter(|blob| bytes[(*blob).clone()].iter().any(|byte| *byte != 0));
    let strong_name = signed_blob.map(|blob| Signature {
        blob: Sha256::digest(&bytes[blob.clone()]).into(),
        content: content_digest(
            bytes,
            &[
                Uncovered::Field(&pe.checksum),
                Uncovered::Field(&pe.certificate_entry),
                Uncovered::Table(certificate),
                Uncovered::Field(blob),
            ],
        ),
    });
    Signatures {
        strong_name,
        authenticode,
        blank_strong_name: pe.strong_name.is_some() && signed_blob.is_none(),
    }
}

/// Read `path` whole when it is a regular file of a plausible size.
fn read_assembly(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let (mut file, metadata) = crate::utils::fs::open_regular_file_sync(path).ok()?;
    if metadata.len() > MAX_ASSEMBLY_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).ok()?);
    file.read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// Whether the patch file key names a file that can be an assembly.
fn names_assembly(normalized: &str) -> bool {
    Path::new(normalized)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dll") || ext.eq_ignore_ascii_case("exe"))
}

/// A signed file of the package, as it was before the write.
#[derive(Debug, Clone)]
struct SignedFile {
    /// The patch record's file key, as given.
    key: String,
    path: PathBuf,
    strong_name: Option<Signature>,
    authenticode: Option<Signature>,
}

/// The signed assemblies among a package's patch files, read BEFORE the
/// patch is written ([`snapshot`]).
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    files: Vec<SignedFile>,
}

impl Snapshot {
    /// No file of the patch was signed: nothing to compare afterwards.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

/// Read which of the patch's `files` (record keys) under `pkg_path` are
/// signed assemblies, before they are replaced. A key that would leave the
/// package directory, a missing file and a file that is not a PE image are
/// all simply not in the snapshot.
pub async fn snapshot<'a>(
    pkg_path: &Path,
    files: impl IntoIterator<Item = &'a String>,
) -> Snapshot {
    let targets: Vec<(String, PathBuf)> = files
        .into_iter()
        .filter_map(|key| {
            let normalized = normalize_file_path(key);
            (is_safe_relative_subpath(normalized) && names_assembly(normalized))
                .then(|| (key.clone(), pkg_path.join(normalized)))
        })
        .collect();
    if targets.is_empty() {
        return Snapshot::default();
    }
    crate::utils::fs::run_blocking(move || Snapshot {
        files: targets
            .into_iter()
            .filter_map(|(key, path)| {
                let signed = signatures_of(&read_assembly(&path)?);
                (signed.strong_name.is_some() || signed.authenticode.is_some()).then_some(
                    SignedFile {
                        key,
                        path,
                        strong_name: signed.strong_name,
                        authenticode: signed.authenticode,
                    },
                )
            })
            .collect(),
    })
    .await
}

/// A file whose signature the patch invalidated.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Invalidated {
    /// The file, relative to the package directory.
    file: String,
    strong_name: Option<Change>,
    authenticode: Option<Change>,
}

/// What became of a signature the original carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    /// The patched file carries the original's signature bytes over
    /// different signed content.
    Stale,
    /// The patched file carries no signature of that kind.
    Removed,
    /// The patched file has the strong-name signed flag over an all-zero
    /// signature (public signing): not signed, and not delay-signed.
    Blank,
}

/// What the write did to one signature: `None` when the original had
/// none, when the patched file is signed with other bytes (signed again,
/// not judged), or when the signed content did not change.
fn change(before: Option<Signature>, after: Option<Signature>) -> Option<Change> {
    match (before?, after) {
        (_, None) => Some(Change::Removed),
        (before, Some(after)) if before.blob == after.blob && before.content != after.content => {
            Some(Change::Stale)
        }
        _ => None,
    }
}

/// Compare the snapshot with the patched files. `written` are the record
/// keys this run wrote (`ApplyResult::files_patched`); a file it did not
/// write is not compared, and one that can no longer be read is skipped.
fn invalidated(before: &Snapshot, written: &[String]) -> Vec<Invalidated> {
    let mut found: Vec<Invalidated> = before
        .files
        .iter()
        .filter(|file| written.contains(&file.key))
        .filter_map(|file| {
            let patched = signatures_of(&read_assembly(&file.path)?);
            let strong_name = match change(file.strong_name, patched.strong_name) {
                Some(Change::Removed) if patched.blank_strong_name => Some(Change::Blank),
                other => other,
            };
            let found = Invalidated {
                file: normalize_file_path(&file.key).to_string(),
                strong_name,
                authenticode: change(file.authenticode, patched.authenticode),
            };
            (found.strong_name.is_some() || found.authenticode.is_some()).then_some(found)
        })
        .collect();
    found.sort_by(|a, b| a.file.cmp(&b.file));
    found
}

/// `files` as the subject of a sentence: the one file, or a count with
/// the first [`MAX_LISTED`] names.
fn subject(files: &[&str]) -> String {
    match files {
        [one] => (*one).to_string(),
        many => {
            let listed = &many[..many.len().min(MAX_LISTED)];
            let more = many.len() - listed.len();
            let tail = if more > 0 {
                format!(", +{more} more")
            } else {
                String::new()
            };
            format!("{} assemblies ({}{tail})", many.len(), listed.join(", "))
        }
    }
}

/// The advisory text for `found` (not empty).
///
/// When every file lost the same kinds of signature the sentence is about
/// them all. Otherwise each kind names the files that lost it: a file
/// whose other signature was signed again is not judged, and must not be
/// said to have lost both.
fn message(found: &[Invalidated]) -> String {
    let lost_strong_name: Vec<&str> = found
        .iter()
        .filter(|f| f.strong_name.is_some())
        .map(|f| f.file.as_str())
        .collect();
    let lost_authenticode: Vec<&str> = found
        .iter()
        .filter(|f| f.authenticode.is_some())
        .map(|f| f.file.as_str())
        .collect();
    let strong_name = !lost_strong_name.is_empty();
    let authenticode = !lost_authenticode.is_empty();
    let all: Vec<&str> = found.iter().map(|f| f.file.as_str()).collect();
    let uniform = (!strong_name || lost_strong_name.len() == all.len())
        && (!authenticode || lost_authenticode.len() == all.len());
    let carry = |files: &[&str]| if files.len() == 1 { "carries" } else { "carry" };
    let mut text = if uniform {
        let one = all.len() == 1;
        let both = strong_name && authenticode;
        let kinds = match (strong_name, authenticode) {
            (true, true) => "strong-name and Authenticode",
            (true, false) => "strong-name",
            _ => "Authenticode",
        };
        format!(
            "NuGet: the patch replaced {}, which {} {kinds} signed; the patched {} no valid \
             signature of {}, because a signature only fits the bytes it was made for.",
            subject(&all),
            if one { "was" } else { "were" },
            if one { "file carries" } else { "files carry" },
            if both { "either kind" } else { "that kind" },
        )
    } else {
        format!(
            "NuGet: the patch replaced signed assemblies, and a signature only fits the bytes \
             it was made for: {} {} no valid strong-name signature, and {} {} no valid \
             Authenticode signature.",
            subject(&lost_strong_name),
            carry(&lost_strong_name),
            subject(&lost_authenticode),
            carry(&lost_authenticode),
        )
    };
    if strong_name {
        text.push_str(
            " Strong-name signatures are never validated by .NET 5+ or .NET Core. .NET \
             Framework validates one on load only where its strong-name bypass does not apply \
             (the bypass, on by default, covers fully signed assemblies that a full-trust \
             application loads from its own directory), and checks an assembly's integrity \
             when it is added to the Global Assembly Cache.",
        );
        if found.iter().any(|f| f.strong_name == Some(Change::Removed)) {
            text.push_str(
                " Here a patched file has no strong-name signature at all; if it still holds \
                 the public key, .NET Framework treats it as delay-signed, which the bypass \
                 does not cover.",
            );
        }
    }
    if authenticode {
        text.push_str(
            " An Authenticode signature matters where a policy or a tool verifies publisher \
             signatures, such as App Control for Business or AppLocker publisher rules.",
        );
    }
    text
}

/// The `nuget_assembly_signature_invalidated` record of a package whose
/// apply just wrote `written` (record keys), given the [`snapshot`] taken
/// before the write. `None` when no signature was invalidated.
///
/// The record carries no files and stands beside the package's own
/// sidecar record (the `.nupkg.metadata` deletion and its advisory), which
/// keeps its shape: one record carries at most one advisory.
pub async fn signature_record(
    package_key: &str,
    before: Snapshot,
    written: &[String],
) -> Option<SidecarRecord> {
    if before.is_empty() || written.is_empty() {
        return None;
    }
    let written = written.to_vec();
    let found = crate::utils::fs::run_blocking(move || invalidated(&before, &written)).await;
    if found.is_empty() {
        return None;
    }
    Some(SidecarRecord {
        purl: package_key.to_string(),
        ecosystem: "nuget".to_string(),
        files: Vec::new(),
        advisory: Some(SidecarAdvisory {
            code: SidecarAdvisoryCode::NugetAssemblySignatureInvalidated,
            severity: SidecarSeverity::Info,
            message: message(&found),
        }),
    })
}

/// Test fixtures: minimal PE images shaped like a managed assembly.
#[cfg(any(test, feature = "test-fixtures"))]
pub mod fixtures {
    /// What [`assembly`] builds.
    #[derive(Debug, Clone, Default)]
    pub struct Assembly<'a> {
        /// PE32+ (`0x20b`) instead of PE32.
        pub pe32_plus: bool,
        /// The CLI header's `Flags` (`0x8` is the strong-name-signed flag).
        pub flags: u32,
        /// The strong-name signature blob the CLI header names.
        pub strong_name: Option<&'a [u8]>,
        /// The Certificate Table (the Authenticode signature).
        pub certificate: Option<&'a [u8]>,
        /// The rest of the section: the code a patch changes.
        pub body: &'a [u8],
    }

    /// A PE image with one section holding a CLI header, the strong-name
    /// blob and `body`, and the certificate table after it: the layout a
    /// compiler writes, cut down to the fields a signature reader needs.
    pub fn assembly(spec: &Assembly<'_>) -> Vec<u8> {
        const PE_AT: usize = 0x80;
        const SECTION_RVA: u32 = 0x2000;
        const SECTION_AT: usize = 0x200;
        let optional_size: usize = if spec.pe32_plus { 240 } else { 224 };
        let directories = if spec.pe32_plus { 112 } else { 96 };
        let blob = spec.strong_name.unwrap_or_default();

        // The section: CLI header (72 bytes), blob, body.
        let mut section = vec![0u8; 72];
        section[0..4].copy_from_slice(&72u32.to_le_bytes());
        section[16..20].copy_from_slice(&spec.flags.to_le_bytes());
        if spec.strong_name.is_some() {
            section[32..36].copy_from_slice(&(SECTION_RVA + 72).to_le_bytes());
            section[36..40].copy_from_slice(&(blob.len() as u32).to_le_bytes());
        }
        section.extend_from_slice(blob);
        section.extend_from_slice(spec.body);

        let mut image = vec![0u8; SECTION_AT];
        image[0..2].copy_from_slice(b"MZ");
        image[0x3c..0x40].copy_from_slice(&(PE_AT as u32).to_le_bytes());
        image[PE_AT..PE_AT + 4].copy_from_slice(b"PE\0\0");
        let coff = PE_AT + 4;
        image[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        image[coff + 16..coff + 18].copy_from_slice(&(optional_size as u16).to_le_bytes());
        let optional = coff + 20;
        let magic: u16 = if spec.pe32_plus { 0x20b } else { 0x10b };
        image[optional..optional + 2].copy_from_slice(&magic.to_le_bytes());
        image[optional + directories - 4..optional + directories]
            .copy_from_slice(&16u32.to_le_bytes());
        let directory = optional + directories;
        // Directory 14: the CLI header.
        image[directory + 14 * 8..directory + 14 * 8 + 4]
            .copy_from_slice(&SECTION_RVA.to_le_bytes());
        image[directory + 14 * 8 + 4..directory + 14 * 8 + 8].copy_from_slice(&72u32.to_le_bytes());
        if let Some(certificate) = spec.certificate {
            // Directory 4: the Certificate Table, by file offset.
            let offset = (SECTION_AT + section.len()) as u32;
            image[directory + 4 * 8..directory + 4 * 8 + 4].copy_from_slice(&offset.to_le_bytes());
            image[directory + 4 * 8 + 4..directory + 4 * 8 + 8]
                .copy_from_slice(&(certificate.len() as u32).to_le_bytes());
        }
        let table = optional + optional_size;
        image[table..table + 5].copy_from_slice(b".text");
        image[table + 8..table + 12].copy_from_slice(&(section.len() as u32).to_le_bytes());
        image[table + 12..table + 16].copy_from_slice(&SECTION_RVA.to_le_bytes());
        image[table + 16..table + 20].copy_from_slice(&(section.len() as u32).to_le_bytes());
        image[table + 20..table + 24].copy_from_slice(&(SECTION_AT as u32).to_le_bytes());

        image.extend_from_slice(&section);
        image.extend_from_slice(spec.certificate.unwrap_or_default());
        image
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{assembly, Assembly};
    use super::*;

    const BLOB: &[u8] = &[0xAB; 128];
    const CERTIFICATE: &[u8] = &[0xCD; 64];

    fn signed(body: &[u8]) -> Vec<u8> {
        assembly(&Assembly {
            flags: 0x9,
            strong_name: Some(BLOB),
            certificate: Some(CERTIFICATE),
            body,
            ..Assembly::default()
        })
    }

    #[test]
    fn reads_both_signatures_of_pe32_and_pe32_plus() {
        for pe32_plus in [false, true] {
            let image = assembly(&Assembly {
                pe32_plus,
                flags: 0x9,
                strong_name: Some(BLOB),
                certificate: Some(CERTIFICATE),
                body: b"code",
            });
            let pe = read_pe(&image).expect("a PE image");
            assert_eq!(&image[pe.strong_name.clone().unwrap()], BLOB);
            assert_eq!(&image[pe.certificate.clone().unwrap()], CERTIFICATE);
            assert_eq!(pe.certificate_entry.len(), 8);
            assert_eq!(pe.checksum.len(), 4);
            let signed = signatures_of(&image);
            assert!(signed.strong_name.is_some() && signed.authenticode.is_some());
            assert!(!signed.blank_strong_name);
        }
    }

    /// The flag without a signature (public signing writes zeros), the
    /// blob without the flag (delay signing) and no blob at all: none is a
    /// strong-name signature.
    #[test]
    fn public_signed_delay_signed_and_unsigned_are_not_strong_name_signed() {
        let zeros = [0u8; 128];
        let cases = [
            ("public signed", 0x9, Some(&zeros[..]), true),
            ("delay signed", 0x1, Some(BLOB), false),
            ("unsigned", 0x1, None, false),
            ("flag over no blob", 0x9, None, false),
        ];
        for (name, flags, strong_name, blank) in cases {
            let image = assembly(&Assembly {
                flags,
                strong_name,
                body: b"code",
                ..Assembly::default()
            });
            assert!(read_pe(&image).is_some(), "{name}: still a PE image");
            let expected = Signatures {
                blank_strong_name: blank,
                ..Signatures::default()
            };
            assert_eq!(signatures_of(&image), expected, "{name}");
        }
    }

    #[test]
    fn a_file_that_is_not_a_pe_image_has_no_signatures() {
        for bytes in [
            &b""[..],
            b"M",
            b"MZ",
            b"hello, world",
            b"PK\x03\x04 a zip",
            &[0u8; 4096],
        ] {
            assert!(read_pe(bytes).is_none());
            assert_eq!(signatures_of(bytes), Signatures::default());
        }
    }

    /// Every prefix of a signed image is read without a panic, and
    /// whatever is reported lies inside the bytes given.
    #[test]
    fn a_truncated_image_never_reads_out_of_bounds() {
        let image = signed(b"some code to patch");
        for len in 0..image.len() {
            let cut = &image[..len];
            if let Some(pe) = read_pe(cut) {
                for range in [pe.strong_name, pe.certificate].into_iter().flatten() {
                    assert!(range.end <= cut.len(), "len {len}: {range:?}");
                }
            }
            let _ = signatures_of(cut);
        }
    }

    /// Header fields set to the largest values, one at a time, and a
    /// stream of pseudo-random images: no panic, no range outside the file.
    #[test]
    fn hostile_header_values_are_refused() {
        let image = signed(b"code");
        let pe_at = 0x80usize;
        let optional = pe_at + 24;
        let directory = optional + 96;
        let section_table = optional + 224;
        let fields: &[(usize, usize)] = &[
            (0x3c, 4),                   // e_lfanew
            (pe_at + 6, 2),              // NumberOfSections
            (pe_at + 20, 2),             // SizeOfOptionalHeader
            (optional + 92, 4),          // NumberOfRvaAndSizes
            (directory + 4 * 8, 4),      // certificate offset
            (directory + 4 * 8 + 4, 4),  // certificate size
            (directory + 14 * 8, 4),     // CLI header RVA
            (directory + 14 * 8 + 4, 4), // CLI header size
            (section_table + 12, 4),     // VirtualAddress
            (section_table + 16, 4),     // SizeOfRawData
            (section_table + 20, 4),     // PointerToRawData
            (0x200 + 32, 4),             // strong-name RVA
            (0x200 + 36, 4),             // strong-name size
        ];
        for &(at, width) in fields {
            for fill in [0xFFu8, 0x7F, 0x00] {
                let mut hostile = image.clone();
                hostile[at..at + width].fill(fill);
                if let Some(pe) = read_pe(&hostile) {
                    for range in [pe.strong_name, pe.certificate].into_iter().flatten() {
                        assert!(range.end <= hostile.len(), "field at {at:#x}: {range:?}");
                    }
                }
                let _ = signatures_of(&hostile);
            }
        }

        // A deterministic xorshift stream over the header bytes.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..2_000 {
            let mut hostile = image.clone();
            for _ in 0..8 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let at = (state as usize) % 0x300;
                hostile[at] = (state >> 32) as u8;
            }
            let _ = signatures_of(&hostile);
        }
    }

    #[test]
    fn the_signed_content_leaves_out_what_no_signature_covers() {
        let image = signed(b"code");
        let Signatures {
            strong_name,
            authenticode,
            ..
        } = signatures_of(&image);
        let pe = read_pe(&image).unwrap();

        // The checksum and the certificate table are outside both.
        let mut other = image.clone();
        other[pe.checksum.clone()].fill(0x11);
        other[pe.certificate.clone().unwrap()].fill(0x22);
        let (strong_name_2, authenticode_2) = {
            let signed = signatures_of(&other);
            (signed.strong_name, signed.authenticode)
        };
        assert_eq!(strong_name.unwrap().content, strong_name_2.unwrap().content);
        assert_eq!(
            authenticode.unwrap().content,
            authenticode_2.unwrap().content
        );
        assert_ne!(authenticode.unwrap().blob, authenticode_2.unwrap().blob);

        // The strong-name blob is inside what Authenticode covers.
        let mut resigned = image.clone();
        resigned[pe.strong_name.clone().unwrap()].fill(0x33);
        let (strong_name_3, authenticode_3) = {
            let signed = signatures_of(&resigned);
            (signed.strong_name, signed.authenticode)
        };
        assert_eq!(strong_name.unwrap().content, strong_name_3.unwrap().content);
        assert_ne!(
            authenticode.unwrap().content,
            authenticode_3.unwrap().content
        );
    }

    /// Write `original` as `lib/net6.0/Lib.dll` of a package, snapshot it,
    /// replace it with `patched`, and return the record.
    async fn record_after(original: &[u8], patched: &[u8]) -> Option<SidecarRecord> {
        let dir = tempfile::tempdir().unwrap();
        let key = "package/lib/net6.0/Lib.dll".to_string();
        let path = dir.path().join("lib").join("net6.0").join("Lib.dll");
        tokio::fs::create_dir_all(path.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::write(&path, original).await.unwrap();
        let before = snapshot(dir.path(), [&key]).await;
        tokio::fs::write(&path, patched).await.unwrap();
        signature_record("pkg:nuget/lib@1.0.0", before, &[key]).await
    }

    #[tokio::test]
    async fn a_patch_that_keeps_the_original_signatures_is_reported() {
        let record = record_after(&signed(b"vulnerable code"), &signed(b"patched code!!!"))
            .await
            .expect("both signatures are stale");
        assert_eq!(record.purl, "pkg:nuget/lib@1.0.0");
        assert_eq!(record.ecosystem, "nuget");
        assert!(record.files.is_empty());
        let advisory = record.advisory.unwrap();
        assert_eq!(
            advisory.code,
            SidecarAdvisoryCode::NugetAssemblySignatureInvalidated
        );
        assert_eq!(advisory.severity, SidecarSeverity::Info);
        assert_eq!(
            advisory.message,
            "NuGet: the patch replaced lib/net6.0/Lib.dll, which was strong-name and \
             Authenticode signed; the patched file carries no valid signature of either kind, \
             because a signature only fits the bytes it was made for. Strong-name signatures \
             are never validated by .NET 5+ or .NET Core. .NET Framework validates one on load \
             only where its strong-name bypass does not apply (the bypass, on by default, \
             covers fully signed assemblies that a full-trust application loads from its own \
             directory), and checks an assembly's integrity when it is added to the Global \
             Assembly Cache. An Authenticode signature matters where a policy or a tool \
             verifies publisher signatures, such as App Control for Business or AppLocker \
             publisher rules."
        );
    }

    #[tokio::test]
    async fn a_patch_without_the_signatures_is_reported_as_removed() {
        let patched = assembly(&Assembly {
            flags: 0x1,
            body: b"patched code!!!",
            ..Assembly::default()
        });
        let advisory = record_after(&signed(b"vulnerable code"), &patched)
            .await
            .expect("both signatures are gone")
            .advisory
            .unwrap();
        assert!(
            advisory
                .message
                .contains("Here a patched file has no strong-name signature at all"),
            "{}",
            advisory.message
        );
        assert!(advisory.message.contains("Authenticode"));
    }

    /// A public-signed patched file (the flag over zeros) carries no
    /// strong-name signature either.
    #[tokio::test]
    async fn a_public_signed_patch_of_a_signed_original_is_reported() {
        let original = assembly(&Assembly {
            flags: 0x9,
            strong_name: Some(BLOB),
            body: b"vulnerable code",
            ..Assembly::default()
        });
        let zeros = [0u8; 128];
        let patched = assembly(&Assembly {
            flags: 0x9,
            strong_name: Some(&zeros),
            body: b"patched code!!!",
            ..Assembly::default()
        });
        let advisory = record_after(&original, &patched)
            .await
            .expect("the strong-name signature is gone")
            .advisory
            .unwrap();
        assert!(advisory
            .message
            .starts_with("NuGet: the patch replaced lib/net6.0/Lib.dll, which was strong-name signed; the patched file carries no valid signature of that kind"));
        assert!(!advisory.message.contains("Authenticode"));
        // The signed flag is still set: the runtime does not read this
        // file as delay-signed, so the message must not say it does.
        assert!(
            !advisory.message.contains("delay-signed"),
            "{}",
            advisory.message
        );
    }

    /// A patched file with other signature bytes was signed again: whether
    /// that signature verifies is not known here, so nothing is claimed.
    #[tokio::test]
    async fn a_patch_signed_again_is_not_reported() {
        let patched = assembly(&Assembly {
            flags: 0x9,
            strong_name: Some(&[0x77; 128]),
            certificate: Some(&[0x88; 64]),
            body: b"patched code!!!",
            ..Assembly::default()
        });
        assert!(record_after(&signed(b"vulnerable code"), &patched)
            .await
            .is_none());
    }

    #[tokio::test]
    async fn an_unsigned_original_and_a_file_that_is_no_assembly_are_not_reported() {
        let unsigned = assembly(&Assembly {
            flags: 0x1,
            body: b"vulnerable code",
            ..Assembly::default()
        });
        let patched = assembly(&Assembly {
            flags: 0x1,
            body: b"patched code!!!",
            ..Assembly::default()
        });
        assert!(record_after(&unsigned, &patched).await.is_none());
        assert!(record_after(b"plain text", b"patched text").await.is_none());
    }

    /// Only the certificate table differs (a signature stripped or
    /// countersigned): the strong-name signature still covers the same
    /// content, so it is not reported; the Authenticode one is.
    #[tokio::test]
    async fn a_change_outside_the_strong_name_content_keeps_that_signature() {
        let original = signed(b"the same code");
        let stripped = assembly(&Assembly {
            flags: 0x9,
            strong_name: Some(BLOB),
            body: b"the same code",
            ..Assembly::default()
        });
        let advisory = record_after(&original, &stripped)
            .await
            .expect("the Authenticode signature is gone")
            .advisory
            .unwrap();
        assert!(advisory.message.contains("which was Authenticode signed"));
        assert!(!advisory.message.contains("Strong-name"));
    }

    #[tokio::test]
    async fn only_written_assemblies_inside_the_package_are_compared() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("pkg");
        tokio::fs::create_dir_all(pkg.join("lib")).await.unwrap();
        tokio::fs::write(dir.path().join("Outside.dll"), signed(b"outside"))
            .await
            .unwrap();
        for name in ["A.dll", "B.dll", "notes.txt"] {
            tokio::fs::write(pkg.join("lib").join(name), signed(b"vulnerable code"))
                .await
                .unwrap();
        }
        let keys: Vec<String> = [
            "package/lib/A.dll",
            "package/lib/B.dll",
            "package/lib/notes.txt",
            "package/lib/Missing.dll",
            "package/../Outside.dll",
        ]
        .iter()
        .map(|key| key.to_string())
        .collect();
        let before = snapshot(&pkg, &keys).await;
        assert_eq!(
            before
                .files
                .iter()
                .map(|f| f.key.as_str())
                .collect::<Vec<_>>(),
            ["package/lib/A.dll", "package/lib/B.dll"],
            "a text file, a missing file and a key that leaves the package are not read"
        );
        for name in ["A.dll", "B.dll"] {
            tokio::fs::write(pkg.join("lib").join(name), signed(b"patched code!!!"))
                .await
                .unwrap();
        }
        // Only A was written by this run.
        let record = signature_record(
            "pkg:nuget/lib@1.0.0",
            before.clone(),
            &["package/lib/A.dll".to_string()],
        )
        .await
        .unwrap();
        assert!(record
            .advisory
            .unwrap()
            .message
            .starts_with("NuGet: the patch replaced lib/A.dll, which was"));
        // Nothing written: nothing to say.
        assert!(signature_record("pkg:nuget/lib@1.0.0", before, &[])
            .await
            .is_none());
    }

    /// With several files the message must not claim a signature was lost
    /// on a file where it was not judged. `A.dll` keeps its original
    /// strong-name signature over new code and was signed again with
    /// Authenticode (not judged); `B.dll` was signed again with a strong
    /// name (not judged) and lost its Authenticode signature.
    #[tokio::test]
    async fn files_that_lost_different_signatures_are_worded_per_kind() {
        let dir = tempfile::tempdir().unwrap();
        let lib = dir.path().join("lib");
        tokio::fs::create_dir_all(&lib).await.unwrap();
        let keys = [
            "package/lib/A.dll".to_string(),
            "package/lib/B.dll".to_string(),
        ];
        for name in ["A.dll", "B.dll"] {
            tokio::fs::write(lib.join(name), signed(b"vulnerable code"))
                .await
                .unwrap();
        }
        let before = snapshot(dir.path(), &keys).await;
        let a = assembly(&Assembly {
            flags: 0x9,
            strong_name: Some(BLOB),
            certificate: Some(&[0x88; 64]),
            body: b"patched code!!!",
            ..Assembly::default()
        });
        let b = assembly(&Assembly {
            flags: 0x9,
            strong_name: Some(&[0x77; 128]),
            body: b"patched code!!!",
            ..Assembly::default()
        });
        tokio::fs::write(lib.join("A.dll"), a).await.unwrap();
        tokio::fs::write(lib.join("B.dll"), b).await.unwrap();
        let message = signature_record("pkg:nuget/lib@1.0.0", before, &keys)
            .await
            .expect("each file lost one signature")
            .advisory
            .unwrap()
            .message;
        assert!(
            message.starts_with(
                "NuGet: the patch replaced signed assemblies, and a signature only fits the \
                 bytes it was made for: lib/A.dll carries no valid strong-name signature, and \
                 lib/B.dll carries no valid Authenticode signature. Strong-name signatures are \
                 never validated"
            ),
            "{message}"
        );
        assert!(!message.contains("either kind"), "{message}");
    }

    #[test]
    fn the_message_counts_and_caps_the_files_it_lists() {
        let found: Vec<Invalidated> = (0..5)
            .map(|i| Invalidated {
                file: format!("lib/net{i}/Lib.dll"),
                strong_name: Some(Change::Stale),
                authenticode: (i == 0).then_some(Change::Stale),
            })
            .collect();
        // File 0 lost both, the others the strong name only: per kind.
        let text = message(&found);
        assert!(
            text.starts_with(
                "NuGet: the patch replaced signed assemblies, and a signature only fits the \
                 bytes it was made for: 5 assemblies (lib/net0/Lib.dll, lib/net1/Lib.dll, \
                 lib/net2/Lib.dll, +2 more) carry no valid strong-name signature, and \
                 lib/net0/Lib.dll carries no valid Authenticode signature. Strong-name"
            ),
            "{text}"
        );
        let two = message(&found[1..3]);
        assert!(
            two.starts_with(
                "NuGet: the patch replaced 2 assemblies (lib/net1/Lib.dll, lib/net2/Lib.dll), \
                 which were strong-name signed; the patched files carry no valid signature of \
                 that kind"
            ),
            "{two}"
        );
    }
}
