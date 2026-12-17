//! How a zip entry's name and unix mode are read where the reading is kept:
//! compared with a record's file keys, written to disk as a path or a mode,
//! hashed, or recorded in a vendor ledger.
//!
//! The zip reader's own accessors are not used for that, because what they
//! return changed with zip 9:
//!
//! * `name()` goes by the name's bytes, UTF-8 when they are valid UTF-8 and
//!   CP437 otherwise. It used to go by the entry's UTF-8 flag.
//! * `unix_mode()` no longer reads the mode an archive written on a DOS
//!   host carries in the high half of its external attributes.
//!
//! The readings here are the earlier ones. They are what Python's `zipfile`
//! does (pip installs an unflagged name at its CP437 spelling, and takes the
//! mode whatever the host), and they are what the file inventories of
//! existing vendor ledgers were recorded with, so a copy vendored by an
//! earlier release still verifies and restores.
//!
//! Composer, NuGet and Go archives are read the same way, for the ledgers'
//! sake, though their own tools are not pip: for a non-ASCII name without
//! the UTF-8 flag, `go` hashes the name's bytes as stored, so the dirhash
//! computed here differs from its `h1:`. Go's own writer sets the flag.
//!
//! A reader that only tests a name's ASCII structure (a `.dist-info/RECORD`
//! suffix, a `META-INF/` prefix) can take the zip reader's `name()`: every
//! decoding agrees on ASCII bytes, and none turns another byte into an
//! ASCII character.

use std::io::{self, Cursor, Read, Seek, SeekFrom};

use zip::read::ZipFile;

#[derive(Clone, Copy)]
enum NameEncoding {
    /// JVM member names are UTF-8 regardless of bit 11.
    Utf8,
    /// Read unflagged names as CP437 for package inventories.
    Header,
}

/// The JVM and wheel installers use the name in the central header. Even
/// the zip reader's raw index can use a Unicode Path in its place and
/// coalesce entries. Inspect the original directory in one buffered pass,
/// without seeking to local headers or inflating any members.
pub(crate) fn check_directory_names(reader: impl Read, limit: u64) -> io::Result<()> {
    directory_layout(reader, limit, NameEncoding::Utf8).map(|_| ())
}

/// Count the headers before duplicate names can be coalesced and
/// measure the bytes occupied by them and their variable fields.
fn directory_layout(
    reader: impl Read,
    limit: u64,
    encoding: NameEncoding,
) -> io::Result<(u64, u64)> {
    use crate::patch::archive_limits::MAX_ENTRIES;

    let mut remaining = limit;
    let mut input = io::BufReader::new(reader);
    let mut fields = Vec::new();
    for index in 0..=MAX_ENTRIES {
        let mut header = [0; 46];
        input.read_exact(&mut header[..4])?;
        if !header.starts_with(b"PK\x01\x02") {
            return Ok((limit - remaining, index as u64));
        }
        if index == MAX_ENTRIES {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                format!("it holds more than {MAX_ENTRIES} entries"),
            ));
        }
        input.read_exact(&mut header[4..])?;
        let name = usize::from(u16::from_le_bytes([header[28], header[29]]));
        let extra = usize::from(u16::from_le_bytes([header[30], header[31]]));
        let comment = usize::from(u16::from_le_bytes([header[32], header[33]]));
        let len = name + extra + comment;
        remaining = remaining
            .checked_sub((header.len() + len) as u64)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    "its central directory exceeds the byte limit",
                )
            })?;
        fields.resize(len, 0);
        input.read_exact(&mut fields)?;
        // A Unicode Path can change the decoded name even if the bytes
        // match. The reader sets bit 11 on a valid replacement.
        let flags = u16::from_le_bytes([header[8], header[9]]);
        let uses_utf8 = matches!(encoding, NameEncoding::Utf8) || flags & UTF8_NAME_FLAG != 0;
        if replaces_name(&fields[..name], &fields[name..name + extra], uses_utf8) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a Unicode Path field disagrees with the member name",
            ));
        }
    }
    unreachable!("a header past the limit returns an error")
}

/// Info-ZIP records the CRC32 of the original header name so a rename
/// leaves a harmless stale field. Match zip's two checks before treating
/// the extra field as a replacement. Compute the CRC at most once per name.
fn replaces_name(name: &[u8], mut extra: &[u8], uses_utf8: bool) -> bool {
    let mut crc = None;
    while let [id0, id1, lo, hi, rest @ ..] = extra {
        let size = usize::from(u16::from_le_bytes([*lo, *hi]));
        let Some((value, next)) = rest.split_at_checked(size) else {
            break;
        };
        extra = next;
        if u16::from_le_bytes([*id0, *id1]) != 0x7075 || value.len() < 5 {
            continue;
        }
        // A version byte and a little-endian CRC precede the UTF-8 name.
        let path = &value[5..];
        if (path == name && (uses_utf8 || name.is_ascii())) || std::str::from_utf8(path).is_err() {
            continue;
        }
        let expected = crc.get_or_insert_with(|| {
            let mut crc = flate2::Crc::new();
            crc.update(name);
            crc.sum().to_le_bytes()
        });
        if value[1..5] == *expected {
            return true;
        }
    }
    false
}

/// Read up to eight little-endian bytes from a checked ZIP field.
pub(crate) fn le(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0u64, |n, b| (n << 8) | u64::from(*b))
}

/// Check the footer immediately after the directory the reader chose.
/// Readers that stop at an entry count and installers that read by byte
/// length must see the same headers. A second end signature can change
/// which directory an installer finds, even with a truncated comment.
fn package_footer(tail: &[u8], offset: u64, size: u64, count: u64) -> bool {
    const END: &[u8; 4] = b"PK\x05\x06";
    let zip64 = tail.starts_with(b"PK\x06\x06");
    let end = if zip64 {
        // A standard single-disk ZIP64 end record and its locator.
        // Other layouts cannot be assumed to work with wheel installers.
        if tail.len() < 76
            || le(&tail[4..12]) != 44
            || le(&tail[16..24]) != 0
            || le(&tail[24..32]) != count
            || le(&tail[32..40]) != count
            || le(&tail[40..48]) != size
            || le(&tail[48..56]) != offset
            || &tail[56..60] != b"PK\x06\x07"
            || le(&tail[60..64]) != 0
            || le(&tail[64..72]) != offset + size
            || le(&tail[72..76]) != 1
        {
            return false;
        }
        &tail[76..]
    } else {
        tail
    };
    if end.len() < 22
        || !end.starts_with(END)
        || le(&end[4..8]) != 0
        || le(&end[20..22]) != (end.len() - 22) as u64
        || (end.len() > 22 && end[4..].windows(4).any(|sig| sig == END))
    {
        return false;
    }
    // The reader consults a locator only if at least one of these
    // fields has a ZIP64 sentinel. Other readers always consult it.
    let max16 = u64::from(u16::MAX);
    let max32 = u64::from(u32::MAX);
    let uses_locator =
        le(&end[10..12]) == max16 || le(&end[12..16]) == max32 || le(&end[16..20]) == max32;
    let agrees = |field: &[u8], actual, sentinel| {
        let value = le(field);
        value == actual || (zip64 && value == sentinel)
    };
    (!zip64 || uses_locator)
        && agrees(&end[8..10], count, max16)
        && agrees(&end[10..12], count, max16)
        && agrees(&end[12..16], size, max32)
        && agrees(&end[16..20], offset, max32)
}

/// Validate the directory chosen by the reader before using any of its
/// names. The inputs here are a borrowed file handle or a cursor over a
/// slice, so cloning never copies the archive into memory.
pub(crate) fn package_archive<R: Read + Seek + Clone>(
    mut reader: R,
) -> zip::result::ZipResult<zip::ZipArchive<R>> {
    let archive = zip::ZipArchive::new(reader.clone())?;
    let start = archive.central_directory_start();
    let end = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(start))?;
    let (size, count) =
        directory_layout(&mut reader, end.saturating_sub(start), NameEncoding::Header)?;
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "inconsistent package ZIP directory",
        )
    };
    let offset = start.checked_sub(archive.offset()).ok_or_else(invalid)?;
    // Counted directory bytes are bounded by the file length. Read at
    // most a standard ZIP64 footer and a maximum-length archive comment.
    let remaining = end.checked_sub(start + size).ok_or_else(invalid)?;
    if remaining > 76 + 22 + u64::from(u16::MAX) {
        return Err(invalid().into());
    }
    // A locator immediately before a classic footer can also be
    // hidden in the last member comment. Inspect that boundary too.
    let prefix = (start + size).min(20);
    reader.seek(SeekFrom::Start(start + size - prefix))?;
    let mut buf = vec![0; (prefix + remaining) as usize];
    reader.read_exact(&mut buf)?;
    let (previous, tail) = buf.split_at(prefix as usize);
    if (tail.starts_with(b"PK\x05\x06")
        && previous.len() == 20
        && previous.starts_with(b"PK\x06\x07"))
        || !package_footer(tail, offset, size, count)
    {
        return Err(invalid().into());
    }
    Ok(archive)
}

/// Open a member by the exact bytes of its name and decompress its contents.
/// In zip 9.9, `by_name` can fall back to a decoded CP437 alias, while
/// `by_name_raw` also returns the compressed stream.
pub(crate) fn by_exact_name<'a, 'b>(
    archive: &'a mut zip::ZipArchive<Cursor<&'b [u8]>>,
    name: &str,
) -> zip::result::ZipResult<ZipFile<'a, Cursor<&'b [u8]>>> {
    use zip::result::ZipError::FileNotFound;

    let index = archive
        .index_for_name_raw(name.as_bytes())
        .ok_or(FileNotFound)?;
    // The raw index can still contain an Info-ZIP Unicode Path alias.
    // Confirm the original bytes in the central header. Cloning shares
    // both the parsed metadata and the borrowed archive bytes.
    let at = usize::try_from(archive.by_index_data(index)?.central_header_start())
        .map_err(|_| FileNotFound)?;
    let bytes = archive.clone().into_inner().into_inner();
    let header = bytes
        .get(at..)
        .filter(|h| h.len() >= 46)
        .ok_or(FileNotFound)?;
    let len = usize::from(u16::from_le_bytes([header[28], header[29]]));
    if header.get(46..46 + len) != Some(name.as_bytes()) {
        return Err(FileNotFound);
    }
    archive.by_index(index)
}

/// The general-purpose flag of a zip entry that says its name is UTF-8.
const UTF8_NAME_FLAG: u16 = 1 << 11;

/// The file-type bits of a symlink's unix mode.
const S_IFLNK: u32 = 0o120000;

/// The characters of the bytes `0x80..=0xff` in CP437.
#[rustfmt::skip]
const CP437_UPPER: [char; 128] = [
    'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å',
    'É', 'æ', 'Æ', 'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ',
    'á', 'í', 'ó', 'ú', 'ñ', 'Ñ', 'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»',
    '░', '▒', '▓', '│', '┤', '╡', '╢', '╖', '╕', '╣', '║', '╗', '╝', '╜', '╛', '┐',
    '└', '┴', '┬', '├', '─', '┼', '╞', '╟', '╚', '╔', '╩', '╦', '╠', '═', '╬', '╧',
    '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘', '┌', '█', '▄', '▌', '▐', '▀',
    'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ', '∞', 'φ', 'ε', '∩',
    '≡', '±', '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²', '■', '\u{a0}',
];

/// The name of `entry`: UTF-8 when the entry sets the UTF-8 flag (a byte
/// sequence that is not UTF-8 becomes U+FFFD), CP437 when it does not.
pub(crate) fn name<R: Read + ?Sized>(entry: &ZipFile<'_, R>) -> String {
    decode_name(entry.name_raw(), entry.flags().as_u16())
}

/// [`name`] of the raw name `raw` under the general-purpose flags `flags`.
fn decode_name(raw: &[u8], flags: u16) -> String {
    if flags & UTF8_NAME_FLAG != 0 || raw.is_ascii() {
        return String::from_utf8_lossy(raw).into_owned();
    }
    raw.iter()
        .map(|&byte| match byte.checked_sub(0x80) {
            Some(upper) => CP437_UPPER[usize::from(upper)],
            None => char::from(byte),
        })
        .collect()
}

/// The unix mode of `entry`: the high half of its external attributes when
/// that holds anything, whatever host the archive says it was written on,
/// and otherwise what the zip reader makes of the attributes.
pub(crate) fn unix_mode<R: Read + ?Sized>(entry: &ZipFile<'_, R>) -> Option<u32> {
    match entry.external_attributes() >> 16 {
        0 => entry.unix_mode(),
        mode => Some(mode),
    }
}

/// Whether `entry` carries a mode a unix extractor may execute.
pub(crate) fn is_executable<R: Read + ?Sized>(entry: &ZipFile<'_, R>) -> bool {
    unix_mode(entry).is_some_and(|mode| mode & 0o111 != 0)
}

/// Whether `entry` carries the mode of a symlink.
pub(crate) fn is_symlink<R: Read + ?Sized>(entry: &ZipFile<'_, R>) -> bool {
    unix_mode(entry).is_some_and(|mode| mode & S_IFLNK == S_IFLNK)
}

#[cfg(test)]
pub(crate) mod testing {
    /// An Info-ZIP Unicode Path for "note.txt". A stale field describes
    /// the file before a rename, so its CRC no longer matches.
    pub(crate) fn with_unicode_path(path: &[u8], stale: bool) -> Vec<u8> {
        named_with_unicode_path("note.txt", path, stale)
    }

    pub(crate) fn named_with_unicode_path(name: &str, path: &[u8], stale: bool) -> Vec<u8> {
        use std::io::{Cursor, Write as _};

        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let mut options = zip::write::FullFileOptions::default();
        let mut crc = flate2::Crc::new();
        crc.update(name.as_bytes());
        let crc = if stale { 0 } else { crc.sum() };
        let mut field = vec![1];
        field.extend_from_slice(&crc.to_le_bytes());
        field.extend_from_slice(path);
        options.add_extra_field(0x7075, field, false).unwrap();
        writer.start_file(name, options).unwrap();
        writer.write_all(b"notes").unwrap();
        writer.finish().unwrap().into_inner()
    }

    /// `zip` with every entry's made-by host set to DOS in the central
    /// directory, as an archiver on Windows writes it, the external
    /// attributes left as they are. For archives whose member bytes do not
    /// spell a central header.
    pub(crate) fn written_on_dos(mut zip: Vec<u8>) -> Vec<u8> {
        let mut entries = 0;
        for at in 0..zip.len().saturating_sub(6) {
            if &zip[at..at + 4] == b"PK\x01\x02" {
                zip[at + 5] = 0;
                entries += 1;
            }
        }
        assert_ne!(entries, 0, "the archive has a central directory");
        zip
    }
}

#[cfg(test)]
mod tests {
    use super::testing::written_on_dos;
    use super::*;
    use crate::patch::jar_members::testing::{rename_raw, without_utf8_flag};
    use std::io::{Cursor, Write as _};

    #[test]
    fn a_unicode_path_cannot_change_the_encoding_of_a_package_name() {
        let name = "café.txt";
        let zip = |stale| testing::named_with_unicode_path(name, name.as_bytes(), stale);
        package_archive(Cursor::new(zip(false))).unwrap();
        package_archive(Cursor::new(without_utf8_flag(zip(true)))).unwrap();
        let unflagged = without_utf8_flag(zip(false));
        // The same bytes mean something different in CP437.
        assert!(package_archive(Cursor::new(&unflagged)).is_err());
        // The JVM takes the bytes as UTF-8 either way.
        crate::patch::jar_members::Jar::of_bytes(&unflagged).unwrap();
    }

    #[test]
    fn package_end_check_ignores_member_comments_and_stored_archives() {
        let inner = zip_of(&[("note.txt", b"notes", 0o644)]);
        let mut outer = zip_of(&[("data.zip", &inner, 0o644)]);
        let end = outer.len() - 22;
        let start = u32::from_le_bytes(outer[end + 16..end + 20].try_into().unwrap()) as usize;
        let size = end - start + 22;
        // The entry comment is data, even if it looks like an end record.
        let comment = inner[inner.len() - 22..].to_vec();
        outer[start + 32..start + 34].copy_from_slice(&22u16.to_le_bytes());
        outer[end + 12..end + 16].copy_from_slice(&(size as u32).to_le_bytes());
        outer.splice(end..end, comment);
        let archive = package_archive(Cursor::new(&outer)).unwrap();
        assert_eq!(archive.len(), 1);
    }

    #[test]
    fn package_directories_cannot_fall_back_past_a_second_end_record() {
        let mut zip = zip_of(&[("note.txt", b"notes", 0o644)]);
        package_archive(Cursor::new(&zip)).unwrap();
        let mut extra = zip[zip.len() - 22..].to_vec();
        extra[4] = 1;
        zip.extend(extra);
        assert!(package_archive(Cursor::new(&zip)).is_err());
    }

    #[test]
    fn package_end_comment_must_identify_one_directory() {
        let mut zip = zip_of(&[("note.txt", b"notes", 0o644)]);
        let end = zip.len() - 22;
        // A normal comment, including a maximum-length comment, is fine.
        zip[end + 20..].copy_from_slice(&u16::MAX.to_le_bytes());
        zip.resize(zip.len() + usize::from(u16::MAX), b'a');
        package_archive(Cursor::new(&zip)).unwrap();
        // Readers that search backwards for a signature can pick a
        // truncated record that another reader ignores.
        let last = zip.len() - 22;
        zip[last..last + 4].copy_from_slice(b"PK\x05\x06");
        assert!(package_archive(Cursor::new(&zip)).is_err());
    }

    #[test]
    fn package_end_cannot_hide_outside_the_comment_limit() {
        let mut zip = zip_of(&[("note.txt", b"notes", 0o644)]);
        let mut extra = zip[zip.len() - 22..].to_vec();
        extra[4] = 1;
        zip.resize(zip.len() + 65_522, 0);
        zip.extend(extra);
        assert!(package_archive(Cursor::new(&zip)).is_err());
    }

    #[test]
    fn package_count_and_directory_size_must_agree() {
        let mut zip = zip_of(&[("a", b"one", 0o644), ("b", b"two", 0o644)]);
        assert_eq!(package_archive(Cursor::new(&zip)).unwrap().len(), 2);
        let end = zip.len() - 22;
        for start in [end + 8, end + 10] {
            zip[start..start + 2].copy_from_slice(&1u16.to_le_bytes());
        }
        assert!(package_archive(Cursor::new(&zip)).is_err());
    }

    #[test]
    fn package_zip64_must_describe_the_same_directory() {
        let mut zip = zip_of(&[("note.txt", b"notes", 0o644)]);
        let mut end = zip.split_off(zip.len() - 22);
        let offset = zip.len() as u64;
        let size = u32::from_le_bytes(end[12..16].try_into().unwrap());
        let start = u32::from_le_bytes(end[16..20].try_into().unwrap());
        zip.extend(b"PK\x06\x06");
        zip.extend(44u64.to_le_bytes());
        zip.extend([45, 0, 45, 0]);
        zip.extend([0; 8]);
        zip.extend(1u64.to_le_bytes());
        zip.extend(1u64.to_le_bytes());
        zip.extend(u64::from(size).to_le_bytes());
        zip.extend(u64::from(start).to_le_bytes());
        zip.extend(b"PK\x06\x07");
        zip.extend([0; 4]);
        zip.extend(offset.to_le_bytes());
        zip.extend(1u32.to_le_bytes());
        end[8..20].fill(0xff);
        zip.extend(end);
        assert_eq!(package_archive(Cursor::new(&zip)).unwrap().len(), 1);
        // A locator without placeholders can be ignored by one
        // reader while another reader still uses the ZIP64 record.
        let at = zip.len() - 22;
        zip[at + 8..at + 12].copy_from_slice(&[1, 0, 1, 0]);
        zip[at + 12..at + 16].copy_from_slice(&size.to_le_bytes());
        zip[at + 16..at + 20].copy_from_slice(&start.to_le_bytes());
        assert!(package_archive(Cursor::new(&zip)).is_err());
    }

    /// A zip of `members`, each `(name, bytes, unix mode)`. A member whose
    /// mode is a symlink's is written as a link to its bytes.
    fn zip_of(members: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, bytes, mode) in members {
            let opts = zip::write::SimpleFileOptions::default().unix_permissions(*mode);
            if mode & S_IFLNK == S_IFLNK {
                let target = std::str::from_utf8(bytes).unwrap();
                zip.add_symlink(*name, target, opts).unwrap();
            } else {
                zip.start_file(*name, opts).unwrap();
                zip.write_all(bytes).unwrap();
            }
        }
        zip.finish().unwrap().into_inner()
    }

    /// What `read` makes of each entry of `zip`, in order.
    fn each<T>(zip: &[u8], read: impl Fn(&ZipFile<'_, Cursor<&[u8]>>) -> T) -> Vec<T> {
        let mut archive = zip::ZipArchive::new(Cursor::new(zip)).unwrap();
        (0..archive.len())
            .map(|i| read(&archive.by_index(i).unwrap()))
            .collect()
    }

    /// [`name`] of each entry of `zip`.
    fn our_names(zip: &[u8]) -> Vec<String> {
        each(zip, |entry| name(entry))
    }

    /// The zip reader's own name of each entry of `zip`.
    fn their_names(zip: &[u8]) -> Vec<String> {
        each(zip, |entry| entry.name().unwrap().into_owned())
    }

    /// A name is read by its entry's UTF-8 flag: UTF-8 with it, CP437
    /// without. The zip reader reads an unflagged name that is valid UTF-8
    /// as UTF-8, which is not the path pip installs that member at.
    #[test]
    fn a_name_is_read_by_the_utf8_flag() {
        // `pkg/ünï.py`, and the same bytes read as CP437.
        const NAME: &str = "pkg/\u{fc}n\u{ef}.py";
        const AS_CP437: &str = "pkg/\u{251c}\u{255d}n\u{251c}\u{bb}.py";

        let flagged = zip_of(&[(NAME, b"x", 0o644)]);
        assert_eq!(our_names(&flagged), [NAME]);

        let unflagged = without_utf8_flag(flagged);
        assert_eq!(their_names(&unflagged), [NAME]);
        assert_eq!(our_names(&unflagged), [AS_CP437]);

        // The CP437 spelling of the name, unflagged, is `NAME`.
        let cp437 = rename_raw(
            zip_of(&[("pkg/LnL.py", b"x", 0o644)]),
            "pkg/LnL.py",
            b"pkg/\x81n\x8b.py",
        );
        assert_eq!(our_names(&cp437), [NAME]);

        // Flagged bytes that are not UTF-8 are replaced, not read as CP437.
        assert_eq!(decode_name(b"a\xffb", UTF8_NAME_FLAG), "a\u{fffd}b");
    }

    /// The CP437 table is the zip reader's: a name that is not UTF-8 is one
    /// the reader decodes as CP437 too, whatever byte it holds.
    #[test]
    fn the_cp437_table_is_the_zip_readers() {
        let placeholder = format!("p/{}.py", "_".repeat(128));
        let mut raw = b"p/".to_vec();
        raw.extend(0x80..=0xffu8);
        raw.extend_from_slice(b".py");
        let zip = rename_raw(
            zip_of(&[(placeholder.as_str(), b"x", 0o644)]),
            &placeholder,
            &raw,
        );
        let theirs = their_names(&zip);
        assert_eq!(theirs[0].chars().count(), raw.len());
        assert_eq!(our_names(&zip), theirs);
    }

    /// A mode in the high half of the external attributes is the entry's
    /// mode whatever host wrote the archive. The zip reader does not read
    /// it from an archive written on DOS.
    #[test]
    fn a_mode_is_read_whatever_the_host() {
        let unix = zip_of(&[
            ("bin/tool", b"#!/bin/sh\n", 0o755),
            ("doc.txt", b"doc", 0o644),
            ("link", b"doc.txt", S_IFLNK | 0o777),
        ]);
        let ours = |zip: &[u8]| {
            each(zip, |entry| {
                (is_executable(entry), is_symlink(entry), unix_mode(entry))
            })
        };
        let expected = [
            (true, false, Some(0o100755)),
            (false, false, Some(0o100644)),
            (true, true, Some(S_IFLNK | 0o777)),
        ];
        assert_eq!(ours(&unix), expected);

        let dos = written_on_dos(unix);
        assert_eq!(ours(&dos), expected);
        let theirs = each(&dos, |entry| (entry.is_symlink(), entry.unix_mode()));
        assert_eq!(theirs, [(false, Some(0o100664)); 3]);
    }
}
