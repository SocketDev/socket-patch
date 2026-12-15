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

use std::io::{Cursor, Read};

use zip::read::ZipFile;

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
