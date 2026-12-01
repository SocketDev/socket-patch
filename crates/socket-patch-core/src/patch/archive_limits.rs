//! The limits the tarball and zip readers hold an archive to.
//!
//! Two readers decode a whole archive into a map of its members: the
//! tarball reader ([`crate::patch::package`]: npm tarballs, Python sdists)
//! and the zip reader of the vendored-artifact checks
//! (`vendor::verify::read_zip_to_map`: wheels, `.nupkg`). Both were sized
//! for patch archives of a few kilobytes: 64 MiB unpacked, 10,000 entries,
//! 16 MiB for one tarball member. They read whole packages now, and released
//! packages are larger than that, so a patch for one could not be vendored
//! or checked:
//!
//! | Package | Archive | Unpacked | Entries | Largest member |
//! |---|---|---|---|---|
//! | `next-15.1.0.tgz` | 24.1 MiB | 115.0 MiB | 6,873 | 10.2 MiB |
//! | `@mui/icons-material-6.2.1.tgz` | 1.6 MiB | 17.2 MiB | 31,858 | 2.2 MiB |
//! | `@next/swc-linux-x64-gnu-15.1.0.tgz` | 44.2 MiB | 135.7 MiB | 3 | 135.7 MiB |
//! | `onnxruntime-node-1.20.1.tgz` | 66.8 MiB | 180.1 MiB | 36 | 27.3 MiB |
//! | `ansible-11.1.0` (wheel) | 49.0 MiB | 185.1 MiB | 21,105 | 2.7 MiB |
//! | `py_rattler-0.23.2` (wheel) | 20.4 MiB | 55.8 MiB | 69 | 55.4 MiB |
//! | `PyQt6_Qt6-6.8.1` (wheel) | 77.1 MiB | 200.1 MiB | 2,476 | 30.6 MiB |
//! | `xgboost-2.1.3` (wheel) | 146.8 MiB | 239.3 MiB | 47 | 238.5 MiB |
//! | `paddlepaddle-2.6.2` (wheel) | 120.1 MiB | 430.0 MiB | 2,478 | 219.4 MiB |
//!
//! # The limits
//!
//! The sizes an archive declares for its members are the author's claim, so
//! the byte limit is on what is actually inflated; a declared size only
//! refuses an archive sooner.
//!
//! * `max_entries`: 200,000 entries, the jar reader's count
//!   ([`crate::patch::jar_members`]). Six times the largest tarball measured
//!   above and nine times the largest wheel.
//! * `max_inflated_bytes`: 1 GiB inflated in one read of one archive, which
//!   is what the jar reader, which holds a digest per member, may inflate
//!   and what the registry extractors may unpack to disk
//!   (`vendor::registry_fetch`). Both readers here hold what they inflate,
//!   so this, beside the archive's own bytes, is what reading one archive
//!   may take in memory (see "What a read costs" below). It is what a
//!   download at the 256 MiB cap unpacks to at 4:1 (compiled wheels sit
//!   between 1.6:1 and 4.3:1). The two largest wheels measured within the
//!   download cap are within it: `mkl-2025.0.1` (176.2 MiB, 521.1 MiB
//!   unpacked) and `tensorflow_cpu-2.18.0` (219.6 MiB, 945.6 MiB unpacked,
//!   603.3 MiB of it one member). It was 512 MiB, which refused both.
//! * `max_inflate_ratio` past `ratio_floor_bytes`: no more than 100 times
//!   the archive's own size, once past the 64 MiB (the old limit) every
//!   archive may use, so nothing that was read whole before is refused now.
//!   Deflate reaches 1000:1 on a crafted stream. The packages above are
//!   between 1.6:1 and 11:1 by their members' bytes, and the tarball of
//!   31,858 small files is 26:1 counted as the tarball reader counts it
//!   (below). This keeps a small hostile archive from spending the whole
//!   1 GiB: one must be 10.3 MiB on disk to inflate that far.
//!
//! # What a read costs
//!
//! A read holds every member once, beside the archive's own bytes. Measured
//! on macOS (aarch64, a debug build) with an npm tarball of 17 MiB that
//! unpacks to 1,000 MiB, `vendor` peaked at 1,079 MiB resident,
//! `vendor --check` at 1,055 MiB and `vex` at 1,059 MiB; with one that
//! unpacks to 500 MiB, at 577, 552 and 557 MiB. So a read takes what it
//! inflates, the archive and some 60 MiB: at the limits, 1.3 GiB for a
//! download of 256 MiB and 1.6 GiB for a committed file of 512 MiB. A
//! crafted archive must be 10.3 MiB itself to cost the first. A check that
//! hashed each member as it inflates would hold the archive alone; every
//! caller takes the map of members today (the checks of a tarball and of a
//! wheel, the reuse of a committed artifact, the repair download), so that
//! is a change to each of them, which this limit does not wait for.
//!
//! There is no separate limit on one member: `libxgboost.so` is 238.5 MiB
//! and `_catboost.so` 281.9 MiB, so a member may be as large as what is left
//! of its archive's budget. The tarball reader checks a member's declared
//! size against that before it allocates for it, so a header cannot claim
//! more than the archive's own size allows.
//!
//! For a tarball the bytes counted are those of the tar stream the gzip
//! layer inflates: every member's 512-byte header and padding as well as
//! its content. For a zip they are the members' contents.
//!
//! # A limit is an error
//!
//! [`Bounded`] fails on the first byte past the budget. A reader that stops
//! at its limit (`Read::take`) hands the tar parser an end of input, which
//! the parser takes for the end of the archive when it falls between two
//! entries: every entry after it is then never seen, and no error is
//! raised. The text of a limit error says which limit, and what the archive
//! holds or unpacks to where its own headers say.

use std::io::Read;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

// One set of limits on a package, for every path that reads, unpacks or
// downloads one, so that a package one path takes is not refused by
// another for its size alone. The other modules name these.

/// Entries one package may hold.
pub(crate) const MAX_ENTRIES: usize = 200_000;
/// Bytes one package may unpack to: in memory for the readers that hold
/// what they inflate, on disk for the extractors.
pub(crate) const MAX_INFLATED_BYTES: u64 = 1024 * MIB;
/// Unpacked bytes allowed per archive byte, past [`RATIO_FLOOR_BYTES`].
pub(crate) const MAX_INFLATE_RATIO: u64 = 100;
/// What any archive may unpack to, however small it is.
pub(crate) const RATIO_FLOOR_BYTES: u64 = 64 * MIB;
/// Bytes of one package that are downloaded, from the patch service or a
/// registry. A download is held in memory.
pub(crate) const MAX_DOWNLOAD_BYTES: u64 = 256 * MIB;
/// Bytes of one committed artifact, or of one file of a committed
/// directory, that are read. A committed file is held in memory.
pub(crate) const MAX_ON_DISK_BYTES: u64 = 512 * MIB;

/// The limits one read of one archive is held to (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ArchiveLimits {
    /// Entries one archive may hold.
    pub(crate) max_entries: usize,
    /// Bytes one read of one archive may inflate.
    pub(crate) max_inflated_bytes: u64,
    /// Inflated bytes allowed per archive byte, past `ratio_floor_bytes`.
    pub(crate) max_inflate_ratio: u64,
    /// What any archive may inflate to, however small it is.
    pub(crate) ratio_floor_bytes: u64,
}

impl ArchiveLimits {
    /// The limits of the readers that hold every member in memory.
    pub(crate) const IN_MEMORY: Self = Self {
        max_entries: MAX_ENTRIES,
        max_inflated_bytes: MAX_INFLATED_BYTES,
        max_inflate_ratio: MAX_INFLATE_RATIO,
        ratio_floor_bytes: RATIO_FLOOR_BYTES,
    };

    /// One limit on the inflated bytes and no other: for an extractor with
    /// its own entry count, which unpacks to disk and has no use for the
    /// ratio.
    pub(crate) const fn inflated_only(max_inflated_bytes: u64) -> Self {
        Self {
            max_entries: usize::MAX,
            max_inflated_bytes,
            max_inflate_ratio: 1,
            ratio_floor_bytes: max_inflated_bytes,
        }
    }

    /// What one read of an archive of `archive_len` bytes may inflate.
    pub(crate) fn budget(&self, archive_len: u64) -> Budget {
        let by_ratio = archive_len.saturating_mul(self.max_inflate_ratio);
        Budget {
            bytes: self
                .max_inflated_bytes
                .min(self.ratio_floor_bytes.max(by_ratio)),
            archive_len,
            limits: *self,
        }
    }

    /// The error text of an archive with more entries than the limit.
    /// `found` is the count the archive itself declares (a zip's
    /// directory); a tar stream declares none.
    pub(crate) fn too_many_entries(&self, found: Option<usize>) -> String {
        match found {
            Some(found) => format!(
                "it holds {found} entries, over the limit of {}",
                self.max_entries
            ),
            None => format!(
                "it holds more than {} entries, the limit for one archive",
                self.max_entries
            ),
        }
    }
}

/// What an archive says it unpacks to, for the text of a limit error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unpacked {
    /// The sum its directory declares for its members (a zip).
    Declared(u64),
    /// What it has unpacked plus the size its next member declares (a tar
    /// stream, which declares its members one at a time).
    AtLeast(u64),
    /// Nothing: the limit was met while inflating.
    Unknown,
}

/// The inflated bytes one read of one archive may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Budget {
    bytes: u64,
    archive_len: u64,
    limits: ArchiveLimits,
}

impl Budget {
    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }

    /// The limits the budget was taken from.
    pub(crate) fn limits(&self) -> &ArchiveLimits {
        &self.limits
    }

    /// The error text of an archive that unpacks to more than the budget.
    pub(crate) fn exceeded(&self, unpacked: Unpacked) -> String {
        let limits = &self.limits;
        let capped = self.bytes >= limits.max_inflated_bytes;
        let unpacks_to = match unpacked {
            Unpacked::Declared(bytes) => format!("it unpacks to {}", size(bytes)),
            Unpacked::AtLeast(bytes) => format!("it unpacks to at least {}", size(bytes)),
            Unpacked::Unknown if capped => {
                return format!(
                    "it unpacks to more than {}, the limit for one archive",
                    size(limits.max_inflated_bytes)
                )
            }
            Unpacked::Unknown => format!("it unpacks to more than {}", size(self.bytes)),
        };
        if capped {
            format!(
                "{unpacks_to}, over the limit of {} for one archive",
                size(limits.max_inflated_bytes)
            )
        } else {
            format!(
                "{unpacks_to}, over {} times its own size ({}) and the {} every archive may use",
                limits.max_inflate_ratio,
                own_size(self.archive_len),
                size(limits.ratio_floor_bytes)
            )
        }
    }
}

/// The error text of an archive with a member there is no memory to hold:
/// a limit of the machine, met before any of the archive's own.
pub(crate) fn no_memory_for(member_bytes: u64) -> String {
    format!(
        "it holds a member of {}, more than there is memory for",
        size(member_bytes)
    )
}

/// The error text of an archive of `archive_len` bytes on disk that is not
/// read at all, being larger than the `max` bytes an archive is read up to.
pub(crate) fn larger_on_disk(archive_len: u64, max: u64) -> String {
    format!(
        "it is {} on disk, over the {} a committed artifact is read up to",
        size(archive_len),
        size(max)
    )
}

/// The limits in words, for a message that states them.
pub(crate) fn summary() -> String {
    format!(
        "{MAX_ENTRIES} entries, or {} unpacked and {MAX_INFLATE_RATIO} times its own size",
        size(MAX_INFLATED_BYTES)
    )
}

/// An archive's own size, where an error states a multiple of it: to a
/// tenth of a MiB, rounded down. Rounded up to a whole MiB, an archive of
/// 1.2 MiB read as one of 2 MiB, whose allowance would be 200 MiB and not
/// the 120 MiB it was held to.
fn own_size(bytes: u64) -> String {
    let (whole, rest) = (bytes / MIB, bytes % MIB);
    if whole == 0 {
        format!("{} KiB", bytes.div_ceil(KIB))
    } else if rest == 0 {
        format!("{whole} MiB")
    } else {
        format!("{whole}.{} MiB", rest * 10 / MIB)
    }
}

/// `bytes` rounded up to whole KiB below 1 MiB and to whole MiB above, so a
/// size just past a limit never prints as the limit.
fn size(bytes: u64) -> String {
    if bytes < MIB {
        format!("{} KiB", bytes.div_ceil(KIB))
    } else {
        format!("{} MiB", bytes.div_ceil(MIB))
    }
}

/// A reader that yields at most `budget` bytes of `inner` and fails on the
/// first byte past them (see the module docs). An input of exactly `budget`
/// bytes reads to its end without an error.
pub(crate) struct Bounded<R> {
    inner: R,
    budget: u64,
    read: u64,
    over: bool,
}

impl<R: Read> Bounded<R> {
    pub(crate) fn new(inner: R, budget: &Budget) -> Self {
        Bounded {
            inner,
            budget: budget.bytes,
            read: 0,
            over: false,
        }
    }

    /// Whether the input holds more than the budget. Once it does every
    /// read fails, so a caller that asks after its own read loop cannot
    /// take an input cut at the limit for a complete one, whatever the
    /// parser in between made of the failed read.
    pub(crate) fn over(&self) -> bool {
        self.over
    }
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let past_budget = || std::io::Error::other("the input is larger than its limit");
        if self.over {
            return Err(past_budget());
        }
        if buf.is_empty() {
            return Ok(0);
        }
        // One byte past the budget is asked for at most: that byte, when
        // the input has one, is what tells an input cut at the limit from
        // one that ends there.
        let room = (self.budget - self.read).saturating_add(1);
        let want = buf.len().min(usize::try_from(room).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        self.read += n as u64;
        if self.read > self.budget {
            self.over = true;
            return Err(past_budget());
        }
        Ok(n)
    }
}

/// `len` bytes that deflate cannot shrink, for the fixtures of the readers'
/// tests. A fixture of zeros alone is a few kilobytes on disk, which past
/// the floor is a bomb by the ratio rule; an honest large archive is large
/// on disk too.
#[cfg(test)]
pub(crate) fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: ArchiveLimits = ArchiveLimits {
        max_entries: 3,
        max_inflated_bytes: 4000,
        max_inflate_ratio: 10,
        ratio_floor_bytes: 1000,
    };

    #[test]
    fn the_budget_is_the_ratio_between_the_floor_and_the_limit() {
        // The floor, however small the archive.
        assert_eq!(SMALL.budget(0).bytes(), 1000);
        assert_eq!(SMALL.budget(100).bytes(), 1000);
        // Then ten times the archive.
        assert_eq!(SMALL.budget(101).bytes(), 1010);
        assert_eq!(SMALL.budget(399).bytes(), 3990);
        // Never past the limit.
        assert_eq!(SMALL.budget(400).bytes(), 4000);
        assert_eq!(SMALL.budget(u64::MAX).bytes(), 4000);

        let limits = ArchiveLimits::IN_MEMORY;
        assert_eq!(limits.budget(0).bytes(), 64 * MIB);
        // Below 655 KiB the floor is the larger.
        assert_eq!(limits.budget(655 * KIB).bytes(), 64 * MIB);
        assert_eq!(limits.budget(MIB).bytes(), 100 * MIB);
        // Past the 512 MiB the limit was, and within the 1 GiB it is.
        assert_eq!(limits.budget(6 * MIB).bytes(), 600 * MIB);
        assert_eq!(limits.budget(10 * MIB).bytes(), 1000 * MIB);
        assert_eq!(limits.budget(11 * MIB).bytes(), 1024 * MIB);
        assert_eq!(limits.budget(u64::MAX).bytes(), 1024 * MIB);

        // An extractor's single limit is the same for an archive of any size.
        let extractor = ArchiveLimits::inflated_only(4000);
        assert_eq!(extractor.budget(0).bytes(), 4000);
        assert_eq!(extractor.budget(u64::MAX).bytes(), 4000);
    }

    #[test]
    fn a_limit_error_names_the_limit_and_what_the_archive_says() {
        let limits = ArchiveLimits::IN_MEMORY;
        assert_eq!(
            limits.too_many_entries(Some(200_001)),
            "it holds 200001 entries, over the limit of 200000"
        );
        assert_eq!(
            limits.too_many_entries(None),
            "it holds more than 200000 entries, the limit for one archive"
        );

        // Large enough for the whole 1 GiB.
        let capped = limits.budget(220 * MIB);
        assert_eq!(
            capped.exceeded(Unpacked::Declared(1100 * MIB)),
            "it unpacks to 1100 MiB, over the limit of 1024 MiB for one archive"
        );
        assert_eq!(
            capped.exceeded(Unpacked::AtLeast(1024 * MIB + 1)),
            "it unpacks to at least 1025 MiB, over the limit of 1024 MiB for one archive"
        );
        assert_eq!(
            capped.exceeded(Unpacked::Unknown),
            "it unpacks to more than 1024 MiB, the limit for one archive"
        );

        // An archive's own size is shown to a tenth of a MiB, rounded
        // down: one of 1.2 MiB is allowed 120 MiB, and is not "2 MiB".
        let odd = limits.budget(MIB + 205 * KIB);
        assert_eq!(odd.bytes(), 100 * (MIB + 205 * KIB));
        assert_eq!(
            odd.exceeded(Unpacked::Declared(300 * MIB)),
            "it unpacks to 300 MiB, over 100 times its own size (1.2 MiB) and the 64 MiB every \
             archive may use"
        );
        assert_eq!(own_size(2 * MIB), "2 MiB");
        assert_eq!(own_size(2 * MIB - 1), "1.9 MiB");
        assert_eq!(own_size(80 * KIB), "80 KiB");
        // The limits in words are the constants.
        assert_eq!(
            summary(),
            "200000 entries, or 1024 MiB unpacked and 100 times its own size"
        );

        // A small archive is held to its own size.
        let small = limits.budget(65 * KIB);
        assert_eq!(
            small.exceeded(Unpacked::Unknown),
            "it unpacks to more than 64 MiB, over 100 times its own size (65 KiB) and the 64 MiB \
             every archive may use"
        );
        let middling = limits.budget(2 * MIB);
        assert_eq!(
            middling.exceeded(Unpacked::Declared(300 * MIB)),
            "it unpacks to 300 MiB, over 100 times its own size (2 MiB) and the 64 MiB every \
             archive may use"
        );

        assert_eq!(
            no_memory_for(300 * MIB),
            "it holds a member of 300 MiB, more than there is memory for"
        );
        assert_eq!(
            larger_on_disk(512 * MIB + 1, 512 * MIB),
            "it is 513 MiB on disk, over the 512 MiB a committed artifact is read up to"
        );
    }

    /// A budget of exactly `bytes`, whatever the archive's size.
    fn exactly(bytes: u64) -> Budget {
        ArchiveLimits {
            max_inflated_bytes: bytes,
            ratio_floor_bytes: bytes,
            ..SMALL
        }
        .budget(0)
    }

    /// How many bytes a reader hands out before it fails or ends.
    fn drain(reader: &mut impl Read, chunk: usize) -> (usize, bool) {
        let mut buf = vec![0u8; chunk];
        let mut total = 0;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => return (total, false),
                Ok(n) => total += n,
                Err(_) => return (total, true),
            }
        }
    }

    #[test]
    fn bounded_fails_on_the_first_byte_past_the_budget() {
        let budget = exactly(1000);
        for chunk in [1, 7, 512, 1000, 4096] {
            // An input of exactly the budget ends without an error.
            let exact = vec![1u8; 1000];
            let mut reader = Bounded::new(&exact[..], &budget);
            assert_eq!(drain(&mut reader, chunk), (1000, false), "chunk {chunk}");
            assert!(!reader.over());

            // One byte more is an error, never an end of input, and stays
            // one on every later read.
            let longer = vec![1u8; 1001];
            let mut reader = Bounded::new(&longer[..], &budget);
            let (read, failed) = drain(&mut reader, chunk);
            assert!(failed, "chunk {chunk}");
            assert!(read <= 1000, "chunk {chunk}: {read} bytes handed out");
            assert!(reader.over());
            assert!(reader.read(&mut [0u8; 8]).is_err());
        }
    }

    /// The reader never takes more than one byte past the budget from its
    /// input, however much input there is: a bomb costs the budget, not its
    /// own size.
    #[test]
    fn bounded_reads_one_byte_past_the_budget_at_most() {
        struct Endless(u64);
        impl Read for Endless {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.0 += buf.len() as u64;
                buf.fill(0);
                Ok(buf.len())
            }
        }
        let budget = exactly(10_000);
        let mut reader = Bounded::new(Endless(0), &budget);
        let (read, failed) = drain(&mut reader, 4096);
        assert!(failed);
        assert!(read <= 10_000);
        assert_eq!(reader.inner.0, 10_001);
    }
}
