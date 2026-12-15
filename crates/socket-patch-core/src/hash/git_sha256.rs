use sha2::{Digest, Sha256};
use std::io;

fn blob_hasher(size: u64) -> Sha256 {
    Sha256::new_with_prefix(format!("blob {size}\0"))
}

/// Git hashes objects as SHA256("blob <size>\0" + content).
pub fn compute_git_sha256_from_bytes(data: &[u8]) -> String {
    let mut hasher = blob_hasher(data.len() as u64);
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Stream a Git blob without buffering its entire body. The Git header
/// precedes the bytes, so reject a short stream at EOF and a long one
/// as soon as it exceeds the declared size.
pub(crate) fn compute_git_sha256_from_std_reader<R: io::Read>(
    size: u64,
    mut reader: R,
) -> io::Result<String> {
    let mut hasher = blob_hasher(size);

    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        // Match tokio's file reads when a signal interrupts the syscall.
        let n = match reader.read(&mut buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
        if total > size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "git sha256: declared size {size} is smaller than the stream (read at least {total} bytes)"
                ),
            ));
        }
    }

    if total != size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "git sha256: declared size {size} does not match {total} bytes read from stream"
            ),
        ));
    }

    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_content() {
        let hash = compute_git_sha256_from_bytes(b"");
        // SHA256("blob 0\0") - Git-compatible hash of empty content
        assert_eq!(hash.len(), 64);
        // Verify it's consistent
        assert_eq!(hash, compute_git_sha256_from_bytes(b""));
    }

    /// Known-answer vectors computed with the actual Git SHA256 object format
    /// (`SHA256("blob <size>\0<content>")`). These pin the algorithm to real
    /// Git output so a regression cannot hide behind the self-consistent
    /// reader-vs-bytes comparisons elsewhere in this module.
    #[test]
    fn test_git_known_answer_vectors() {
        // `printf 'blob 0\0' | shasum -a 256`
        assert_eq!(
            compute_git_sha256_from_bytes(b""),
            "473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813",
        );
        // `printf 'blob 13\0Hello, World!' | shasum -a 256`
        assert_eq!(
            compute_git_sha256_from_bytes(b"Hello, World!"),
            "e118a058f018dda253bb692320c940091b15e4f19067e12fff110606a111f5da",
        );
    }

    #[test]
    fn test_hello_world() {
        let content = b"Hello, World!";
        let hash = compute_git_sha256_from_bytes(content);
        assert_eq!(hash.len(), 64);

        // Manually compute expected: SHA256("blob 13\0Hello, World!")
        use sha2::{Digest, Sha256};
        let mut expected_hasher = Sha256::new();
        expected_hasher.update(b"blob 13\0Hello, World!");
        let expected = hex::encode(expected_hasher.finalize());
        assert_eq!(hash, expected);
    }

    #[test]
    fn test_known_vector() {
        // Known test vector: SHA256("blob 0\0")
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"blob 0\0");
        let expected = hex::encode(hasher.finalize());
        assert_eq!(compute_git_sha256_from_bytes(b""), expected);
    }

    #[test]
    fn reader_matches_bytes_across_buffer_boundaries() {
        let data: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        for n in [0, 1, 8191, 8192, 8193, 16_384, data.len()] {
            assert_eq!(
                compute_git_sha256_from_std_reader(n as u64, &data[..n]).unwrap(),
                compute_git_sha256_from_bytes(&data[..n]),
                "size {n}"
            );
        }
    }

    #[test]
    fn reader_matches_git_known_answers() {
        assert_eq!(
            compute_git_sha256_from_std_reader(0, &b""[..]).unwrap(),
            "473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813",
        );
        assert_eq!(
            compute_git_sha256_from_std_reader(13, &b"Hello, World!"[..]).unwrap(),
            "e118a058f018dda253bb692320c940091b15e4f19067e12fff110606a111f5da",
        );
    }

    #[test]
    fn reader_reassembles_short_reads() {
        struct OneByte<'a>(&'a [u8]);
        impl io::Read for OneByte<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = buf.len().min(1);
                self.0.read(&mut buf[..n])
            }
        }

        let content: Vec<u8> = (0..20_000u32).map(|i| (i % 97) as u8).collect();
        assert_eq!(
            compute_git_sha256_from_std_reader(content.len() as u64, OneByte(&content)).unwrap(),
            compute_git_sha256_from_bytes(&content)
        );
    }

    #[test]
    fn reader_rejects_a_truncated_stream() {
        let err = compute_git_sha256_from_std_reader(105, &b"short"[..]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            err.to_string(),
            "git sha256: declared size 105 does not match 5 bytes read from stream"
        );
    }

    #[test]
    fn reader_rejects_even_one_extra_byte() {
        for size in [0, 4, 8192] {
            let bytes = vec![42; size + 1];
            let err = compute_git_sha256_from_std_reader(size as u64, &bytes[..]).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                err.to_string(),
                format!(
                    "git sha256: declared size {size} is smaller than the stream (read at least {} bytes)",
                    size + 1
                )
            );
        }
    }

    #[test]
    fn reader_stops_on_the_first_oversized_chunk() {
        // With a short declared size the first read must suffice. With
        // room for another chunk the underlying read error must surface.
        struct FailsOnSecondRead(bool);
        impl io::Read for FailsOnSecondRead {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0 {
                    return Err(io::Error::other("second read failed"));
                }
                assert!(buf.len() <= 8192);
                self.0 = true;
                buf.fill(0xab);
                Ok(buf.len())
            }
        }
        let err = compute_git_sha256_from_std_reader(10, FailsOnSecondRead(false)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let err = compute_git_sha256_from_std_reader(8193, FailsOnSecondRead(false)).unwrap_err();
        assert_eq!(err.to_string(), "second read failed");
    }

    #[test]
    fn std_reader_resumes_after_an_interrupted_read() {
        struct InterruptedOnce(u8);
        impl io::Read for InterruptedOnce {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 | 3 => {
                        buf[0] = self.0;
                        Ok(1)
                    }
                    2 => Err(io::ErrorKind::Interrupted.into()),
                    _ => Ok(0),
                }
            }
        }
        assert_eq!(
            compute_git_sha256_from_std_reader(2, InterruptedOnce(0)).unwrap(),
            compute_git_sha256_from_bytes(&[1, 3])
        );
    }
}
