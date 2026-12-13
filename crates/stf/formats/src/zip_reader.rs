//! Minimal, bounded ZIP reader over `flate2` for Inspect `.eval` archives.
//!
//! Supports Stored (method 0) and Deflate (method 8) entries plus Zip64 extra
//! fields, validates entry paths against traversal, and caps per-entry
//! uncompressed expansion so malformed archives cannot exhaust memory.

use super::SourceError;
use flate2::read::DeflateDecoder;
use std::collections::BTreeMap;
use std::io::Read as _;

const LOCAL_FILE_HEADER_SIG: &[u8; 4] = b"PK\x03\x04";
const CENTRAL_DIR_HEADER_SIG: &[u8; 4] = b"PK\x01\x02";
const EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
const ZIP64_EOCD_LOCATOR_SIG: &[u8; 4] = b"PK\x06\x07";
const ZIP64_EOCD_SIG: &[u8; 4] = b"PK\x06\x06";
const ZIP64_EXTRA_ID: u16 = 0x0001;

/// Maximum uncompressed size of a single archive entry (256 MiB).
const MAX_ENTRY_BYTES: u64 = 256 * 1024 * 1024;
/// Upper bound on upfront deflate buffer pre-allocation (1 MiB) so forged
/// uncompressed sizes cannot trigger large upfront allocations.
const MAX_INITIAL_CAPACITY: usize = 1024 * 1024;

/// Whether `bytes` begin with a ZIP local-file-header signature.
#[must_use]
pub(crate) fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(LOCAL_FILE_HEADER_SIG) || bytes.starts_with(EOCD_SIG)
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

/// Locate the central directory `(offset, size)` from the end-of-central-directory
/// record (supporting Zip64).
fn locate_central_directory(file: &str, bytes: &[u8]) -> Result<(usize, usize), SourceError> {
    if bytes.len() < 22 {
        return Err(SourceError::shape(file, "truncated zip archive"));
    }
    let search_start = bytes.len().saturating_sub(22 + u16::MAX as usize);
    let eocd = (search_start..=bytes.len() - 22)
        .rev()
        .find(|&pos| {
            &bytes[pos..pos + 4] == EOCD_SIG
                && read_u16(bytes, pos + 20)
                    .and_then(|comment| pos.checked_add(22)?.checked_add(usize::from(comment)))
                    == Some(bytes.len())
        })
        .ok_or_else(|| SourceError::shape(file, "missing zip end-of-central-directory"))?;

    let mut cd_size = u64::from(
        read_u32(bytes, eocd + 12).ok_or_else(|| SourceError::shape(file, "truncated zip EOCD"))?,
    );
    let mut cd_offset = u64::from(
        read_u32(bytes, eocd + 16).ok_or_else(|| SourceError::shape(file, "truncated zip EOCD"))?,
    );

    if (cd_size == u64::from(u32::MAX) || cd_offset == u64::from(u32::MAX))
        && eocd >= 20
        && &bytes[eocd - 20..eocd - 16] == ZIP64_EOCD_LOCATOR_SIG
    {
        let zip64_off = read_u64(bytes, eocd - 12)
            .ok_or_else(|| SourceError::shape(file, "truncated zip64 locator"))?;
        let zip64_off = usize::try_from(zip64_off)
            .map_err(|_| SourceError::shape(file, "zip64 EOCD offset overflow"))?;
        let sig_end = zip64_off
            .checked_add(4)
            .ok_or_else(|| SourceError::shape(file, "zip64 EOCD offset overflow"))?;
        if bytes.get(zip64_off..sig_end) != Some(ZIP64_EOCD_SIG.as_slice()) {
            return Err(SourceError::shape(file, "invalid zip64 EOCD signature"));
        }
        cd_size = zip64_off
            .checked_add(40)
            .and_then(|off| read_u64(bytes, off))
            .ok_or_else(|| SourceError::shape(file, "truncated zip64 EOCD"))?;
        cd_offset = zip64_off
            .checked_add(48)
            .and_then(|off| read_u64(bytes, off))
            .ok_or_else(|| SourceError::shape(file, "truncated zip64 EOCD"))?;
    }

    let offset = usize::try_from(cd_offset)
        .map_err(|_| SourceError::shape(file, "zip central directory offset overflow"))?;
    let size = usize::try_from(cd_size)
        .map_err(|_| SourceError::shape(file, "zip central directory size overflow"))?;
    let end = offset
        .checked_add(size)
        .ok_or_else(|| SourceError::shape(file, "zip central directory bounds overflow"))?;
    if end > bytes.len() {
        return Err(SourceError::shape(
            file,
            "zip central directory extends past end of archive",
        ));
    }
    Ok((offset, size))
}

fn parse_zip64_extra(
    extra: &[u8],
    uncompressed: &mut u64,
    compressed: &mut u64,
    local_offset: &mut u64,
) {
    let mut pos = 0;
    while pos + 4 <= extra.len() {
        let Some(id) = read_u16(extra, pos) else {
            break;
        };
        let Some(len) = read_u16(extra, pos + 2).map(usize::from) else {
            break;
        };
        pos += 4;
        let Some(field) = extra.get(pos..pos + len) else {
            break;
        };
        pos += len;
        if id != ZIP64_EXTRA_ID {
            continue;
        }
        let mut cur = 0;
        if *uncompressed == u64::from(u32::MAX)
            && let Some(val) = read_u64(field, cur)
        {
            *uncompressed = val;
            cur += 8;
        }
        if *compressed == u64::from(u32::MAX)
            && let Some(val) = read_u64(field, cur)
        {
            *compressed = val;
            cur += 8;
        }
        if *local_offset == u64::from(u32::MAX)
            && let Some(val) = read_u64(field, cur)
        {
            *local_offset = val;
        }
        break;
    }
}

fn safe_entry_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('/')
        && !name.contains('\\')
        && !name.split('/').any(|seg| seg == "..")
}

/// Read all entries whose names satisfy `keep` from a ZIP archive in memory,
/// keyed by normalized archive path.
pub(crate) fn read_entries(
    file: &str,
    bytes: &[u8],
    mut keep: impl FnMut(&str) -> bool,
) -> Result<BTreeMap<String, Vec<u8>>, SourceError> {
    let (cd_offset, cd_size) = locate_central_directory(file, bytes)?;
    let cd_end = cd_offset + cd_size;
    let mut pos = cd_offset;
    let mut out = BTreeMap::new();

    while pos < cd_end {
        if pos.checked_add(4).and_then(|end| bytes.get(pos..end))
            != Some(CENTRAL_DIR_HEADER_SIG.as_slice())
        {
            return Err(SourceError::shape(
                file,
                "invalid zip central directory header",
            ));
        }
        let flags = read_u16(bytes, pos + 8)
            .ok_or_else(|| SourceError::shape(file, "truncated zip entry header"))?;
        let method = read_u16(bytes, pos + 10)
            .ok_or_else(|| SourceError::shape(file, "truncated zip entry header"))?;
        let mut compressed = u64::from(
            read_u32(bytes, pos + 20)
                .ok_or_else(|| SourceError::shape(file, "truncated zip entry header"))?,
        );
        let mut uncompressed = u64::from(
            read_u32(bytes, pos + 24)
                .ok_or_else(|| SourceError::shape(file, "truncated zip entry header"))?,
        );
        let name_len = usize::from(
            read_u16(bytes, pos + 28)
                .ok_or_else(|| SourceError::shape(file, "truncated zip entry header"))?,
        );
        let extra_len = usize::from(
            read_u16(bytes, pos + 30)
                .ok_or_else(|| SourceError::shape(file, "truncated zip entry header"))?,
        );
        let comment_len = usize::from(
            read_u16(bytes, pos + 32)
                .ok_or_else(|| SourceError::shape(file, "truncated zip entry header"))?,
        );
        let mut local_offset = u64::from(
            read_u32(bytes, pos + 42)
                .ok_or_else(|| SourceError::shape(file, "truncated zip entry header"))?,
        );

        let name_start = pos
            .checked_add(46)
            .ok_or_else(|| SourceError::shape(file, "zip central directory offset overflow"))?;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| SourceError::shape(file, "zip central directory offset overflow"))?;
        let extra_end = name_end
            .checked_add(extra_len)
            .ok_or_else(|| SourceError::shape(file, "zip central directory offset overflow"))?;
        let next_pos = extra_end
            .checked_add(comment_len)
            .ok_or_else(|| SourceError::shape(file, "zip central directory offset overflow"))?;
        if next_pos > cd_end {
            return Err(SourceError::shape(
                file,
                "zip central directory entry extends past directory end",
            ));
        }
        let name = std::str::from_utf8(&bytes[name_start..name_end])
            .map_err(|e| SourceError::shape(file, format!("non-UTF-8 zip entry name: {e}")))?;
        let extra = &bytes[name_end..extra_end];
        pos = next_pos;

        if name.ends_with('/') || !keep(name) {
            continue;
        }
        if !safe_entry_name(name) {
            return Err(SourceError::shape(
                file,
                format!("unsafe zip entry path: {name:?}"),
            ));
        }
        if flags & 1 != 0 {
            return Err(SourceError::shape(
                file,
                format!("encrypted zip entry {name:?} is unsupported"),
            ));
        }

        parse_zip64_extra(extra, &mut uncompressed, &mut compressed, &mut local_offset);
        if uncompressed > MAX_ENTRY_BYTES {
            return Err(SourceError::shape(
                file,
                format!("zip entry {name:?} exceeds {MAX_ENTRY_BYTES} byte cap"),
            ));
        }

        let local_off = usize::try_from(local_offset)
            .map_err(|_| SourceError::shape(file, "zip local header offset overflow"))?;
        let local_sig_end = local_off
            .checked_add(4)
            .ok_or_else(|| SourceError::shape(file, "zip local header offset overflow"))?;
        if bytes.get(local_off..local_sig_end) != Some(LOCAL_FILE_HEADER_SIG.as_slice()) {
            return Err(SourceError::shape(
                file,
                format!("invalid local header for zip entry {name:?}"),
            ));
        }
        let local_name_len = usize::from(
            local_off
                .checked_add(26)
                .and_then(|off| read_u16(bytes, off))
                .ok_or_else(|| SourceError::shape(file, "truncated local header"))?,
        );
        let local_extra_len = usize::from(
            local_off
                .checked_add(28)
                .and_then(|off| read_u16(bytes, off))
                .ok_or_else(|| SourceError::shape(file, "truncated local header"))?,
        );
        let data_start = local_off
            .checked_add(30)
            .and_then(|v| v.checked_add(local_name_len))
            .and_then(|v| v.checked_add(local_extra_len))
            .ok_or_else(|| SourceError::shape(file, "zip data offset overflow"))?;
        let comp_len = usize::try_from(compressed)
            .map_err(|_| SourceError::shape(file, "zip compressed length overflow"))?;
        let data_end = data_start
            .checked_add(comp_len)
            .ok_or_else(|| SourceError::shape(file, "zip data bounds overflow"))?;
        let raw_data = bytes.get(data_start..data_end).ok_or_else(|| {
            SourceError::shape(file, format!("zip entry {name:?} extends past EOF"))
        })?;

        let decoded = match method {
            0 => {
                if compressed != uncompressed {
                    return Err(SourceError::shape(
                        file,
                        format!(
                            "stored zip entry {name:?} size mismatch ({compressed} != {uncompressed})"
                        ),
                    ));
                }
                raw_data.to_vec()
            }
            8 => {
                let mut decoder = DeflateDecoder::new(raw_data).take(MAX_ENTRY_BYTES + 1);
                let initial_cap = usize::try_from(uncompressed)
                    .unwrap_or(MAX_INITIAL_CAPACITY)
                    .min(MAX_INITIAL_CAPACITY);
                let mut buf = Vec::with_capacity(initial_cap);
                decoder.read_to_end(&mut buf).map_err(|e| {
                    SourceError::shape(file, format!("deflate error in {name:?}: {e}"))
                })?;
                if buf.len() as u64 > MAX_ENTRY_BYTES {
                    return Err(SourceError::shape(
                        file,
                        format!("deflated entry {name:?} exceeds {MAX_ENTRY_BYTES} byte cap"),
                    ));
                }
                buf
            }
            other => {
                return Err(SourceError::shape(
                    file,
                    format!("unsupported zip compression method {other} for {name:?}"),
                ));
            }
        };
        out.insert(name.to_owned(), decoded);
    }

    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write as _;

    /// Build a minimal valid ZIP archive with stored and deflated entries.
    pub(crate) fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();

        for (name, data, deflate) in entries {
            let local_offset = out.len() as u32;
            let (method, body) = if *deflate {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(data).unwrap();
                (8u16, enc.finish().unwrap())
            } else {
                (0u16, data.to_vec())
            };
            let comp_len = body.len() as u32;
            let uncomp_len = data.len() as u32;
            let name_bytes = name.as_bytes();
            let name_len = name_bytes.len() as u16;

            out.extend_from_slice(LOCAL_FILE_HEADER_SIG);
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // mod time/date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unchecked)
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&uncomp_len.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&body);

            central.extend_from_slice(CENTRAL_DIR_HEADER_SIG);
            central.extend_from_slice(&20u16.to_le_bytes()); // version made by
            central.extend_from_slice(&20u16.to_le_bytes()); // version needed
            central.extend_from_slice(&0u16.to_le_bytes()); // flags
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes()); // mod time/date
            central.extend_from_slice(&0u32.to_le_bytes()); // crc32
            central.extend_from_slice(&comp_len.to_le_bytes());
            central.extend_from_slice(&uncomp_len.to_le_bytes());
            central.extend_from_slice(&name_len.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra len
            central.extend_from_slice(&0u16.to_le_bytes()); // comment len
            central.extend_from_slice(&0u16.to_le_bytes()); // disk start
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = central.len() as u32;
        let count = entries.len() as u16;
        out.extend_from_slice(&central);

        out.extend_from_slice(EOCD_SIG);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn reads_stored_and_deflated_entries_and_rejects_traversal() {
        let zip = build_zip(&[
            ("header.json", br#"{"version":2}"#, false),
            ("samples/1_epoch_1.json", br#"{"id":1,"epoch":1}"#, true),
        ]);
        assert!(is_zip(&zip));
        let got = read_entries("test.eval", &zip, |_| true).unwrap();
        assert_eq!(got["header.json"], br#"{"version":2}"#);
        assert_eq!(got["samples/1_epoch_1.json"], br#"{"id":1,"epoch":1}"#);

        let bad = build_zip(&[("../escape.json", b"{}", false)]);
        assert!(read_entries("bad.eval", &bad, |_| true).is_err());
    }
}
