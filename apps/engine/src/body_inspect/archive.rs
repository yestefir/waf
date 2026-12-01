use super::*;

pub(super) fn zip_candidate(data: &[u8]) -> bool {
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return true;
    }
    let start = data.len().saturating_sub(22 + usize::from(u16::MAX));
    let tail = &data[start..];
    memchr::memmem::Finder::new(b"PK\x05\x06")
        .find_iter(tail)
        .any(|at| {
            tail.len().saturating_sub(at) >= 22
                && usize::from(u16::from_le_bytes([tail[at + 20], tail[at + 21]]))
                    == tail.len() - at - 22
        })
}

pub fn is_zip_candidate(data: &[u8]) -> bool {
    zip_candidate(data)
}

pub(super) fn archive_path_escapes_root(name: &str) -> bool {
    let normalized = name.replace('\\', "/");
    let bytes = normalized.as_bytes();
    normalized.starts_with('/')
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || normalized.split('/').any(|part| {
            let mut component = part;
            loop {
                if component == ".." {
                    return true;
                }
                if !matches!(component.as_bytes().last(), Some(b' ' | b'.')) {
                    return false;
                }
                component = &component[..component.len() - 1];
            }
        })
}

pub fn zip_members(data: &[u8]) -> Result<Vec<ArchiveMember>, ArchiveError> {
    if data.len() > MAX_ARCHIVE_INPUT_BYTES {
        return Err(ArchiveError::Limit);
    }
    let mut pending = vec![(Bytes::copy_from_slice(data), 0usize)];
    let mut members = Vec::new();
    let mut expanded = 0usize;
    let mut entries = 0usize;
    while let Some((archive, depth)) = pending.pop() {
        if archive.len() > MAX_ARCHIVE_INPUT_BYTES {
            return Err(ArchiveError::Limit);
        }
        let mut zip = zip::ZipArchive::new(Cursor::new(archive.as_ref()))
            .map_err(|_| ArchiveError::Invalid)?;
        if zip.len() > MAX_ARCHIVE_ENTRIES.saturating_sub(entries) {
            return Err(ArchiveError::Limit);
        }
        if zip
            .has_overlapping_entries()
            .map_err(|_| ArchiveError::Invalid)?
        {
            return Err(ArchiveError::Limit);
        }
        entries += zip.len();
        for index in 0..zip.len() {
            let mut file = zip.by_index(index).map_err(|_| ArchiveError::Invalid)?;
            let name = file.name().map_err(|_| ArchiveError::Invalid)?.into_owned();
            let name_bytes = name.len();
            if file.is_dir() {
                if name_bytes > MAX_ARCHIVE_ENTRY_BYTES
                    || name_bytes > MAX_ARCHIVE_EXPANDED_BYTES.saturating_sub(expanded)
                {
                    return Err(ArchiveError::Limit);
                }
                expanded += name_bytes;
                members.push(ArchiveMember {
                    unsafe_entry: archive_path_escapes_root(&name),
                    name,
                    content: Bytes::new(),
                });
                continue;
            }
            if file.encrypted() {
                return Err(ArchiveError::Unsupported);
            }
            if !matches!(
                file.compression(),
                zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
            ) {
                return Err(ArchiveError::Unsupported);
            }
            let expected = usize::try_from(file.size()).map_err(|_| ArchiveError::Limit)?;
            let compressed = file.compressed_size();
            if name_bytes > MAX_ARCHIVE_ENTRY_BYTES
                || expected > MAX_ARCHIVE_ENTRY_BYTES.saturating_sub(name_bytes)
                || name_bytes.saturating_add(expected)
                    > MAX_ARCHIVE_EXPANDED_BYTES.saturating_sub(expanded)
                || (compressed == 0 && expected > 0)
                || (compressed > 0 && file.size() > compressed.saturating_mul(MAX_ARCHIVE_RATIO))
            {
                return Err(ArchiveError::Limit);
            }
            let mut content = Vec::with_capacity(expected.min(MAX_ARCHIVE_ENTRY_BYTES));
            let mut buffer = [0u8; 8192];
            loop {
                let count = file.read(&mut buffer).map_err(|_| ArchiveError::Invalid)?;
                if count == 0 {
                    break;
                }
                if count > MAX_ARCHIVE_ENTRY_BYTES.saturating_sub(name_bytes + content.len())
                    || count
                        > MAX_ARCHIVE_EXPANDED_BYTES
                            .saturating_sub(expanded + name_bytes + content.len())
                {
                    return Err(ArchiveError::Limit);
                }
                content.extend_from_slice(&buffer[..count]);
            }
            if content.len() != expected {
                return Err(ArchiveError::Invalid);
            }
            expanded += name_bytes + content.len();
            let member = Bytes::from(content);
            let nested = zip_candidate(&member);
            if nested {
                if depth >= 1 {
                    return Err(ArchiveError::Limit);
                }
                pending.push((member.clone(), depth + 1));
            }
            members.push(ArchiveMember {
                unsafe_entry: archive_path_escapes_root(&name) || file.is_symlink(),
                name,
                content: member,
            });
        }
    }
    Ok(members)
}
