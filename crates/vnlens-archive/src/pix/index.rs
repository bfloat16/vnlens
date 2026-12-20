//! DXArchive v7/v8 tables: offsets are relative to their respective table bases;
//! directories carry owner-file, parent-directory, count and first-file u64s.
//! Traverse actual references iteratively and retain original name spelling.
use super::{Pack, ReadParameters, bad, memory, source::xor_range};
use std::{
    collections::{BTreeMap, HashSet},
    io::Read,
    sync::Arc,
    sync::atomic::AtomicBool,
};
use vnlens_core::{Entry, Error, Packed, ResourceKind, Result, Secret};
use vnlens_crypto::{
    cipher::{dxarchive::key_v8, xor},
    compress::{dxarchive, dxarchive_huffman},
    hash::sha256::Sha256,
};
use vnlens_io::{BinaryIo, BinaryReader, Endian, ReadAt};

pub(super) fn read(source: Arc<dyn ReadAt>, password: &[u8]) -> Result<Pack> {
    let mut header = source.read_at(0, 48)?.into_owned();
    let plain = header.starts_with(b"DX");
    if plain {
        header.extend_from_slice(&source.read_at(48, 16)?);
    } else {
        xor::apply(&mut header, &Sha256::digest(password)).map_err(std::io::Error::other)?;
    }
    let mut h = BinaryReader::new(&header);
    if h.read_bytes(2)? != b"DX" {
        return Err(bad(0, "Invalid PIX DXArchive signature"));
    }
    let version = h.read_u16_le()?;
    if (plain && version != 8) || (!plain && version != 7) {
        return Err(Error::Unsupported(format!(
            "PIX DXArchive version {version}"
        )));
    }
    let size = u64::from(h.read_u32_le()?);
    let data = h.read_u64_le()?;
    let offset = h.read_u64_le()?;
    let files = h.read_u64_le()?;
    let directories = h.read_u64_le()?;
    let (encoding, flags, huffman_unit) = if version == 8 {
        let encoding = u64::from(h.read_u32_le()?);
        let flags = h.read_u32_le()?;
        let unit = h.read_u8()?;
        h.read_bytes(15)?;
        (encoding, flags, unit)
    } else {
        (h.read_u64_le()?, 2, 0xff)
    };
    bounds(source.len(), offset, if flags & 2 != 0 { size } else { 0 })?;
    if data < header.len() as u64 || data > offset || files > directories || directories > size {
        return Err(bad(8, "Invalid PIX table or data ordering"));
    }
    let key = if flags & 1 != 0 {
        None
    } else {
        Some(Secret::new(if version == 8 {
            key_v8(password).to_vec()
        } else {
            Sha256::digest(password).to_vec()
        }))
    };
    let stored = if flags & 2 != 0 {
        size
    } else {
        source.len() - offset
    };
    let logical = xor_range(source.clone(), offset, stored, key, 0)?;
    let index = if flags & 2 != 0 {
        logical.read_at(0, memory(size)?)?.into_owned()
    } else {
        (|| -> std::io::Result<Vec<u8>> {
            let reader = std::io::BufReader::new(logical.reader(Arc::new(AtomicBool::new(false)))?);
            let huffman = dxarchive_huffman::Decoder::new(reader, None, stored)?;
            let packed = huffman.size();
            let mut lz = dxarchive::Decoder::new(huffman, size, packed)?;
            let mut index = Vec::new();
            lz.read_to_end(&mut index)?;
            Ok(index)
        })()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                Error::Io(e)
            } else {
                bad(offset, &format!("PIX compressed index: {e}"))
            }
        })?
    };
    let table = Tables {
        names: &index[..memory(files)?],
        files: &index[memory(files)?..memory(directories)?],
        directories: &index[memory(directories)?..],
        encoding,
    };
    let mut pending = vec![(0, u64::MAX, 0, String::new(), Vec::<Vec<u8>>::new())];
    let mut visited = HashSet::new();
    let mut entries = Vec::new();
    let mut parameters = BTreeMap::new();
    while let Some((directory, parent, owner, path, ancestors)) = pending.pop() {
        if !visited.insert(directory) {
            return Err(bad(
                offset + directories + directory,
                "Cyclic or shared PIX directory reference",
            ));
        }
        let mut r = BinaryReader::new_at(table.directories, memory(directory)?)?;
        if r.read_u64_le()? != owner || r.read_u64_le()? != parent {
            return Err(bad(
                offset + directories + directory,
                "PIX directory owner or parent disagrees with reference",
            ));
        }
        let count = r.read_u64_le()?;
        let first = r.read_u64_le()?;
        let record_size = if version == 8 { 72 } else { 64 };
        let length = count.checked_mul(record_size).ok_or_else(|| {
            bad(
                offset + directories + directory + 16,
                "PIX file table size overflow",
            )
        })?;
        bounds(table.files.len() as u64, first, length)?;
        for i in 0..count {
            let file_offset = first + i * record_size;
            let at = offset + files + file_offset;
            let mut f = BinaryReader::new_at(table.files, memory(file_offset)?)?;
            let name = f.read_u64_le()?;
            let attributes = f.read_u64_le()?;
            f.read_bytes(24)?; // Original creation, access and write FILETIMEs.
            let relative = f.read_u64_le()?;
            let unpacked = f.read_u64_le()?;
            let packed = f.read_u64_le()?;
            let huffman_size = if version == 8 {
                f.read_u64_le()?
            } else {
                u64::MAX
            };
            let (original, uppercase) = table.name(name)?;
            let name = if path.is_empty() {
                original
            } else {
                format!("{path}/{original}")
            };
            if attributes & 0x10 != 0 {
                let mut parents = ancestors.clone();
                parents.push(uppercase.to_vec());
                pending.push((relative, directory, file_offset, name, parents));
                continue;
            }
            let target = if packed == u64::MAX { unpacked } else { packed };
            let stored = if huffman_size == u64::MAX {
                target
            } else {
                let middle = if huffman_unit == 0xff {
                    0
                } else {
                    target.saturating_sub(u64::from(huffman_unit) * 2048)
                };
                huffman_size
                    .checked_add(middle)
                    .ok_or_else(|| bad(at + 64, "PIX Huffman storage size overflow"))?
            };
            let start = data
                .checked_add(relative)
                .ok_or_else(|| bad(at + 40, "PIX payload offset overflow"))?;
            if start > offset || stored > offset - start {
                return Err(BinaryIo::unexpected_eof("PIX payload exceeds data storage").into());
            }
            let key = if flags & 1 != 0 {
                None
            } else if version == 8 {
                let mut password = password.to_vec();
                password.extend_from_slice(uppercase);
                for ancestor in ancestors.iter().rev() {
                    password.extend_from_slice(ancestor);
                }
                Some(Secret::new(key_v8(&password).to_vec()))
            } else {
                let mut hash = Sha256::default();
                hash.update(password);
                hash.update(uppercase);
                for ancestor in ancestors.iter().rev() {
                    hash.update(ancestor);
                }
                Some(Secret::new(hash.finish().to_vec()))
            };
            parameters.insert(
                (start, name.clone()),
                ReadParameters {
                    key,
                    lz_size: (packed != u64::MAX).then_some(packed),
                    huffman_size: (huffman_size != u64::MAX).then_some(huffman_size),
                },
            );
            entries.push(Entry {
                name,
                kind: ResourceKind::Unknown,
                offset: start,
                size: stored,
                packed: (packed != u64::MAX || huffman_size != u64::MAX).then_some(Packed {
                    unpacked_size: unpacked,
                    is_packed: true,
                }),
            });
        }
    }
    Ok(Pack {
        source,
        entries,
        parameters,
        huffman_unit,
    })
}
struct Tables<'a> {
    names: &'a [u8],
    files: &'a [u8],
    directories: &'a [u8],
    encoding: u64,
}
impl<'a> Tables<'a> {
    fn name(&self, at: u64) -> Result<(String, &'a [u8])> {
        let mut r = BinaryReader::new_at(self.names, memory(at)?)?;
        let length = usize::from(r.read_u16_le()?) * 4;
        r.read_u16_le()?; // Native uppercase-byte checksum used for lookup.
        let uppercase = self.terminated(r.read_bytes(length)?, at)?;
        let original = self.terminated(r.read_bytes(length)?, at)?;
        let text = match self.encoding {
            1200 | 1201 => {
                let mut r = BinaryReader::new(original);
                let mut units = Vec::new();
                while r.remaining() != 0 {
                    units.push(if self.encoding == 1200 {
                        r.read_u16_le()?
                    } else {
                        BinaryReader::u16_be(r.read_bytes(2)?)
                    });
                }
                String::from_utf16(&units).map_err(|_| bad(at, "Invalid PIX UTF-16 name"))?
            }
            code => {
                let encoding = match code {
                    932 => encoding_rs::SHIFT_JIS,
                    936 => encoding_rs::GBK,
                    949 => encoding_rs::EUC_KR,
                    950 => encoding_rs::BIG5,
                    1252 => encoding_rs::WINDOWS_1252,
                    65001 => encoding_rs::UTF_8,
                    _ => return Err(Error::Unsupported(format!("PIX name code page {code}"))),
                };
                let (text, invalid) = encoding.decode_without_bom_handling(original);
                if invalid {
                    return Err(bad(at, "Invalid PIX encoded name"));
                }
                text.into_owned()
            }
        };
        Ok((text, uppercase))
    }
    fn terminated(&self, bytes: &'a [u8], at: u64) -> Result<&'a [u8]> {
        let end = if matches!(self.encoding, 1200 | 1201) {
            let endian = if self.encoding == 1200 {
                Endian::Little
            } else {
                Endian::Big
            };
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .position(|b| match endian {
                    Endian::Little => BinaryReader::u16_le(b) == 0,
                    Endian::Big => BinaryReader::u16_be(b) == 0,
                })
                .map(|i| i * 2)
        } else {
            bytes.iter().position(|&b| b == 0)
        };
        Ok(&bytes[..end.ok_or_else(|| bad(at, "Unterminated PIX name"))?])
    }
}
fn bounds(total: u64, offset: u64, size: u64) -> Result<()> {
    if offset > total || size > total - offset {
        return Err(BinaryIo::unexpected_eof("PIX index range exceeds storage").into());
    }
    Ok(())
}
