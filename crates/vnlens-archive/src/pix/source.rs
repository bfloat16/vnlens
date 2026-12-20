//! Independent random-access XOR sources and replayable LZ cursors. Opening a
//! stored source reads no payload; compressed sources begin reading on access.
use super::ReadParameters;
use std::{
    borrow::Cow,
    io::{self, Read},
    sync::{Arc, atomic::AtomicBool},
};
use vnlens_core::{Entry, Result, Secret};
use vnlens_io::{RangeSource, ReadAt, ReplaySource};

struct XorSource {
    source: RangeSource,
    key: Secret,
    phase: u64,
}
impl std::fmt::Debug for XorSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PixXorSource")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}
impl ReadAt for XorSource {
    fn len(&self) -> u64 {
        self.source.len()
    }
    fn read_at(&self, offset: u64, size: usize) -> io::Result<Cow<'_, [u8]>> {
        let mut bytes = self.source.read_at(offset, size)?.into_owned();
        // Reduce each term before adding so even u64-sized entries retain the
        // native repeating-XOR phase without an overflowing size + offset.
        let width = self.key.bytes().len() as u64;
        let phase = self.phase % width + offset % width;
        vnlens_crypto::cipher::xor::apply_at(&mut bytes, self.key.bytes(), phase)
            .map_err(io::Error::other)?;
        Ok(Cow::Owned(bytes))
    }
}
pub(super) fn xor_range(
    source: Arc<dyn ReadAt>,
    offset: u64,
    size: u64,
    key: Option<Secret>,
    phase: u64,
) -> Result<Arc<dyn ReadAt>> {
    let range = RangeSource::new(source, offset, size)?;
    Ok(if let Some(key) = key {
        Arc::new(XorSource {
            source: range,
            key,
            phase,
        })
    } else {
        Arc::new(range)
    })
}

pub(super) fn logical(
    source: Arc<dyn ReadAt>,
    entry: &Entry,
    parameters: &ReadParameters,
    huffman_unit: u8,
) -> Result<Arc<dyn ReadAt>> {
    let size = entry.packed.map_or(entry.size, |p| p.unpacked_size);
    let mut logical = xor_range(
        source,
        entry.offset,
        entry.size,
        parameters.key.clone(),
        size,
    )?;
    if let Some(stored) = parameters.huffman_size {
        let target = parameters.lz_size.unwrap_or(size);
        let edge = u64::from(huffman_unit) * 1024;
        let partial = huffman_unit != 0xff && target > edge * 2;
        let expected = if partial { edge * 2 } else { target };
        let huffman: Arc<dyn ReadAt> = Arc::new(RangeSource::new(logical.clone(), 0, stored)?);
        if partial {
            // Only the two format-declared ends are materialized. The middle
            // stays a bounded random-access range of the original XOR stream.
            let reader = std::io::BufReader::new(huffman.reader(Arc::new(AtomicBool::new(false)))?);
            let mut decoder = vnlens_crypto::compress::dxarchive_huffman::Decoder::new(
                reader,
                Some(expected),
                stored,
            )?;
            let mut ends = Vec::new();
            decoder.read_to_end(&mut ends)?;
            let middle = Arc::new(RangeSource::new(logical, stored, target - expected)?);
            logical = Arc::new(Ends {
                ends: ends.into(),
                middle,
                edge,
                size: target,
            });
        } else {
            let factory: vnlens_io::ReadFactory = Arc::new(move |cancel| {
                let reader = std::io::BufReader::new(huffman.clone().reader(cancel)?);
                Ok(Box::new(
                    vnlens_crypto::compress::dxarchive_huffman::Decoder::new(
                        reader,
                        Some(expected),
                        stored,
                    )?,
                ))
            });
            logical = Arc::new(ReplaySource::new(factory, expected)?);
        }
    }
    let Some(packed) = parameters.lz_size else {
        return Ok(logical);
    };
    let factory: vnlens_io::ReadFactory = Arc::new(move |cancel| {
        let reader = logical.clone().reader(cancel)?;
        Ok(Box::new(vnlens_crypto::compress::dxarchive::Decoder::new(
            std::io::BufReader::new(reader),
            size,
            packed,
        )?))
    });
    let replay = ReplaySource::new(factory, size)?;
    Ok(Arc::new(replay))
}

struct Ends {
    ends: Arc<[u8]>,
    middle: Arc<dyn ReadAt>,
    edge: u64,
    size: u64,
}
impl std::fmt::Debug for Ends {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PixHuffmanEnds")
            .field("size", &self.size)
            .field("edge", &self.edge)
            .finish()
    }
}
impl ReadAt for Ends {
    fn len(&self) -> u64 {
        self.size
    }
    fn read_at(&self, offset: u64, size: usize) -> io::Result<Cow<'_, [u8]>> {
        if offset > self.size || size as u64 > self.size - offset {
            return Err(vnlens_io::BinaryIo::unexpected_eof(
                "PIX Huffman range exceeds logical storage",
            ));
        }
        let mut output = Vec::new();
        let mut at = offset;
        while output.len() < size {
            let remaining = size - output.len();
            if at < self.edge {
                let take = (self.edge - at).min(remaining as u64) as usize;
                output.extend_from_slice(&self.ends[at as usize..at as usize + take]);
                at += take as u64;
            } else if at < self.size - self.edge {
                let take = (self.size - self.edge - at).min(remaining as u64) as usize;
                output.extend_from_slice(&self.middle.read_at(at - self.edge, take)?);
                at += take as u64;
            } else {
                let start = (at - (self.size - self.edge) + self.edge) as usize;
                output.extend_from_slice(&self.ends[start..start + remaining]);
                at += remaining as u64;
            }
        }
        Ok(Cow::Owned(output))
    }
}
