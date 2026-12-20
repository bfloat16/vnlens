//! PIX .bin: DXArchive v7/v8, verified against DXLib OpenArchiveFile
//! (sub_6CD070), CreateKeyString (sub_6CA5B0) and Decode (sub_6CBAD0).
//! LE header[48] and index use SHA-256(password) repeating XOR. Index contains
//! names, 64-byte file records and 32-byte directory records. Each payload uses
//! SHA-256(password + uppercase leaf + uppercase ancestors from leaf to root),
//! with XOR phase equal to its uncompressed size. V8 has a plain 64-byte header,
//! CRC-derived 7-byte keys, 72-byte file records and Huffman-wrapped LZ indices
//! (sub_7C7C60). Its payload Huffman layer stores whole streams or the two ends
//! selected by HuffmanEncodeKB, followed by the middle bytes (sub_7C8D70).
//! Payload transforms run only on entry access.
mod index;
mod source;

use std::{borrow::Cow, collections::BTreeMap, sync::Arc};
use vnlens_core::{Archive, ArchiveFormat, ArchiveOptions, Entry, Error, Format, Result, Secret};
use vnlens_io::{ArcView, BinaryIo, ReadAt};

const SIGNATURES: &[u32] = &[0];
#[derive(Debug, Default)]
struct Pix;
impl Format for Pix {
    fn tag(&self) -> &'static str {
        "bin/pix"
    }
    fn signatures(&self) -> &'static [u32] {
        SIGNATURES
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["bin"]
    }
    fn description(&self) -> &'static str {
        "PIX DXArchive v7/v8"
    }
}
impl ArchiveFormat for Pix {
    fn open(&self, view: &Arc<ArcView>, options: &ArchiveOptions) -> Result<Box<dyn Archive>> {
        Ok(Box::new(Pack::open(view.clone(), options)?))
    }
    fn open_source(
        &self,
        source: Arc<dyn ReadAt>,
        _: &str,
        options: &ArchiveOptions,
    ) -> Result<Option<Box<dyn Archive>>> {
        Ok(Some(Box::new(Pack::open(source, options)?)))
    }
}
vnlens_core::register_archive!(Pix);

struct Pack {
    source: Arc<dyn ReadAt>,
    entries: Vec<Entry>,
    parameters: BTreeMap<(u64, String), ReadParameters>,
    huffman_unit: u8,
}

#[derive(Clone, Debug)]
struct ReadParameters {
    key: Option<Secret>,
    lz_size: Option<u64>,
    huffman_size: Option<u64>,
}
impl std::fmt::Debug for Pack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PixArchive")
            .field("entries", &self.entries)
            .finish_non_exhaustive()
    }
}
impl Pack {
    fn open(source: Arc<dyn ReadAt>, options: &ArchiveOptions) -> Result<Self> {
        let password = options.keys.get("pix_password").ok_or_else(|| {
            Error::UnknownScheme(Some("Missing identified PIX archive parameters".into()))
        })?;
        index::read(source, password.bytes())
    }
    fn parameters(&self, entry: &Entry) -> Result<&ReadParameters> {
        self.parameters
            .get(&(entry.offset, entry.name.clone()))
            .ok_or_else(|| bad(entry.offset, "PIX entry is absent from the index"))
    }
}
impl Archive for Pack {
    fn entries(&self) -> &[Entry] {
        &self.entries
    }
    fn open_entry_raw(&self, entry: &Entry) -> Result<Cow<'_, [u8]>> {
        self.parameters(entry)?;
        Ok(self.source.read_at(entry.offset, memory(entry.size)?)?)
    }
    fn open_entry(&self, entry: &Entry) -> Result<Cow<'_, [u8]>> {
        let parameters = self.parameters(entry)?;
        if parameters.key.is_none() && entry.packed.is_none() {
            return self.open_entry_raw(entry);
        }
        let source = source::logical(self.source.clone(), entry, parameters, self.huffman_unit)?;
        let size = entry.packed.map_or(entry.size, |p| p.unpacked_size);
        let bytes = source
            .read_at(0, memory(size)?)
            .map_err(|e| content_error(entry, e))?
            .into_owned();
        Ok(Cow::Owned(bytes))
    }
    fn open_entry_source(&self, entry: &Entry) -> Result<Option<Arc<dyn ReadAt>>> {
        source::logical(
            self.source.clone(),
            entry,
            self.parameters(entry)?,
            self.huffman_unit,
        )
        .map(Some)
    }
}
fn memory(size: u64) -> Result<usize> {
    usize::try_from(size)
        .map_err(|_| BinaryIo::unexpected_eof("PIX range exceeds address space").into())
}
fn bad(offset: u64, reason: &str) -> Error {
    Error::Corrupt {
        offset,
        reason: reason.into(),
    }
}
fn content_error(entry: &Entry, error: std::io::Error) -> Error {
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        Error::Io(error)
    } else {
        bad(entry.offset, &format!("PIX entry {}: {error}", entry.name))
    }
}

#[cfg(test)]
#[path = "../../tests/pix/mod.rs"]
mod tests;
