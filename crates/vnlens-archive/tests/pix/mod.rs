#![allow(clippy::unwrap_used)]
use super::*;
use std::{
    io::{Read, Seek, SeekFrom},
    sync::{Mutex, atomic::AtomicBool},
};
use vnlens_core::{ResourceKind, Secret};
use vnlens_crypto::{cipher::xor, hash::sha256::Sha256};
use vnlens_io::{BinaryReader, BinaryWriter};

const PASSWORD: &[u8] = b"synthetic-test-password";

fn huffman_bytes(data: &[u8]) -> Vec<u8> {
    let mut bits = vnlens_io::BitWriter::new(vnlens_io::BitOrder::Msb);
    let width = (64 - (data.len() as u64).leading_zeros()).max(1) as u8;
    for _ in 0..2 {
        bits.write_bits(u32::from(width - 1), 6).unwrap();
        bits.write_bits(data.len() as u32, width).unwrap();
    }
    for symbol in 0..256 {
        bits.write_bits(0, 3).unwrap();
        bits.write_bits(0, 1).unwrap();
        bits.write_bits(u32::from(symbol == 0), 2).unwrap();
    }
    let mut bytes = bits.into_bytes();
    bytes.extend(data.iter().map(|b| b.reverse_bits()));
    bytes
}
fn literal_lz(data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 9];
    bytes[8] = 0xff;
    for &byte in data {
        bytes.push(byte);
        if byte == 0xff {
            bytes.push(byte);
        }
    }
    BinaryWriter::u32_le(data.len() as u32, &mut bytes);
    let size = bytes.len() as u32;
    BinaryWriter::u32_le(size, &mut bytes[4..]);
    bytes
}
fn v8_fixture(flags: u32) -> (Vec<u8>, u64, Vec<Vec<u8>>) {
    use vnlens_crypto::cipher::dxarchive::key_v8;
    let mut names = vec![0; 4];
    let (directory, parent) = add_name(&mut names, "Directory", 932);
    let mut records = integers(&[0, 16, 0, 0, 0, 0, 0, u64::MAX, u64::MAX]);
    records.extend(integers(&[
        directory,
        16,
        0,
        0,
        0,
        32,
        0,
        u64::MAX,
        u64::MAX,
    ]));
    let partial: Vec<_> = (0..3077).map(|i| (i % 251) as u8).collect();
    let data = vec![
        b"OggS\0data".to_vec(),
        b"ABABABABAB".to_vec(),
        b"DXArchive Huffman".to_vec(),
        partial,
        b"combined LZ and Huffman".to_vec(),
        b"bad".to_vec(),
    ];
    let mut payload = Vec::new();
    for (i, (name, lz, huffman)) in [
        ("plain.ogg", false, false),
        ("lz.txt", true, false),
        ("huffman.txt", false, true),
        ("partial.ogg", false, true),
        ("both.txt", true, true),
        ("broken.txt", false, true),
    ]
    .into_iter()
    .enumerate()
    {
        let (name, uppercase) = add_name(&mut names, name, 932);
        let content = if lz {
            literal_lz(&data[i])
        } else {
            data[i].clone()
        };
        let lz_size = if lz { content.len() as u64 } else { u64::MAX };
        let (mut stored, huffman_size) = if huffman {
            if i == 5 {
                (data[i].clone(), 3)
            } else if content.len() > 2048 {
                let mut ends = content[..1024].to_vec();
                ends.extend(&content[content.len() - 1024..]);
                let mut encoded = huffman_bytes(&ends);
                let size = encoded.len() as u64;
                encoded.extend(&content[1024..content.len() - 1024]);
                (encoded, size)
            } else {
                let encoded = huffman_bytes(&content);
                let size = encoded.len() as u64;
                (encoded, size)
            }
        } else {
            (content, u64::MAX)
        };
        records.extend(integers(&[
            name,
            32,
            0,
            0,
            0,
            payload.len() as u64,
            data[i].len() as u64,
            lz_size,
            huffman_size,
        ]));
        if flags & 1 == 0 {
            let key = key_v8(&[PASSWORD, &uppercase, &parent].concat());
            xor::apply_at(&mut stored, &key, data[i].len() as u64).unwrap();
        }
        payload.extend(stored);
    }
    let files = names.len() as u64;
    let directories = files + records.len() as u64;
    let mut index = names;
    index.extend(records);
    index.extend(integers(&[0, u64::MAX, 1, 72]));
    index.extend(integers(&[72, 0, 6, 144]));
    let unpacked = index.len() as u32;
    if flags & 2 == 0 {
        index = huffman_bytes(&literal_lz(&index));
    }
    if flags & 1 == 0 {
        xor::apply(&mut index, &key_v8(PASSWORD)).unwrap();
    }
    let at = 64 + payload.len() as u64;
    let mut header = vec![0; 64];
    header[..4].copy_from_slice(b"DX\x08\0");
    BinaryWriter::u32_le(unpacked, &mut header[4..]);
    for (offset, value) in [(8, 64), (16, at), (24, files), (32, directories)] {
        BinaryWriter::u64_le(value, &mut header[offset..]);
    }
    BinaryWriter::u32_le(932, &mut header[40..]);
    BinaryWriter::u32_le(flags, &mut header[44..]);
    header[48] = 1;
    header.extend(payload);
    header.extend(index);
    (header, at, data)
}

#[test]
fn v8_plain_header_crc_keys_compressed_index_and_huffman_ends() -> Result<()> {
    for flags in [0, 2, 3] {
        let (bytes, index, expected) = v8_fixture(flags);
        let source = Arc::new(Watched {
            bytes,
            reads: Mutex::new(Vec::new()),
        });
        let pack = Pix
            .open_source(source.clone(), "v8.bin", &options())?
            .unwrap();
        assert_eq!(pack.entries().len(), 6);
        assert!(
            source
                .reads
                .lock()
                .unwrap()
                .iter()
                .all(|&(offset, _)| offset < 64 || offset >= index)
        );
        for (entry, bytes) in pack.entries().iter().zip(&expected).take(5) {
            assert_eq!(pack.open_entry(entry)?.as_ref(), bytes);
            let logical = pack.open_entry_source(entry)?.unwrap();
            assert_eq!(logical.read_at(0, bytes.len())?.as_ref(), bytes);
        }
        let entry = &pack.entries()[3];
        source.reads.lock().unwrap().clear();
        let logical = pack.open_entry_source(entry)?.unwrap();
        assert!(
            source
                .reads
                .lock()
                .unwrap()
                .iter()
                .all(|&(offset, size)| offset + size as u64 <= entry.offset + entry.size - 1029)
        );
        assert_eq!(
            logical.read_at(1020, 1065)?.as_ref(),
            &expected[3][1020..2085]
        );
        assert_eq!(logical.read_at(3070, 7)?.as_ref(), &expected[3][3070..]);
        assert!(pack.open_entry(&pack.entries()[5]).is_err());
        if flags == 3 {
            assert!(matches!(
                pack.open_entry(&pack.entries()[0])?,
                Cow::Borrowed(_)
            ));
        }
        assert!(matches!(
            pack.open_entry_source_cancellable(entry, &AtomicBool::new(true)),
            Err(Error::Cancelled)
        ));
    }
    Ok(())
}
struct Watched {
    bytes: Vec<u8>,
    reads: Mutex<Vec<(u64, usize)>>,
}
impl ReadAt for Watched {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn read_at(&self, offset: u64, size: usize) -> std::io::Result<Cow<'_, [u8]>> {
        self.reads.lock().unwrap().push((offset, size));
        let mut r = BinaryReader::new_at(&self.bytes, offset as usize)?;
        Ok(Cow::Borrowed(r.read_bytes(size)?))
    }
}
fn options() -> ArchiveOptions {
    let mut options = ArchiveOptions::default();
    options
        .keys
        .insert("pix_password", Secret::new(PASSWORD.to_vec()));
    options
}
fn integers(values: &[u64]) -> Vec<u8> {
    let mut bytes = vec![0; values.len() * 8];
    for (value, chunk) in values.iter().zip(bytes.chunks_exact_mut(8)) {
        BinaryWriter::u64_le(*value, chunk);
    }
    bytes
}
fn add_name(names: &mut Vec<u8>, name: &str, codepage: u64) -> (u64, Vec<u8>) {
    let encode = |text: &str| -> Vec<u8> {
        if codepage == 1200 {
            let mut bytes = Vec::new();
            for unit in text.encode_utf16() {
                let mut b = [0; 2];
                BinaryWriter::u16_le(unit, &mut b);
                bytes.extend(b);
            }
            bytes
        } else {
            encoding_rs::SHIFT_JIS.encode(text).0.into_owned()
        }
    };
    let uppercase = encode(&name.to_ascii_uppercase());
    let original = encode(name);
    let length = (original.len() + if codepage == 1200 { 2 } else { 1 }).div_ceil(4) * 4;
    let at = names.len() as u64;
    let mut record = vec![0; 4 + length * 2];
    BinaryWriter::u16_le((length / 4) as u16, &mut record);
    record[4..4 + uppercase.len()].copy_from_slice(&uppercase);
    record[4 + length..4 + length + original.len()].copy_from_slice(&original);
    names.extend(record);
    (at, uppercase)
}
fn fixture(depth: usize, codepage: u64) -> (Vec<u8>, u64, Vec<String>) {
    let mut names = vec![0; 4];
    let mut records = integers(&[0, 16, 0, 0, 0, 0, 0, u64::MAX]);
    let mut parents = Vec::new();
    for d in 0..depth {
        let (name, uppercase) = add_name(&mut names, "MixedDir", codepage);
        parents.push(uppercase);
        records.extend(integers(&[
            name,
            16,
            0,
            0,
            0,
            (d as u64 + 1) * 32,
            0,
            u64::MAX,
        ]));
    }
    let mut payload = Vec::new();
    let mut expected = Vec::new();
    for (leaf, bytes, unpacked, packed) in [
        ("Mixed.ogg", b"OggS\0data".as_slice(), 9, false),
        ("名前.txt", b"ABABABABAB", 10, true),
        ("broken.txt", b"invalid", 30, true),
        ("empty1.txt", b"", 0, false),
        ("empty2.txt", b"", 0, false),
    ] {
        let (name, uppercase) = add_name(&mut names, leaf, codepage);
        let mut hash = Sha256::default();
        hash.update(PASSWORD);
        hash.update(&uppercase);
        for parent in parents.iter().rev() {
            hash.update(parent);
        }
        let key = hash.finish();
        let mut data = if leaf == "名前.txt" {
            let mut data = vec![0; 9];
            BinaryWriter::u32_le(10, &mut data);
            BinaryWriter::u32_le(14, &mut data[4..]);
            data[8] = 0xff;
            data.extend(b"AB\xff\x20\x01");
            data
        } else {
            bytes.to_vec()
        };
        records.extend(integers(&[
            name,
            32,
            0,
            0,
            0,
            payload.len() as u64,
            unpacked,
            if packed { data.len() as u64 } else { u64::MAX },
        ]));
        xor::apply_at(&mut data, &key, unpacked).unwrap();
        payload.extend(data);
        expected.push(format!("{}{leaf}", "MixedDir/".repeat(depth)));
    }
    let files = names.len() as u64;
    let directories = files + records.len() as u64;
    let mut index = names;
    index.extend(records);
    for d in 0..=depth {
        index.extend(integers(&[
            d as u64 * 64,
            if d == 0 {
                u64::MAX
            } else {
                (d as u64 - 1) * 32
            },
            if d == depth { 5 } else { 1 },
            (d as u64 + 1) * 64,
        ]));
    }
    let at = 48 + payload.len() as u64;
    let mut header = vec![0; 48];
    header[..2].copy_from_slice(b"DX");
    BinaryWriter::u16_le(7, &mut header[2..]);
    BinaryWriter::u32_le(index.len() as u32, &mut header[4..]);
    for (offset, value) in [
        (8, 48),
        (16, at),
        (24, files),
        (32, directories),
        (40, codepage),
    ] {
        BinaryWriter::u64_le(value, &mut header[offset..]);
    }
    let key = Sha256::digest(PASSWORD);
    xor::apply(&mut header, &key).unwrap();
    xor::apply(&mut index, &key).unwrap();
    header.extend(payload);
    header.extend(index);
    (header, at, expected)
}

#[test]
fn index_only_mount_independent_entry_reads_and_raw_storage() -> Result<()> {
    let (bytes, index, names) = fixture(2, 932);
    let source = Arc::new(Watched {
        bytes,
        reads: Mutex::new(Vec::new()),
    });
    let pack = vnlens_core::Catalog::load()
        .open_source(
            source.clone(),
            "test.bin",
            &vnlens_core::ArchiveRoute {
                tag: "bin/pix",
                options: options(),
            },
        )?
        .unwrap()
        .archive;
    assert_eq!(
        *source.reads.lock().unwrap(),
        [(0, 48), (index, source.bytes.len() - index as usize)]
    );
    assert_eq!(
        pack.entries().iter().map(|e| &e.name).collect::<Vec<_>>(),
        names.iter().collect::<Vec<_>>()
    );
    assert!(
        pack.entries()
            .iter()
            .all(|e| e.kind == ResourceKind::Unknown)
    );
    let stored = &pack.entries()[0];
    let compressed = &pack.entries()[1];
    let broken = &pack.entries()[2];
    source.reads.lock().unwrap().clear();
    let stream = pack.open_entry_source(stored)?.unwrap();
    assert!(source.reads.lock().unwrap().is_empty());
    assert_eq!(stream.read_at(2, 3)?.as_ref(), b"gS\0");
    assert_eq!(*source.reads.lock().unwrap(), [(stored.offset + 2, 3)]);
    assert_eq!(pack.open_entry(stored)?.as_ref(), b"OggS\0data");
    assert!(matches!(pack.open_entry_raw(stored)?, Cow::Borrowed(_)));
    assert_ne!(pack.open_entry_raw(stored)?.as_ref(), b"OggS\0data");
    assert_eq!(pack.open_entry(compressed)?.as_ref(), b"ABABABABAB");
    let logical = pack.open_entry_source(compressed)?.unwrap();
    assert_eq!(logical.read_at(3, 4)?.as_ref(), b"BABA");
    assert_eq!(logical.read_at(0, 2)?.as_ref(), b"AB");
    let mut cursor = logical.reader(Arc::new(AtomicBool::new(false)))?;
    cursor.seek(SeekFrom::Start(6))?;
    let mut tail = Vec::new();
    cursor.read_to_end(&mut tail)?;
    assert_eq!(tail, b"ABAB");
    assert!(pack.open_entry(broken).is_err());
    assert_eq!(pack.open_entry(stored)?.as_ref(), b"OggS\0data");
    assert!(pack.open_entry(&pack.entries()[3])?.is_empty());
    assert!(pack.open_entry(&pack.entries()[4])?.is_empty());
    Ok(())
}

#[test]
fn nested_utf16_names_and_deep_directories() -> Result<()> {
    for (depth, codepage) in [(1, 1200), (300, 932)] {
        let (bytes, _, names) = fixture(depth, codepage);
        let source: Arc<dyn ReadAt> = Arc::new(Arc::<[u8]>::from(bytes));
        let pack = Pix.open_source(source, "nested.bin", &options())?.unwrap();
        assert_eq!(pack.entries()[1].name, names[1]);
        assert_eq!(pack.open_entry(&pack.entries()[1])?.as_ref(), b"ABABABABAB");
    }
    Ok(())
}

#[test]
fn large_file_offsets_remain_u64_and_mount_reads_only_sparse_index() -> Result<()> {
    struct Sparse {
        regions: Vec<(u64, Vec<u8>)>,
        length: u64,
        reads: Mutex<Vec<(u64, usize)>>,
    }
    impl ReadAt for Sparse {
        fn len(&self) -> u64 {
            self.length
        }
        fn read_at(&self, at: u64, size: usize) -> std::io::Result<Cow<'_, [u8]>> {
            self.reads.lock().unwrap().push((at, size));
            for (start, bytes) in &self.regions {
                if let Some(relative) = at.checked_sub(*start)
                    && let Ok(relative) = usize::try_from(relative)
                    && relative <= bytes.len()
                    && size <= bytes.len() - relative
                {
                    return Ok(Cow::Borrowed(&bytes[relative..relative + size]));
                }
            }
            Err(BinaryIo::unexpected_eof("Sparse fixture range is absent"))
        }
    }
    let (mut bytes, index, _) = fixture(0, 932);
    let key = Sha256::digest(PASSWORD);
    let delta = 0x1_0000_0000;
    xor::apply(&mut bytes[..48], &key).unwrap();
    let files = BinaryReader::u64_le(&bytes[24..]) as usize;
    BinaryWriter::u64_le(index + delta, &mut bytes[16..]);
    xor::apply(&mut bytes[..48], &key).unwrap();
    let mut table = bytes[index as usize..].to_vec();
    xor::apply(&mut table, &key).unwrap();
    for file in 1..=5 {
        let at = files + file * 64 + 40;
        let relative = BinaryReader::u64_le(&table[at..]);
        BinaryWriter::u64_le(relative + delta, &mut table[at..]);
    }
    xor::apply(&mut table, &key).unwrap();
    let source = Arc::new(Sparse {
        length: index + delta + table.len() as u64,
        regions: vec![
            (0, bytes[..48].to_vec()),
            (48 + delta, bytes[48..index as usize].to_vec()),
            (index + delta, table),
        ],
        reads: Mutex::new(Vec::new()),
    });
    let pack = Pix
        .open_source(source.clone(), "large.bin", &options())?
        .unwrap();
    assert_eq!(source.reads.lock().unwrap().len(), 2);
    assert_eq!(pack.entries()[0].offset, 48 + delta);
    assert_eq!(pack.open_entry(&pack.entries()[0])?.as_ref(), b"OggS\0data");
    Ok(())
}

#[test]
fn rejects_corrupt_header_index_cycles_and_missing_parameters() {
    let (bytes, index, _) = fixture(1, 932);
    let key = Sha256::digest(PASSWORD);
    let open = |data: Vec<u8>, options: &ArchiveOptions| {
        Pix.open_source(Arc::new(Arc::<[u8]>::from(data)), "bad.bin", options)
    };
    assert!(matches!(
        open(bytes.clone(), &ArchiveOptions::default()),
        Err(Error::UnknownScheme(_))
    ));
    for length in [0, 47, index as usize, bytes.len() - 1] {
        assert!(open(bytes[..length].to_vec(), &options()).is_err());
    }
    for (at, value) in [(0, 0u64), (16, u64::MAX), (24, u64::MAX)] {
        let mut data = bytes.clone();
        xor::apply(&mut data[..48], &key).unwrap();
        BinaryWriter::u64_le(value, &mut data[at..]);
        xor::apply(&mut data[..48], &key).unwrap();
        assert!(open(data, &options()).is_err());
    }
    let mut data = bytes;
    xor::apply(&mut data[..48], &key).unwrap();
    let files = BinaryReader::u64_le(&data[24..]);
    let directories = BinaryReader::u64_le(&data[32..]);
    xor::apply(&mut data[..48], &key).unwrap();
    xor::apply(&mut data[index as usize..], &key).unwrap();
    BinaryWriter::u64_le(0, &mut data[(index + files + 64 + 40) as usize..]);
    xor::apply(&mut data[index as usize..], &key).unwrap();
    assert!(
        matches!(open(data, &options()), Err(Error::Corrupt { offset, .. }) if offset == index + directories)
    );
}

#[test]
#[ignore = "Requires a legally obtained PIX game; set VNLENS_PIX_GAME and run cargo test -p vnlens-archive pix -- --ignored"]
fn local_pix_archives_and_resources() -> Result<()> {
    let root = std::path::PathBuf::from(
        std::env::var_os("VNLENS_PIX_GAME")
            .ok_or_else(|| Error::Unsupported("Set VNLENS_PIX_GAME".into()))?,
    );
    let game =
        vnlens_engine::identify(&root, &AtomicBool::new(false))?.ok_or(Error::InvalidFormat)?;
    assert_eq!(game.engine, vnlens_engine::Engine::Pix);
    let mut count = 0;
    let mut pending = vec![root];
    while let Some(dir) = pending.pop() {
        for file in std::fs::read_dir(dir)? {
            let file = file?;
            if file.file_type()?.is_dir() {
                pending.push(file.path());
                continue;
            }
            if !file
                .path()
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("bin"))
            {
                continue;
            }
            let view = Arc::new(ArcView::open(file.path())?);
            let pack = Pix.open(&view, game.resource_options())?;
            assert!(!pack.entries().is_empty());
            let mut image_decoded = false;
            let mut audio_decoded = false;
            for entry in pack.entries() {
                let route = game.resource_route(
                    &entry.name,
                    vnlens_core::ResourceOrigin::Entry(entry.kind),
                    &[],
                );
                match route {
                    vnlens_core::ResourceRoute::Script(tag) => {
                        let bytes = pack.open_entry(entry)?;
                        let text = vnlens_script::decode_text_as(tag, &bytes).map_err(|e| {
                            bad(
                                entry.offset,
                                &format!("{} / {}: {e}", file.path().display(), entry.name),
                            )
                        })?;
                        assert!(text.is_some());
                        if tag == "text/pix-utf8" {
                            assert_eq!(text.as_deref(), std::str::from_utf8(&bytes).ok());
                        }
                    }
                    vnlens_core::ResourceRoute::Image(tag) => {
                        // Decode one image per archive; the rest only need their logical prefix.
                        let source = pack.open_entry_source(entry)?.unwrap();
                        if !image_decoded {
                            let bytes = pack.open_entry(entry)?;
                            vnlens_image::decode_as(tag, &bytes)?;
                            image_decoded = true;
                        }
                        let prefix = source.read_at(0, source.len().min(32) as usize)?;
                        assert!(!prefix.is_empty());
                    }
                    vnlens_core::ResourceRoute::Audio(tag)
                    | vnlens_core::ResourceRoute::Media { audio: tag, .. }
                        if !audio_decoded && entry.name.to_ascii_lowercase().ends_with(".ogg")
                            || !audio_decoded
                                && entry.name.to_ascii_lowercase().ends_with(".wav") =>
                    {
                        let bytes = pack.open_entry(entry)?;
                        let meta =
                            vnlens_audio::metadata_as(tag, &bytes)?.ok_or(Error::InvalidFormat)?;
                        assert!(meta.sample_rate > 0);
                        let pcm = vnlens_audio::decode_as(tag, &bytes)?;
                        assert!(!pcm.samples.is_empty());
                        audio_decoded = true;
                    }
                    _ => {
                        let source = pack.open_entry_source(entry)?.unwrap();
                        let prefix = source.read_at(0, source.len().min(32) as usize)?;
                        assert_eq!(prefix.len() as u64, source.len().min(32));
                    }
                }
            }
            count += 1;
        }
    }
    assert!(count > 0);
    Ok(())
}
