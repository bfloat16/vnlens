use super::*;
use vnlens_io::BinaryWriter;

fn stream(size: u32, payload: &[u8]) -> Vec<u8> {
    let mut data = vec![0; 9];
    BinaryWriter::u32_le(size, &mut data);
    BinaryWriter::u32_le(9 + payload.len() as u32, &mut data[4..]);
    data[8] = 0xff;
    data.extend(payload);
    data
}
#[test]
fn literal_escape_and_overlapping_match_golden() -> io::Result<()> {
    let data = stream(13, b"AB\xff\x20\x01\xff\xffXY");
    assert_eq!(decompress(&data, 13)?, b"ABABABABAB\xffXY");
    Ok(())
}
#[test]
fn references_survive_small_independent_reads() -> io::Result<()> {
    let data = stream(10, b"AB\xff\x20\x01");
    let mut decoder = Decoder::new(data.as_slice(), 10, data.len() as u64)?;
    let mut result = Vec::new();
    let mut byte = [0; 1];
    while decoder.read(&mut byte)? != 0 {
        result.push(byte[0]);
    }
    assert_eq!(result, b"ABABABABAB");
    Ok(())
}

#[test]
fn native_implicit_distance_and_extended_lengths() -> io::Result<()> {
    assert_eq!(
        decompress(&stream(9, b"A\xff\x03\xff\x03"), 9)?,
        b"AAAAAAAAA"
    );
    assert_eq!(
        decompress(&stream(41, b"A\xff\x24\x01\0"), 41)?,
        vec![b'A'; 41]
    );
    Ok(())
}

#[test]
fn explicit_distance_widths_and_marker_adjustment() -> io::Result<()> {
    for payload in [
        b"A\xff\0\0".as_slice(),
        b"A\xff\x01\0\0",
        b"A\xff\x02\0\0\0",
    ] {
        assert_eq!(decompress(&stream(5, payload), 5)?, b"AAAAA");
    }
    let mut encoded = stream(5, b"A\x01\x02\0\0");
    encoded[8] = 1;
    assert_eq!(decompress(&encoded, 5)?, b"AAAAA");
    Ok(())
}
#[test]
fn malformed_sizes_distances_runs_and_truncation() {
    for (size, payload) in [
        (4, b"\xff\0\0".as_slice()),
        (2, b"A\xff\0\0"),
        (1, b"AB"),
        (4, b"A\xff\x03\0"),
    ] {
        assert_eq!(
            decompress(&stream(size, payload), u64::from(size))
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );
    }
    assert_eq!(
        decompress(&stream(1, b"\xff"), 1).err().map(|e| e.kind()),
        Some(io::ErrorKind::UnexpectedEof)
    );
    assert!(decompress(&stream(2, b"AB"), 3).is_err());
    assert!(decompress(&[], 0).is_err());
    assert_eq!(decompress(&stream(0, b""), 0).ok(), Some(Vec::new()));
}
