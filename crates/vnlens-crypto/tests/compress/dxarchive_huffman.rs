use super::*;
use vnlens_io::BitWriter;

fn encoded(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut bits = BitWriter::new(BitOrder::Msb);
    let width = (64 - (data.len() as u64).leading_zeros()).max(1) as u8;
    for _ in 0..2 {
        bits.write_bits(u32::from(width - 1), 6)?;
        bits.write_bits(data.len() as u32, width)?;
    }
    for symbol in 0..256 {
        bits.write_bits(0, 3)?;
        bits.write_bits(0, 1)?;
        bits.write_bits(u32::from(symbol == 0), 2)?;
    }
    let mut bytes = bits.into_bytes();
    bytes.extend(data.iter().map(|b| b.reverse_bits()));
    Ok(bytes)
}

#[test]
fn balanced_alphabet_known_bytes_and_independent_reads() -> io::Result<()> {
    let data = b"DXArchive\0\xff";
    let bytes = encoded(data)?;
    let mut decoder = Decoder::new(
        bytes.as_slice(),
        Some(data.len() as u64),
        bytes.len() as u64,
    )?;
    assert_eq!(decoder.size(), data.len() as u64);
    let mut output = Vec::new();
    let mut byte = [0];
    while decoder.read(&mut byte)? != 0 {
        output.push(byte[0]);
    }
    assert_eq!(output, data);
    Ok(())
}

#[test]
fn truncation_size_mismatch_and_empty_stream() -> io::Result<()> {
    let bytes = encoded(b"abc")?;
    assert!(Decoder::new(bytes.as_slice(), Some(4), bytes.len() as u64).is_err());
    assert!(Decoder::new(bytes.as_slice(), Some(3), bytes.len() as u64 + 1).is_err());
    for length in [0, 1, 20, bytes.len() - 1] {
        let result = Decoder::new(&bytes[..length], Some(3), bytes.len() as u64)
            .and_then(|mut d| d.read_to_end(&mut Vec::new()));
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(io::ErrorKind::UnexpectedEof)
        );
    }
    let bytes = encoded(b"")?;
    let mut decoder = Decoder::new(bytes.as_slice(), Some(0), bytes.len() as u64)?;
    assert_eq!(decoder.read(&mut [0; 1])?, 0);
    Ok(())
}
