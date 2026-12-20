//! DXArchive v8 CreateKey / PIX sub_7C7B10: CRC-32 of even and odd password
//! bytes, written as four and three LE bytes. Short passwords append DXBDXARC.
use crate::checksum::crc32;
use vnlens_io::BinaryWriter;

#[must_use]
pub fn key_v8(password: &[u8]) -> [u8; 7] {
    let expanded;
    let password = if password.len() < 4 {
        expanded = [password, b"DXBDXARC"].concat();
        expanded.as_slice()
    } else {
        password
    };
    let even: Vec<_> = password.iter().step_by(2).copied().collect();
    let odd: Vec<_> = password.iter().skip(1).step_by(2).copied().collect();
    let mut key = [0; 7];
    BinaryWriter::u32_le(crc32::ieee(0, &even), &mut key[..4]);
    let mut word = [0; 4];
    BinaryWriter::u32_le(crc32::ieee(0, &odd), &mut word);
    key[4..].copy_from_slice(&word[..3]);
    key
}

#[cfg(test)]
#[path = "../../tests/cipher/dxarchive.rs"]
mod tests;
