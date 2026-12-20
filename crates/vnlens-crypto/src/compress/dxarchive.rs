//! DXArchive LZ, DXLib Decode / PIX sub_6CBAD0. LE u32 output and stored
//! sizes precede a marker byte. Escaped markers are literals; other markers
//! encode a 4..8195-byte match and a u8/u16/u24 distance minus one. The native
//! fourth distance mode increments the previous distance without reading bytes.
use std::io::{self, Read, Take};
use vnlens_io::BinaryReader;

/// Streaming decoder retaining the history addressable by explicit and implicit
/// distances. Sizes come from the index and must agree with the LZ header.
#[derive(Debug)]
pub struct Decoder<R: Read> {
    input: Take<R>,
    remaining: u64,
    marker: u8,
    history: Vec<u8>,
    distance: usize,
    count: usize,
}
impl<R: Read> Decoder<R> {
    pub fn new(mut input: R, size: u64, packed: u64) -> io::Result<Self> {
        let mut header = [0; 9];
        input.read_exact(&mut header)?;
        let mut r = BinaryReader::new(&header);
        if u64::from(r.read_u32_le()?) != size || u64::from(r.read_u32_le()?) != packed {
            return Err(invalid("DXArchive LZ sizes disagree with index"));
        }
        let marker = r.read_u8()?;
        let length = packed
            .checked_sub(9)
            .ok_or_else(|| invalid("DXArchive LZ stored size is shorter than its header"))?;
        Ok(Self {
            input: input.take(length),
            remaining: size,
            marker,
            history: Vec::new(),
            distance: 0,
            count: 0,
        })
    }
    fn byte(&mut self) -> io::Result<u8> {
        let mut byte = [0];
        self.input.read_exact(&mut byte)?;
        Ok(byte[0])
    }
    fn next(&mut self) -> io::Result<u8> {
        let byte = if self.count != 0 {
            self.count -= 1;
            self.history[self.history.len() - self.distance]
        } else {
            let byte = self.byte()?;
            if byte != self.marker {
                byte
            } else {
                let code = self.byte()?;
                if code == self.marker {
                    self.marker
                } else {
                    let code = if code > self.marker { code - 1 } else { code };
                    let mut count = usize::from(code >> 3) + 4;
                    if code & 4 != 0 {
                        count += usize::from(self.byte()?) * 32;
                    }
                    let width = usize::from(code & 3) + 1;
                    let distance = if width == 4 {
                        self.distance
                            .checked_add(1)
                            .ok_or_else(|| invalid("DXArchive LZ distance overflow"))?
                    } else {
                        let mut bytes = [0; 3];
                        self.input.read_exact(&mut bytes[..width])?;
                        usize::try_from(BinaryReader::compact_u64_le(&bytes[..width])?)
                            .map_err(|_| invalid("DXArchive LZ distance exceeds address space"))?
                            + 1
                    };
                    if distance > self.history.len() {
                        return Err(invalid("DXArchive LZ reference precedes output"));
                    }
                    if count as u64 > self.remaining {
                        return Err(invalid("DXArchive LZ match exceeds output size"));
                    }
                    self.distance = distance;
                    self.count = count - 1;
                    self.history[self.history.len() - distance]
                }
            }
        };
        self.history.push(byte);
        self.remaining -= 1;
        Ok(byte)
    }
}
impl<R: Read> Read for Decoder<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            if self.input.limit() != 0 {
                return Err(invalid("DXArchive LZ data exceeds output size"));
            }
            return Ok(0);
        }
        let count = buffer
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        for byte in &mut buffer[..count] {
            *byte = self.next()?;
        }
        if self.remaining == 0 && self.input.limit() != 0 {
            return Err(invalid("DXArchive LZ data exceeds output size"));
        }
        Ok(count)
    }
}
fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// Decodes a complete independently compressed entry, retaining truncation
/// errors from binary I/O and validating the index/header size relationship.
pub fn decompress(input: &[u8], size: u64) -> io::Result<Vec<u8>> {
    let mut decoder = Decoder::new(input, size, input.len() as u64)?;
    io::copy(&mut decoder, &mut io::sink())?;
    Ok(decoder.history)
}

#[cfg(test)]
#[path = "../../tests/compress/dxarchive.rs"]
mod tests;
