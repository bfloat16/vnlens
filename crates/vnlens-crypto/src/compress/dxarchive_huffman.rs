//! DXArchive v8 Huffman_Decode / PIX sub_7CA640. MSB header fields encode
//! u64 output and payload sizes and 256 signed deltas of u16 weights. All
//! symbols participate, including zero weights; ties prefer lower node indices.
//! The header ends at a byte boundary and tree paths are stored LSB first.
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    io::{self, Read, Take},
};
use vnlens_io::{BitOrder, StreamBitReader};

#[derive(Debug)]
pub struct Decoder<R: Read> {
    input: StreamBitReader<Take<R>>,
    nodes: Vec<[usize; 2]>,
    size: u64,
    remaining: u64,
}
impl<R: Read> Decoder<R> {
    /// Reads only the Huffman header. The stored size includes that header;
    /// expected output sizes, when available, must agree with the native field.
    pub fn new(input: R, expected: Option<u64>, stored: u64) -> io::Result<Self> {
        let mut bits = StreamBitReader::new(input.take(stored), BitOrder::Msb);
        let width = bits.read_bits(6)? as u8 + 1;
        let size = bits.read_bits_u64(width)?;
        let mut header_bits = 6 + u64::from(width);
        let width = bits.read_bits(6)? as u8 + 1;
        let packed = bits.read_bits_u64(width)?;
        header_bits += 6 + u64::from(width);
        if expected.is_some_and(|value| value != size) {
            return Err(invalid(
                "DXArchive Huffman output size disagrees with index",
            ));
        }
        let mut heap = BinaryHeap::new();
        let mut weight = 0u16;
        for symbol in 0..256 {
            let width = (bits.read_bits(3)? as u8 + 1) * 2;
            let negative = bits.read_bit()? != 0;
            let delta = bits.read_bits(width)? as u16;
            weight = if symbol == 0 {
                delta
            } else if negative {
                weight.wrapping_sub(delta)
            } else {
                weight.wrapping_add(delta)
            };
            header_bits += 4 + u64::from(width);
            heap.push(Reverse((u64::from(weight), symbol)));
        }
        if header_bits.div_ceil(8).checked_add(packed) != Some(stored) {
            return Err(invalid(
                "DXArchive Huffman stored size disagrees with header",
            ));
        }
        let mut nodes = Vec::new();
        for node in 256..511 {
            let Reverse((left_weight, left)) = heap
                .pop()
                .ok_or_else(|| invalid("Missing DXArchive Huffman left node"))?;
            let Reverse((right_weight, right)) = heap
                .pop()
                .ok_or_else(|| invalid("Missing DXArchive Huffman right node"))?;
            nodes.push([left, right]);
            heap.push(Reverse((left_weight + right_weight, node)));
        }
        let input = bits.into_inner().into_inner().take(packed);
        Ok(Self {
            input: StreamBitReader::new(input, BitOrder::Lsb),
            nodes,
            size,
            remaining: size,
        })
    }
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }
}
impl<R: Read> Read for Decoder<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let count = buffer
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        for byte in &mut buffer[..count] {
            let mut node = 510;
            while node >= 256 {
                node = self.nodes[node - 256][usize::from(self.input.read_bit()?)];
            }
            *byte = node as u8;
        }
        self.remaining -= count as u64;
        if self.remaining == 0 && self.input.get_ref().limit() != 0 {
            return Err(invalid("DXArchive Huffman data exceeds output size"));
        }
        Ok(count)
    }
}
fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[cfg(test)]
#[path = "../../tests/compress/dxarchive_huffman.rs"]
mod tests;
