//! PIX scenario .txt files use the host-selected CP932 or UTF-8 text route. XML settings
//! are text using their declaration/BOM. PIX's TinyXML host (sub_5D3770) also
//! accepts legacy CP932 XML without an encoding declaration. Bundled ancillary
//! files contain unambiguous UTF-8 text.
//! Archive XOR and LZ are removed once by the archive reader.
use crate::{ScriptFormat, ScriptRegistration, ir::Script};
use vnlens_core::{Error, Format, ResourceResolver, Result};
use vnlens_io::BinaryReader;

#[derive(Debug)]
enum Text {
    Scenario,
    Utf8,
    Xml,
}
impl Format for Text {
    fn tag(&self) -> &'static str {
        match self {
            Self::Scenario => "text/pix",
            Self::Utf8 => "text/pix-utf8",
            Self::Xml => "xml/pix",
        }
    }
    fn signatures(&self) -> &'static [u32] {
        &[0]
    }
    fn extensions(&self) -> &'static [&'static str] {
        match self {
            Self::Scenario | Self::Utf8 => &["txt"],
            Self::Xml => &["xml"],
        }
    }
    fn description(&self) -> &'static str {
        match self {
            Self::Scenario => "PIX scenario source text",
            Self::Utf8 => "PIX UTF-8 scenario source text",
            Self::Xml => "PIX XML settings",
        }
    }
}
impl ScriptFormat for Text {
    fn decode_text(&self, data: &[u8]) -> Result<Option<String>> {
        let (encoding, data, implicit) = match self {
            Self::Scenario => (encoding_rs::SHIFT_JIS, data, true),
            Self::Utf8 => (
                encoding_rs::UTF_8,
                data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data),
                false,
            ),
            Self::Xml => {
                if let Some((encoding, size)) = encoding_rs::Encoding::for_bom(data) {
                    (encoding, &data[size..], false)
                } else {
                    let encoding = xml_encoding(data)?;
                    (
                        encoding.unwrap_or_else(|| {
                            if std::str::from_utf8(data).is_ok() {
                                encoding_rs::UTF_8
                            } else {
                                encoding_rs::SHIFT_JIS
                            }
                        }),
                        data,
                        false,
                    )
                }
            }
        };
        let text = if encoding == encoding_rs::UTF_16LE || encoding == encoding_rs::UTF_16BE {
            let mut r = BinaryReader::new(data);
            let mut units = Vec::new();
            while r.remaining() != 0 {
                units.push(if encoding == encoding_rs::UTF_16LE {
                    r.read_u16_le()?
                } else {
                    BinaryReader::u16_be(r.read_bytes(2)?)
                });
            }
            String::from_utf16(&units).map_err(|_| bad("Invalid PIX UTF-16 text"))?
        } else {
            let (text, invalid) = encoding.decode_without_bom_handling(data);
            if invalid {
                // CP932 remains authoritative for native scenario text, including
                // byte sequences that also happen to form UTF-8. Tool-produced
                // UTF-8 attachments are distinguishable when CP932 is invalid.
                if implicit && let Ok(text) = std::str::from_utf8(data) {
                    return Ok(Some(text.to_owned()));
                }
                return Err(bad("Invalid PIX encoded text"));
            }
            text.into_owned()
        };
        Ok(Some(text))
    }
    fn disassemble(&self, _: &[u8], _: Option<&dyn ResourceResolver>) -> Result<Option<Script>> {
        Ok(None)
    }
}
fn xml_encoding(data: &[u8]) -> Result<Option<&'static encoding_rs::Encoding>> {
    // XML's byte-order autodetection also applies without a BOM.
    if data.starts_with(b"<\0?\0") {
        return Ok(Some(encoding_rs::UTF_16LE));
    }
    if data.starts_with(b"\0<\0?") {
        return Ok(Some(encoding_rs::UTF_16BE));
    }
    if !data.starts_with(b"<?xml") {
        return Ok(None);
    }
    let end = data
        .windows(2)
        .position(|s| s == b"?>")
        .ok_or_else(|| bad("Unterminated PIX XML declaration"))?;
    let declaration =
        std::str::from_utf8(&data[..end]).map_err(|_| bad("Invalid PIX XML declaration"))?;
    let Some((_, rest)) = declaration.split_once("encoding") else {
        return Ok(None);
    };
    let rest = rest
        .trim_start()
        .strip_prefix('=')
        .ok_or_else(|| bad("Invalid PIX XML encoding declaration"))?
        .trim_start();
    let quote = rest
        .chars()
        .next()
        .filter(|c| matches!(c, '\'' | '"'))
        .ok_or_else(|| bad("Unquoted PIX XML encoding"))?;
    let (label, _) = rest[1..]
        .split_once(quote)
        .ok_or_else(|| bad("Unterminated PIX XML encoding"))?;
    encoding_rs::Encoding::for_label(label.as_bytes())
        .map(Some)
        .ok_or_else(|| Error::Unsupported(format!("PIX XML encoding {label}")))
}
fn bad(reason: &str) -> Error {
    Error::Corrupt {
        offset: 0,
        reason: reason.into(),
    }
}
vnlens_core::inventory::submit! { ScriptRegistration(|| Box::new(Text::Scenario)) }
vnlens_core::inventory::submit! { ScriptRegistration(|| Box::new(Text::Utf8)) }
vnlens_core::inventory::submit! { ScriptRegistration(|| Box::new(Text::Xml)) }

#[cfg(test)]
#[path = "../../tests/pix/mod.rs"]
mod tests;
