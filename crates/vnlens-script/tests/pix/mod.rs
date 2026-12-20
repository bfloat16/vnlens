use super::*;
use vnlens_io::BinaryWriter;

#[test]
fn cp932_source_and_xml_encoding_preserve_text() -> Result<()> {
    let source = "label start\r\nmessage 名前,台詞\r\n";
    let (bytes, _, invalid) = encoding_rs::SHIFT_JIS.encode(source);
    assert!(!invalid);
    assert_eq!(
        crate::decode_text_as("text/pix", &bytes)?.as_deref(),
        Some(source)
    );
    assert!(crate::disassemble_as("text/pix", &bytes, None)?.is_none());
    for xml in [
        "<game>名前</game>",
        "<?xml version=\"1.0\" encoding = 'UTF-8'?><game>名前</game>",
    ] {
        assert_eq!(
            crate::decode_text_as("xml/pix", xml.as_bytes())?.as_deref(),
            Some(xml)
        );
    }
    let xml = "<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><game>名前</game>";
    let (bytes, _, _) = encoding_rs::SHIFT_JIS.encode(xml);
    assert_eq!(
        crate::decode_text_as("xml/pix", &bytes)?.as_deref(),
        Some(xml)
    );
    let legacy = "<?xml version=\"1.0\"?><game>名前</game>";
    let (bytes, _, _) = encoding_rs::SHIFT_JIS.encode(legacy);
    assert_eq!(
        crate::decode_text_as("xml/pix", &bytes)?.as_deref(),
        Some(legacy)
    );
    let mut wide = vec![0xff, 0xfe];
    for unit in "<game>𠮷</game>".encode_utf16() {
        let mut bytes = [0; 2];
        BinaryWriter::u16_le(unit, &mut bytes);
        wide.extend(bytes);
    }
    assert_eq!(
        crate::decode_text_as("xml/pix", &wide)?.as_deref(),
        Some("<game>𠮷</game>")
    );
    Ok(())
}
#[test]
fn invalid_selected_encoding_does_not_fall_back() {
    assert!(Text::Scenario.decode_text(&[0x81]).is_err());
    assert!(Text::Xml.decode_text(&[0x81]).is_err());
    assert!(
        Text::Xml
            .decode_text(b"<?xml encoding='unknown'?><game/>")
            .is_err()
    );
    assert!(Text::Xml.decode_text(&[0xff, 0xfe, 0]).is_err());
}

#[test]
fn ancillary_utf8_and_ambiguous_native_cp932() -> Result<()> {
    assert_eq!(
        Text::Scenario
            .decode_text("使用されたパラメーターが有効ではありません。".as_bytes())?
            .as_deref(),
        Some("使用されたパラメーターが有効ではありません。")
    );
    assert_eq!(
        Text::Scenario.decode_text(&[0xc2, 0xb1])?.as_deref(),
        Some("ﾂｱ")
    );
    Ok(())
}

#[test]
fn utf8_host_preserves_text_even_when_bytes_also_form_cp932() -> Result<()> {
    assert_eq!(
        crate::decode_text_as("text/pix-utf8", "名前".as_bytes())?.as_deref(),
        Some("名前")
    );
    assert_eq!(
        crate::decode_text_as("text/pix-utf8", &[0xc2, 0xb1])?.as_deref(),
        Some("±")
    );
    assert!(crate::decode_text_as("text/pix-utf8", &[0x81]).is_err());
    Ok(())
}
