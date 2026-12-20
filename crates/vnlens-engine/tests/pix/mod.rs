#![allow(clippy::unwrap_used)]
use super::*;
use crate::{Identification, identify};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
use vnlens_core::{Error, ResourceKind, ResourceOrigin, ResourceRoute};
use vnlens_io::BinaryWriter;

const MARKERS: &[u8] = b"PIX GAME STUDIO\0pix.xml\0pix\\messagewindow\\jp\\messagewindow.xml\0";
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn temp() -> Temp {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "vnlens-pix-engine-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    Temp(dir)
}
fn executable(password: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 0xa00 + password.len()];
    bytes[..2].copy_from_slice(b"MZ");
    BinaryWriter::u32_le(0x80, &mut bytes[0x3c..]);
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    BinaryWriter::u16_le(0x14c, &mut bytes[0x84..]);
    BinaryWriter::u16_le(2, &mut bytes[0x86..]);
    BinaryWriter::u16_le(0xe0, &mut bytes[0x94..]);
    BinaryWriter::u16_le(0x10b, &mut bytes[0x98..]);
    BinaryWriter::u32_le(0x400000, &mut bytes[0xb4..]);
    BinaryWriter::u32_le(0x200, &mut bytes[0xd4..]);
    for (at, rva, raw, size, flags) in [
        (0x178, 0x1000, 0x200, 0x400, 0x60000020),
        (0x1a0, 0x2000, 0x600, bytes.len() - 0x600, 0x40000040),
    ] {
        BinaryWriter::u32_le(rva, &mut bytes[at + 12..]);
        BinaryWriter::u32_le(size as u32, &mut bytes[at + 16..]);
        BinaryWriter::u32_le(raw, &mut bytes[at + 20..]);
        BinaryWriter::u32_le(flags, &mut bytes[at + 36..]);
    }
    bytes[0x600..0x600 + MARKERS.len()].copy_from_slice(MARKERS);
    bytes[0x680..0x680 + password.len()].copy_from_slice(password);
    bytes[0x780..0x784].copy_from_slice(b"bin\0");
    bytes[0x200] = 0x68;
    BinaryWriter::u32_le(0x402080, &mut bytes[0x201..]);
    bytes[0x205] = 0xe8;
    BinaryWriter::u32_le(0x401100 - 0x40100a, &mut bytes[0x206..]);
    bytes[0x20a] = 0x68;
    BinaryWriter::u32_le(0x402180, &mut bytes[0x20b..]);
    bytes[0x20f] = 0xe8;
    BinaryWriter::u32_le(0x401300 - 0x401014, &mut bytes[0x210..]);
    bytes[0x300..0x305].copy_from_slice(&[0x55, 0x89, 0xe5, 0x5d, 0xe9]);
    BinaryWriter::u32_le(0x401200 - 0x401109, &mut bytes[0x305..]);
    let setter = [
        0x55, 0x89, 0xe5, 0x56, 0x8b, 0x75, 8, 0x85, 0xf6, 0x75, 11, 0x89, 0x35, 0, 0x30, 0x40, 0,
        0x31, 0xc0, 0x5e, 0x5d, 0xc3, 0x56, 0xc7, 5, 0, 0x30, 0x40, 0, 1, 0, 0, 0, 0xe8, 0, 0, 0,
        0, 0x83, 0xc4, 4, 0x83, 0xf8, 63, 0x76, 3, 0x6a, 63,
    ];
    bytes[0x400..0x400 + setter.len()].copy_from_slice(&setter);
    bytes
}

#[test]
fn identifies_renamed_executable_and_recovers_only_decoded_setter_calls() {
    let dir = temp();
    let cancel = AtomicBool::new(false);
    fs::write(dir.0.join("scripts.bin"), MARKERS).unwrap();
    assert!(identify(&dir.0, &cancel).unwrap().is_none());
    let host = dir.0.join("renamed.exe");
    fs::write(&host, executable(b"synthetic-password")).unwrap();
    let game = identify(&dir.0, &cancel).unwrap().unwrap();
    assert_eq!(game.engine, Engine::Pix);
    assert_eq!(
        game.resource_options().keys["pix_password"].bytes(),
        b"synthetic-password"
    );
    assert!(!format!("{game:?}").contains("synthetic-password"));
    let mut broken = executable(b"synthetic-password");
    broken[0x20f] = 0x90; // The extension has no following call.
    fs::write(&host, broken).unwrap();
    assert!(matches!(
        identify(&dir.0, &cancel),
        Err(Error::UnknownScheme(_))
    ));
    let mut data_only = executable(b"synthetic-password");
    BinaryWriter::u32_le(0x40000040, &mut data_only[0x19c..]);
    fs::write(&host, data_only).unwrap();
    assert!(matches!(
        identify(&dir.0, &cancel),
        Err(Error::UnknownScheme(_))
    ));
}

#[test]
fn rejects_missing_conflicting_or_foreign_evidence_and_honors_cancellation() {
    let dir = temp();
    let cancel = AtomicBool::new(false);
    let host = dir.0.join("a.exe");
    let mut unknown = executable(b"test");
    unknown[0x600] = 0;
    fs::write(&host, unknown).unwrap();
    assert!(identify(&dir.0, &cancel).unwrap().is_none());
    fs::write(&host, executable(b"one")).unwrap();
    fs::write(dir.0.join("b.exe"), executable(b"two")).unwrap();
    assert!(matches!(
        identify(&dir.0, &cancel),
        Err(Error::UnknownScheme(_))
    ));
    fs::remove_file(dir.0.join("b.exe")).unwrap();
    let mut conflict = executable(b"one");
    let markers = b"NNNCommonGameByTinyan\0NNNUtilLib :\0NNNLib :\0";
    conflict[0x800..0x800 + markers.len()].copy_from_slice(markers);
    fs::write(&host, conflict).unwrap();
    assert!(matches!(
        identify(&dir.0, &cancel),
        Err(Error::Unsupported(_))
    ));
    cancel.store(true, Ordering::Relaxed);
    assert!(matches!(identify(&dir.0, &cancel), Err(Error::Cancelled)));
}

#[test]
fn native_setter_field_length_is_applied_without_a_global_key_limit() {
    let dir = temp();
    fs::write(dir.0.join("host.exe"), executable(&[b'x'; 100])).unwrap();
    let game = identify(&dir.0, &AtomicBool::new(false)).unwrap().unwrap();
    assert_eq!(
        game.resource_options().keys["pix_password"].bytes(),
        [b'x'; 63]
    );
}

#[test]
fn v8_host_routes_utf8_scenarios_and_embedded_dictionary_data() {
    let dir = temp();
    let mut bytes = executable(b"fixture-password");
    bytes[0x800..0x809].copy_from_slice(b"DXBDXARC\0");
    fs::write(dir.0.join("host.exe"), bytes).unwrap();
    let game = identify(&dir.0, &AtomicBool::new(false)).unwrap().unwrap();
    assert_eq!(
        game.resource_route("scripts/start.txt", ResourceOrigin::File, &[]),
        ResourceRoute::Script("text/pix-utf8")
    );
    assert_eq!(
        game.resource_route(
            "system/autovoice/dic/char.bin",
            ResourceOrigin::Entry(ResourceKind::Unknown),
            &[]
        ),
        ResourceRoute::Other(ResourceKind::Data)
    );
    assert!(matches!(
        game.resource_route("data.bin", ResourceOrigin::File, &[]),
        ResourceRoute::Archive(_)
    ));
}

#[test]
fn routes_names_without_payload_reads_and_never_matches_foreign_formats() {
    let game = Identification {
        root: Default::default(),
        engine: Engine::Pix,
        evidence: "Fixture".into(),
        files: Default::default(),
        options: Default::default(),
        middleware: Vec::new(),
        compose_pimg: Default::default(),
    };
    assert!(
        matches!(game.resource_route("scripts.BIN", ResourceOrigin::File, b"OggS"), ResourceRoute::Archive(r) if r.tag == "bin/pix")
    );
    assert_eq!(game.resource_header_len_for("missing.bin"), 0);
    assert!(matches!(
        game.route_path(std::path::Path::new("missing.bin"))
            .unwrap(),
        ResourceRoute::Archive(_)
    ));
    for (name, tag) in [("scene.TXT", "text/pix"), ("pix.XML", "xml/pix")] {
        assert_eq!(
            game.resource_route(name, ResourceOrigin::Entry(ResourceKind::Unknown), b"OggS"),
            ResourceRoute::Script(tag)
        );
    }
    assert!(matches!(
        game.resource_route("voice.ogg", ResourceOrigin::File, &[]),
        ResourceRoute::Media { .. }
    ));
    assert_eq!(
        game.resource_route("bg.jpg", ResourceOrigin::File, &[]),
        ResourceRoute::Image("image/standard")
    );
    assert_eq!(
        game.resource_route("unknown.mgr", ResourceOrigin::File, b"OggS"),
        ResourceRoute::Other(ResourceKind::Unknown)
    );
    assert!(matches!(
        game.resource_route("unnamed", ResourceOrigin::File, b"OggS"),
        ResourceRoute::Media { .. }
    ));
}

#[test]
#[ignore = "Requires a legally obtained PIX game; set VNLENS_PIX_GAME and run cargo test -p vnlens-engine pix -- --ignored"]
fn local_pix_identification() {
    let dir = PathBuf::from(std::env::var_os("VNLENS_PIX_GAME").unwrap());
    let game = identify(&dir, &AtomicBool::new(false)).unwrap().unwrap();
    assert_eq!(game.engine, Engine::Pix);
    assert!(game.resource_options().keys.contains_key("pix_password"));
}
