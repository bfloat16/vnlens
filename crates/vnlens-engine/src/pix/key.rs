//! PIX WinMain sub_4D1E50 calls the DXLib key wrapper then the extension
//! wrapper. The key setter sub_6CBA00 tests its pointer, sets the same enabled
//! flag on both branches and compares strlen against its 63-byte key field.
use crate::context::Context;
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};
use vnlens_core::{ArchiveOptions, Error, Result, Secret};
use vnlens_io::pe::PeImage;

pub(super) fn resolve(
    context: &Context,
    paths: &[PathBuf],
    cancel: &AtomicBool,
) -> Result<ArchiveOptions> {
    let mut password = None;
    let mut text_codepage = None;
    for path in paths {
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        let view = context.files.open(path)?;
        let Some(image) = context.image(&view, cancel)? else {
            continue;
        };
        if !super::pe(&image)? {
            continue;
        }
        // The v8 PIX host's CDefaultSettings constructor enables UTF8 by
        // default; WinMain sub_469730 passes 65001 to SetUseCharCodeFormat.
        // DXBDXARC is the v8 library's native default-key/version evidence.
        let codepage = if crate::detect::has(&image, b"DXBDXARC\0")? {
            65001
        } else {
            932
        };
        if text_codepage.is_some_and(|previous| previous != codepage) {
            return Err(unknown("Conflicting PIX text code pages"));
        }
        text_codepage = Some(codepage);
        for candidate in recover(&image, cancel)? {
            if password.as_ref().is_some_and(|old| old != &candidate) {
                return Err(unknown("Conflicting PIX archive parameters"));
            }
            password = Some(candidate);
        }
    }
    let mut options = ArchiveOptions::default();
    options
        .numbers
        .insert("pix_text_codepage", text_codepage.unwrap_or(932));
    options.keys.insert(
        "pix_password",
        Secret::new(password.ok_or_else(|| unknown("Missing PIX archive parameters"))?),
    );
    Ok(options)
}

fn recover(image: &PeImage<'_>, cancel: &AtomicBool) -> Result<Vec<Vec<u8>>> {
    if image.machine != 0x14c {
        return Err(unknown("Unsupported PIX executable architecture"));
    }
    let mut found = Vec::new();
    for section in image.sections.iter().filter(|s| s.executable) {
        let mut decoder = Decoder::with_ip(
            32,
            image.section_data(section)?,
            image.image_base + u64::from(section.virtual_address),
            DecoderOptions::NONE,
        );
        let mut recent = VecDeque::new();
        while decoder.can_decode() {
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            recent.push_back(decoder.decode());
            if recent.len() > 4 {
                recent.pop_front();
            }
            if recent.len() != 4 {
                continue;
            }
            let (key, call, ext, extension_call) = (&recent[0], &recent[1], &recent[2], &recent[3]);
            if !push_address(key)
                || !direct_call(call)
                || !push_address(ext)
                || !direct_call(extension_call)
                || image.c_string_at_va(u64::from(ext.immediate32())) != Some(b"bin")
                || !key_setter(image, call.near_branch_target())
            {
                continue;
            }
            let bytes = image
                .c_string_at_va(u64::from(key.immediate32()))
                .ok_or_else(|| unknown("Unmapped PIX archive parameter string"))?;
            // The identified native setter copies at most its 63-byte field.
            found.push(bytes[..bytes.len().min(63)].to_vec());
        }
    }
    Ok(found)
}

fn push_address(i: &Instruction) -> bool {
    i.mnemonic() == Mnemonic::Push && i.op0_kind() == OpKind::Immediate32
}
fn direct_call(i: &Instruction) -> bool {
    i.mnemonic() == Mnemonic::Call && i.op0_kind() == OpKind::NearBranch32
}

fn key_setter(image: &PeImage<'_>, target: u64) -> bool {
    let code = |address: u64| {
        address
            .checked_sub(image.image_base)
            .and_then(|rva| u32::try_from(rva).ok())
            .and_then(|rva| image.section_at(rva))
            .is_some_and(|s| s.executable)
    };
    if !code(target) {
        return false;
    }
    let Some(bytes) = image.at_va(target) else {
        return false;
    };
    let wrapper: Vec<_> = Decoder::with_ip(32, bytes, target, DecoderOptions::NONE)
        .into_iter()
        .take(4)
        .collect();
    if wrapper.len() != 4
        || wrapper[0].mnemonic() != Mnemonic::Push
        || wrapper[0].op0_register() != Register::EBP
        || wrapper[1].mnemonic() != Mnemonic::Mov
        || wrapper[1].op0_register() != Register::EBP
        || wrapper[1].op1_register() != Register::ESP
        || wrapper[2].mnemonic() != Mnemonic::Pop
        || wrapper[2].op0_register() != Register::EBP
        || wrapper[3].mnemonic() != Mnemonic::Jmp
        || wrapper[3].op0_kind() != OpKind::NearBranch32
    {
        return false;
    }
    let target = wrapper[3].near_branch_target();
    if !code(target) {
        return false;
    }
    let Some(bytes) = image.at_va(target) else {
        return false;
    };
    let head: Vec<_> = Decoder::with_ip(32, bytes, target, DecoderOptions::NONE)
        .into_iter()
        .take(7)
        .collect();
    if head.len() != 7
        || head[3].mnemonic() != Mnemonic::Mov
        || head[3].op0_register() != Register::ESI
        || head[3].op1_kind() != OpKind::Memory
        || head[3].memory_base() != Register::EBP
        || head[3].memory_displacement64() != 8
        || head[4].mnemonic() != Mnemonic::Test
        || head[4].op0_register() != Register::ESI
        || head[4].op1_register() != Register::ESI
        || head[5].mnemonic() != Mnemonic::Jne
        || head[6].mnemonic() != Mnemonic::Mov
        || head[6].op0_kind() != OpKind::Memory
        || head[6].memory_base() != Register::None
        || head[6].op1_register() != Register::ESI
    {
        return false;
    }
    let enabled = head[6].memory_displacement64();
    let branch = head[5].near_branch_target();
    if !code(branch) {
        return false;
    }
    let Some(bytes) = image.at_va(branch) else {
        return false;
    };
    let body: Vec<_> = Decoder::with_ip(32, bytes, branch, DecoderOptions::NONE)
        .into_iter()
        .take(7)
        .collect();
    body.len() == 7
        && body[0].mnemonic() == Mnemonic::Push
        && body[0].op0_register() == Register::ESI
        && body[1].mnemonic() == Mnemonic::Mov
        && body[1].op0_kind() == OpKind::Memory
        && body[1].memory_displacement64() == enabled
        && body[1].op1_kind() == OpKind::Immediate32
        && body[1].immediate32() == 1
        && direct_call(&body[2])
        && body[4].mnemonic() == Mnemonic::Cmp
        && body[4].op0_register() == Register::EAX
        && body[4].op1_kind() == OpKind::Immediate8to32
        && body[4].immediate8to32() == 63
        && body[5].mnemonic() == Mnemonic::Jbe
}

fn unknown(reason: &str) -> Error {
    Error::UnknownScheme(Some(reason.into()))
}
