//! PIX GAME STUDIO: WinMain's product title and pix.xml configuration path.
//! Archive parameters are recovered from the decoded SetDXArchiveKey call,
//! immediately followed by SetDXArchiveExtension("bin"). No payload probing.
mod key;
mod route;

use crate::{
    Engine,
    detect::{Detector, has, unscoped},
};
use vnlens_core::Result;
use vnlens_io::pe::PeImage;

fn pe(image: &PeImage<'_>) -> Result<bool> {
    Ok(has(image, b"PIX GAME STUDIO")?
        && has(image, b"pix.xml")?
        && has(image, b"pix\\messagewindow\\jp\\messagewindow.xml")?)
}

vnlens_core::inventory::submit! {
    Detector {
        engine: Engine::Pix,
        supersedes: None,
        subdirs: &[],
        pe,
        layout: |_| false,
        file: crate::detect::no_container,
        resolve: key::resolve,
        scope: unscoped,
        route: route::ROUTER,
    }
}

#[cfg(test)]
#[path = "../../tests/pix/mod.rs"]
mod tests;
