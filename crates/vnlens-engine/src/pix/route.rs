//! PIX .bin containers and native text resources, within this engine only.
use crate::routing::{Route, Router};
use vnlens_core::{ArchiveRoute, ResourceKind, ResourceRoute};

pub(super) const ROUTER: Router = Router {
    archive,
    extension,
    ..Router::NONE
};

fn archive(route: &Route<'_>) -> Option<ArchiveRoute> {
    (route.ext == "bin" && !dictionary_data(route)).then(|| route.archive_with("bin/pix"))
}

fn extension(route: &Route<'_>) -> Option<ResourceRoute> {
    match route.ext {
        "bin" if dictionary_data(route) => Some(ResourceRoute::Other(ResourceKind::Data)),
        "txt" if route.options.numbers.get("pix_text_codepage") == Some(&65001) => {
            Some(ResourceRoute::Script("text/pix-utf8"))
        }
        "txt" => Some(ResourceRoute::Script("text/pix")),
        "xml" => Some(ResourceRoute::Script("xml/pix")),
        _ => None,
    }
}

fn dictionary_data(route: &Route<'_>) -> bool {
    // The PIX automatic-voice component embeds native MeCab dictionaries.
    route.name.contains("/autovoice/dic/") && matches!(route.leaf, "char.bin" | "matrix.bin")
}
