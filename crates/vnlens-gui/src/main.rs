//! Native desktop entry point.
#![deny(unsafe_code)]
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod archive;
mod browser;
mod icons;
mod model;
mod playback;
mod preferences;
mod resource;
mod titlebar;
mod video;
mod workspace;

use gpui::{App, AppContext, Bounds, WindowBounds, WindowOptions, px, size};

fn main() {
    vnlens_io::log::init(0);
    vnlens_engine::init();
    vnlens_archive::init();
    vnlens_image::init();
    vnlens_audio::init();
    vnlens_script::init();
    vnlens_video::init();
    vnlens_model::init();
    let preferences = preferences::Preferences::load();

    gpui_platform::application()
        .with_assets(icons::Assets)
        .run(move |cx: &mut App| {
            workspace::bind_keys(cx);
            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();
            let bounds = Bounds::centered(None, size(px(1280.), px(800.)), cx);
            let open = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(960.), px(600.))),
                    titlebar: Some(titlebar::options()),
                    ..Default::default()
                },
                |window, cx| cx.new(|cx| workspace::Workspace::new(window, cx, preferences)),
            );
            cx.spawn(async move |cx| {
                if let Err(error) = open.await {
                    tracing::error!(%error, "Cannot create the application window");
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
            cx.activate(true);
        });
}
