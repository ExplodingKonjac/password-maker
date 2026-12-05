use std::path::PathBuf;

use i_slint_backend_testing::{TestingBackend, TestingBackendOptions};
use slint::{ComponentHandle, ModelRc, PhysicalSize, VecModel};

slint::include_modules!();

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let destination = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/password-maker-ui"));
    std::fs::create_dir_all(&destination)?;

    slint::platform::set_platform(Box::new(TestingBackend::new(TestingBackendOptions {
        renderer_name: Some("software".into()),
        ..Default::default()
    })))?;

    for (width, height) in [(1100, 720), (840, 600)] {
        for (name, page, editing) in [
            ("workspace", "workspace", false),
            ("workspace-edit", "workspace", true),
            ("settings", "settings", false),
        ] {
            let window = AppWindow::new()?;
            window.set_page(page.into());
            window.set_status(
                if editing {
                    "Editing entry. Changing the keyword or options changes its password."
                } else {
                    ""
                }
                .into(),
            );
            window.set_keyword("personal-email".into());
            window.set_entry_label("Personal email".into());
            window.set_password_value("7rSFInA0DzYyJ3;}".into());
            window.set_password_revealed(editing);
            if editing {
                window.set_editor_id("1".into());
                window.set_password_length(24);
                window.set_include_symbols(false);
            }
            window.set_entries(ModelRc::new(VecModel::from(vec![
                EntryView {
                    id: "1".into(),
                    label: "Personal email".into(),
                    updated: "2026-10-04 10:00 UTC".into(),
                    length: 24,
                    options_summary: "24 chars · a-z A-Z 0-9".into(),
                },
                EntryView {
                    id: "2".into(),
                    label: "A longer account label for checking layout".into(),
                    updated: "2026-10-04 10:00 UTC".into(),
                    length: 16,
                    options_summary: "16 chars · a-z A-Z 0-9 !@#".into(),
                },
            ])));
            window.show()?;
            window.window().set_size(PhysicalSize::new(width, height));

            let snapshot = window.window().take_snapshot()?;
            let path = destination.join(format!("{name}-{width}x{height}.png"));
            image::save_buffer(
                &path,
                snapshot.as_bytes(),
                snapshot.width(),
                snapshot.height(),
                image::ColorType::Rgba8,
            )?;
            println!("{}", path.display());
            window.hide()?;
        }
    }

    Ok(())
}
