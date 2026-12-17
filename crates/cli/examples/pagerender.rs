fn main() {
    let bin = std::env::var("PHX_BIN")
        .unwrap_or_else(|_| "/home/ubuntu/discord-phoenix/bin/discord-phoenix".into());
    let bytes = std::fs::read(bin).unwrap();
    println!(
        "user settings: {:#x?}",
        phoenix_elf_scanner::locate_user_settings_bytes(&bytes).unwrap()
    );
    if let Some(seam) = phoenix_elf_scanner::locate_page_render_bytes(&bytes).unwrap() {
        println!("monolithic: {seam:#x?}");
        println!(
            "gpui: {:#x?}",
            phoenix_elf_scanner::locate_gpui_builders_bytes(&bytes, &seam).unwrap()
        );
    } else {
        println!("monolithic: None");
        let panels = phoenix_elf_scanner::locate_settings_panel_renderers_bytes(&bytes).unwrap();
        println!("split panels: {panels:#x?}");
        if let Some(panels) = panels.as_ref() {
            println!(
                "split gpui: {:#x?}",
                phoenix_elf_scanner::locate_split_gpui_builders_bytes(
                    &bytes,
                    &panels.build_overrides
                )
                .unwrap()
            );
        }
    }
}
