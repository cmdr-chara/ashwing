use phoenix_elf_scanner::{locate_ops_submit_macos, macho::MachOImage};

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| {
        "/Users/devin/discord-phoenix/Discord Development.app/Contents/MacOS/Discord Development".into()
    });
    let data = std::fs::read(&path).expect("read binary");
    let image = MachOImage::parse(&data).expect("parse macho");
    match locate_ops_submit_macos(&image) {
        Some(seam) => println!(
            "glue={:x} poll={:x} vtable={:x} future_size={:x}",
            seam.glue_vaddr, seam.poll_vaddr, seam.vtable_vaddr, seam.future_size
        ),
        None => println!("seam not found"),
    }
}
