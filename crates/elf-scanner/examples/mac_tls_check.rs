fn main() {
    let path = std::env::args().nth(1).expect("usage: mac_tls_check <mach-o>");
    let data = std::fs::read(path).unwrap();
    let image = phoenix_elf_scanner::macho::MachOImage::parse(&data).unwrap();
    let t = std::time::Instant::now();
    match phoenix_elf_scanner::locate_rustls_plaintext_outgoing_macos(&image) {
        Some(seam) => println!(
            "outgoing write={:#x} vectored={:#x}",
            seam.write_vaddr, seam.vectored_vaddr
        ),
        None => println!("outgoing MISS"),
    }
    println!("outgoing scan {:?}", t.elapsed());
    let t = std::time::Instant::now();
    match phoenix_elf_scanner::locate_rustls_plaintext_incoming_macos(&image) {
        Some(va) => println!("incoming reader={:#x}", va),
        None => println!("incoming MISS"),
    }
    println!("incoming scan {:?}", t.elapsed());
}
