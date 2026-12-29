fn main() {
    println!("cargo:rerun-if-changed=assets");
    let mut res = winresource::WindowsResource::new();
    // The numbers are tray::State.
    res.set_icon_with_id("assets/orcawire.ico", "1").set_icon_with_id("assets/orcawire-waiting.ico", "2")
        .set_icon_with_id("assets/orcawire-block.ico", "3").set_icon_with_id("assets/orcawire-stopped.ico", "4")
        .set_icon_with_id("assets/orcawire-off.ico", "5")
        .set("FileDescription", "OrcaWire").set("ProductName", "OrcaWire").set("CompanyName", "Med Amine Belbachir").set("LegalCopyright", "Copyright 2026 Med Amine Belbachir. PolyForm Noncommercial License 1.0.0");
    res.compile().expect("embed the icons");
}
