//! Packs the two finished programs. `tools/dist.ps1` builds them first and names their folder in ORCAWIRE_FILES.
use std::{env, fs, io::Write, path::Path};

fn main() {
    println!("cargo:rerun-if-env-changed=ORCAWIRE_FILES");
    let from = env::var("ORCAWIRE_FILES").expect("build this with tools/dist.ps1");
    let out = env::var("OUT_DIR").unwrap();
    for name in ["orcawire.exe", "orcawire-service.exe"] {
        let file = Path::new(&from).join(name);
        println!("cargo:rerun-if-changed={}", file.display());
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        z.write_all(&fs::read(&file).unwrap()).unwrap();
        fs::write(Path::new(&out).join(name), z.finish().unwrap()).unwrap();
    }
    // Libraries are looked for in System32 only, not beside a file in Downloads.
    println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    let mut res = winresource::WindowsResource::new();
    res.set_icon("../app/assets/orcawire.ico").set("FileDescription", "OrcaWire Setup").set("ProductName", "OrcaWire")
        .set("CompanyName", "Med Amine Belbachir").set("LegalCopyright", "Copyright 2026 Med Amine Belbachir. PolyForm Noncommercial License 1.0.0");
    res.compile().expect("embed the icon");
}
