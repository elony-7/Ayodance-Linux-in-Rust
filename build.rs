use std::path::PathBuf;

fn main() {
    let target = std::env::var("TARGET").unwrap_or_default();
    if target.contains("windows") {
        let def = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("src")
            .join("TaskKeyHookWD.def");
        println!("cargo:rustc-link-arg={}", def.display());
    }
    println!("cargo:rerun-if-changed=src/TaskKeyHookWD.def");
}
