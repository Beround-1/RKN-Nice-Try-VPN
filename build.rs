fn main() {
    println!("cargo:rerun-if-changed=aether.rc");
    println!("cargo:rerun-if-changed=installer/aether.ico");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let _ = embed_resource::compile("aether.rc", embed_resource::NONE).manifest_required();
    }
}
