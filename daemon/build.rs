fn main() {
    println!("cargo:rerun-if-env-changed=HANZO_HA_LIB_DIR");
    if std::env::var_os("CARGO_FEATURE_EMBEDDED_HA").is_some() {
        let dir = std::env::var("HANZO_HA_LIB_DIR")
            .unwrap_or_else(|_| "/home/z/work/hanzoai/kine/dist".to_string());
        println!("cargo:rustc-link-search=native={dir}");
    }
}
