fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=vendor/libinjection/src/libinjection.h");
    println!("cargo:rerun-if-changed=vendor/libinjection/src/libinjection_error.h");
    println!("cargo:rerun-if-changed=vendor/libinjection/src/libinjection_sqli.h");
    println!("cargo:rerun-if-changed=vendor/libinjection/src/libinjection_sqli.c");
    println!("cargo:rerun-if-changed=vendor/libinjection/src/libinjection_sqli_data.h");
    println!("cargo:rerun-if-changed=vendor/libinjection/shim.c");
    cc::Build::new()
        .file("vendor/libinjection/src/libinjection_sqli.c")
        .file("vendor/libinjection/shim.c")
        .include("vendor/libinjection/src")
        .warnings(false)
        .compile("waf_libinjection_sqli");
    println!("cargo:rerun-if-changed=proto/runtime.proto");
    let mut config = prost_build::Config::new();
    config.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
    tonic_prost_build::configure().compile_with_config(
        config,
        &[std::path::PathBuf::from("proto/runtime.proto")],
        &[
            std::path::PathBuf::from("proto"),
            protoc_bin_vendored::include_path()?,
        ],
    )?;
    Ok(())
}
