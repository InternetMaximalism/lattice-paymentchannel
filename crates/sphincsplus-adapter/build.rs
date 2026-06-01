use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let ref_dir = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join("third_party")
        .join("sphincsplus")
        .join("ref");

    let sources = [
        "address.c",
        "fors.c",
        "hash_poseidon.c",
        "merkle.c",
        "poseidon_goldilocks.c",
        "randombytes.c",
        "sign.c",
        "thash_poseidon_simple.c",
        "utils.c",
        "utilsx1.c",
        "wots.c",
        "wotsx1.c",
    ];

    let mut build = cc::Build::new();
    build
        .include(&ref_dir)
        .define("PARAMS", Some("sphincs-poseidon-128s"))
        .opt_level(2)
        .flag_if_supported("-std=c99");

    for source in sources {
        build.file(ref_dir.join(source));
    }

    for entry in std::fs::read_dir(&ref_dir).expect("read ref dir") {
        let entry = entry.expect("dir entry");
        println!("cargo:rerun-if-changed={}", entry.path().display());
    }
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root")
            .join(".gitmodules")
            .display()
    );

    build.compile("sphincsplus_poseidon");
}
