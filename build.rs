fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "linux") {
        // Place libatomic after Unicorn's static archive so --as-needed keeps it.
        println!("cargo:rustc-link-arg=-latomic");
    }
}
