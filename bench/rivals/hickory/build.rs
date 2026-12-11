//! Names the hickory-resolver that Cargo.lock pins, so the report says which version it measured.
fn main() {
    let lock = std::fs::read_to_string("Cargo.lock").expect("Cargo.lock");
    let mut lines = lock.lines();
    while let Some(line) = lines.next() {
        if line == "name = \"hickory-resolver\"" {
            let version = lines.next().expect("a version line");
            let version = version
                .trim_start_matches("version = \"")
                .trim_end_matches('"');
            println!("cargo:rustc-env=HICKORY_VERSION={version}");
            println!("cargo:rerun-if-changed=Cargo.lock");
            return;
        }
    }
    panic!("Cargo.lock names no hickory-resolver");
}
