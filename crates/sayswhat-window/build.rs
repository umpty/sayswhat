//! Puts the built page into the program.

use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::{env, fs};

fn collect(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, found);
        } else {
            found.push(path);
        }
    }
}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/dist");
    println!("cargo::rerun-if-changed={}", root.display());
    let mut files = Vec::new();
    collect(&root, &mut files);
    files.sort();
    assert!(
        files.iter().any(|file| file.ends_with("index.html")),
        "the page is not built. Run `make page` first"
    );
    let mut code = String::from("&[\n");
    for file in files
        .iter()
        .filter(|file| file.extension().is_none_or(|end| end != "map"))
    {
        let name = file.strip_prefix(&root).expect("a file of the page");
        let name = name.to_string_lossy().replace('\\', "/");
        let file = file.canonicalize().expect("a file of the page");
        let file = file.to_str().expect("a path that is text");
        _ = writeln!(code, "    ({name:?}, include_bytes!({file:?})),");
    }
    code.push(']');
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets it"));
    fs::write(out.join("page.rs"), code).expect("a place to write");
    #[cfg(windows)]
    winresource::WindowsResource::new()
        .set_icon("../../packaging/icon.ico")
        .compile()
        .expect("the icon of the program");
}
