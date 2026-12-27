//! 把 `web/dist` 里的文件列成一张表，供 `src/web.rs` 收进程序。

use std::path::{Path, PathBuf};

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for f in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = f.path();
        if p.is_dir() { walk(&p, out) } else { out.push(p) }
    }
}

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../web/dist");
    println!("cargo::rerun-if-changed={}", root.display());
    let mut files = vec![];
    walk(&root, &mut files);
    files.sort();
    let mut out = String::from("&[\n");
    for f in files {
        let name = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        let path = f.canonicalize().unwrap();
        out += &format!("({:?}, include_bytes!({:?}) as &[u8]),\n", format!("/{name}"), path.to_string_lossy());
    }
    out += "]";
    std::fs::write(PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("web.rs"), out).unwrap();
}
