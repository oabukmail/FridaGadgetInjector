use crate::config::SUPPORTED_ABIS;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

#[derive(Debug, Clone)]
pub struct BundleInfo {
    pub base_rel: String,
    pub splits_rel: Vec<String>,
    pub abis: Vec<String>,
    /// abi -> "base" or split relative path
    pub abi_owners: BTreeMap<String, String>,
}

pub fn detect_abis(path: &Path) -> Vec<String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut found = BTreeSet::new();

    let scan_zip = |mut z: ZipArchive<Box<dyn ReadSeek>>, prefix: &str, out: &mut BTreeSet<String>| {
        for i in 0..z.len() {
            if let Ok(entry) = z.by_index(i) {
                let name = entry.name();
                if let Some(rest) = name.strip_prefix(prefix) {
                    let mut parts = rest.split('/');
                    if let Some(abi) = parts.next() {
                        if parts.next().is_some() && SUPPORTED_ABIS.contains(&abi) {
                            out.insert(abi.to_string());
                        }
                    }
                }
            }
        }
    };

    if let Ok(file) = File::open(path) {
        if ext == "aab" {
            if let Ok(z) = ZipArchive::new(Box::new(file) as Box<dyn ReadSeek>) {
                scan_zip(z, "base/lib/", &mut found);
            }
        } else if matches!(ext.as_str(), "xapk" | "apks" | "apkm" | "zip") {
            if let Ok(mut z) = ZipArchive::new(file) {
                for i in 0..z.len() {
                    if let Ok(mut entry) = z.by_index(i) {
                        if entry.name().to_ascii_lowercase().ends_with(".apk") {
                            let mut bytes = Vec::new();
                            if entry.read_to_end(&mut bytes).is_ok() {
                                if let Ok(zs) =
                                    ZipArchive::new(Box::new(Cursor::new(bytes)) as Box<dyn ReadSeek>)
                                {
                                    scan_zip(zs, "lib/", &mut found);
                                }
                            }
                        }
                    }
                }
            }
        } else if let Ok(z) = ZipArchive::new(Box::new(file) as Box<dyn ReadSeek>) {
            scan_zip(z, "lib/", &mut found);
        }
    }

    SUPPORTED_ABIS
        .iter()
        .filter(|&&a| found.contains(a))
        .map(|s| s.to_string())
        .collect()
}

trait ReadSeek: Read + std::io::Seek {}
impl<T: Read + std::io::Seek> ReadSeek for T {}

pub fn extract_zip(zip_path: &Path, out_dir: &Path) -> Result<()> {
    fs::create_dir_all(out_dir)?;
    let f = File::open(zip_path)?;
    let mut z = ZipArchive::new(f)?;
    for i in 0..z.len() {
        let mut entry = z.by_index(i)?;
        let Some(rel) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
            continue;
        };
        let out_path = out_dir.join(rel);
        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = File::create(&out_path)?;
            std::io::copy(&mut entry, &mut out)?;
        }
    }
    Ok(())
}

pub fn inspect_bundle_dir(bundle_dir: &Path) -> Result<BundleInfo> {
    let mut apks: Vec<(String, u64)> = Vec::new();
    for entry in WalkDir::new(bundle_dir).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            let p = entry.path();
            if p.extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("apk"))
                .unwrap_or(false)
            {
                let rel = p
                    .strip_prefix(bundle_dir)?
                    .to_string_lossy()
                    .replace('\\', "/");
                let sz = entry.metadata()?.len();
                apks.push((rel, sz));
            }
        }
    }
    if apks.is_empty() {
        bail!("No .apk files found inside bundle {}", bundle_dir.display());
    }
    apks.sort_by(|a, b| a.0.cmp(&b.0));

    let base_rel = apks
        .iter()
        .find(|(r, _)| {
            let low = r.to_ascii_lowercase();
            low == "base.apk" || low.ends_with("/base.apk")
        })
        .or_else(|| {
            let cand: Vec<_> = apks
                .iter()
                .filter(|(r, _)| !r.to_ascii_lowercase().contains(".config."))
                .collect();
            if cand.len() == 1 {
                Some(cand[0])
            } else {
                cand.into_iter().max_by_key(|(_, sz)| *sz)
            }
        })
        .or_else(|| apks.iter().max_by_key(|(_, sz)| *sz))
        .unwrap()
        .0
        .clone();

    let splits_rel: Vec<String> = apks
        .iter()
        .filter(|(r, _)| r != &base_rel)
        .map(|(r, _)| r.clone())
        .collect();

    let mut abi_owners = BTreeMap::new();
    let mut abis_found = BTreeSet::new();
    for rel in std::iter::once(&base_rel).chain(splits_rel.iter()) {
        let owner = if rel == &base_rel {
            "base".to_string()
        } else {
            rel.clone()
        };
        if let Ok(f) = File::open(bundle_dir.join(rel)) {
            if let Ok(mut z) = ZipArchive::new(f) {
                for i in 0..z.len() {
                    if let Ok(entry) = z.by_index(i) {
                        let parts: Vec<&str> = entry.name().split('/').collect();
                        if parts.len() >= 3 && parts[0] == "lib" && SUPPORTED_ABIS.contains(&parts[1])
                        {
                            abis_found.insert(parts[1].to_string());
                            abi_owners.entry(parts[1].to_string()).or_insert_with(|| owner.clone());
                        }
                    }
                }
            }
        }
    }

    let abis = SUPPORTED_ABIS
        .iter()
        .filter(|&&a| abis_found.contains(a))
        .map(|s| s.to_string())
        .collect();

    Ok(BundleInfo {
        base_rel,
        splits_rel,
        abis,
        abi_owners,
    })
}

pub fn list_zip_entries(zip_path: &Path) -> Result<Vec<String>> {
    let f = File::open(zip_path)?;
    let mut z = ZipArchive::new(f)?;
    let mut out = Vec::with_capacity(z.len());
    for i in 0..z.len() {
        out.push(z.by_index(i)?.name().to_string());
    }
    Ok(out)
}

pub fn read_zip_entry(zip_path: &Path, entry_name: &str) -> Result<Vec<u8>> {
    let f = File::open(zip_path)?;
    let mut z = ZipArchive::new(f)?;
    let mut entry = z
        .by_name(entry_name)
        .with_context(|| format!("entry {entry_name} not found in {}", zip_path.display()))?;
    let mut buf = Vec::new();
    entry.read_to_end(&mut buf)?;
    Ok(buf)
}

pub fn zip_entry_compression(zip_path: &Path, entry_name: &str) -> Result<(String, u64, u64)> {
    let f = File::open(zip_path)?;
    let mut z = ZipArchive::new(f)?;
    let entry = z.by_name(entry_name)?;
    let method = match entry.compression() {
        CompressionMethod::Stored => "stored",
        _ => "deflated",
    };
    Ok((method.into(), entry.size(), entry.compressed_size()))
}

pub fn patch_apk_zip(
    in_apk: &Path,
    out_apk: &Path,
    compress_mode: &str,
    lib_base: &str,
    remove_paths: &HashSet<String>,
    add_or_replace: &HashMap<String, PathBuf>,
) -> Result<()> {
    let compress_for = |arc_name: &str, orig: CompressionMethod| -> CompressionMethod {
        if !arc_name.starts_with("lib/") || !arc_name.ends_with(".so") {
            return orig;
        }
        match compress_mode {
            "all" => CompressionMethod::Deflated,
            "gadget" => {
                if arc_name.rsplit('/').next() == Some(&format!("{lib_base}.so")) {
                    CompressionMethod::Deflated
                } else {
                    CompressionMethod::Stored
                }
            }
            _ => CompressionMethod::Stored,
        }
    };

    let tmp = out_apk.with_extension("apk.tmp");
    let fin = File::open(in_apk)?;
    let mut zin = ZipArchive::new(fin)?;
    let fout = File::create(&tmp)?;
    let mut zout = ZipWriter::new(fout);
    let mut written = HashSet::new();

    for i in 0..zin.len() {
        let mut entry = zin.by_index(i)?;
        let name = entry.name().to_string();
        let upper = name.to_ascii_uppercase();
        // Drop stale v1 signature entries so apksigner re-signs cleanly.
        if upper.starts_with("META-INF/")
            && (upper.ends_with(".SF")
                || upper.ends_with(".RSA")
                || upper.ends_with(".DSA")
                || upper.ends_with(".EC")
                || upper == "META-INF/MANIFEST.MF")
        {
            continue;
        }
        if remove_paths.contains(&name) && !add_or_replace.contains_key(&name) {
            continue;
        }
        let method = compress_for(&name, entry.compression());
        let opts = SimpleFileOptions::default().compression_method(method);
        if entry.is_dir() {
            zout.add_directory(&name, opts)?;
        } else {
            zout.start_file(&name, opts)?;
            if let Some(src) = add_or_replace.get(&name) {
                let data = fs::read(src)?;
                zout.write_all(&data)?;
            } else {
                std::io::copy(&mut entry, &mut zout)?;
            }
        }
        written.insert(name);
    }

    let mut keys: Vec<&String> = add_or_replace.keys().collect();
    keys.sort();
    for name in keys {
        if written.contains(name) {
            continue;
        }
        let src = &add_or_replace[name];
        let method = compress_for(name, CompressionMethod::Stored);
        let opts = SimpleFileOptions::default().compression_method(method);
        zout.start_file(name, opts)?;
        zout.write_all(&fs::read(src)?)?;
    }

    zout.finish()?;
    fs::rename(&tmp, out_apk)?;
    Ok(())
}

pub fn pack_dir_to_zip(dir: &Path, out_zip: &Path, stored: bool) -> Result<()> {
    let f = File::create(out_zip)?;
    let mut z = ZipWriter::new(f);
    let method = if stored {
        CompressionMethod::Stored
    } else {
        CompressionMethod::Deflated
    };
    let opts = SimpleFileOptions::default().compression_method(method);
    let mut files: Vec<PathBuf> = WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect();
    files.sort();
    for p in files {
        let rel = p.strip_prefix(dir)?.to_string_lossy().replace('\\', "/");
        z.start_file(rel, opts)?;
        let mut src = File::open(&p)?;
        std::io::copy(&mut src, &mut z)?;
    }
    z.finish()?;
    Ok(())
}

pub fn pack_apks_list(apks: &[PathBuf], out_zip: &Path) -> Result<()> {
    let f = File::create(out_zip)?;
    let mut z = ZipWriter::new(f);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for p in apks {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        z.start_file(name, opts)?;
        let mut src = File::open(p)?;
        std::io::copy(&mut src, &mut z)?;
    }
    z.finish()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn inspects_split_abis_and_rewrites_zip() {
        let td = tempdir().unwrap();
        let bdir = td.path().join("bundle");
        fs::create_dir_all(&bdir).unwrap();
        let base = bdir.join("base.apk");
        let split = bdir.join("split_config.arm64_v8a.apk");
        {
            let mut z = ZipWriter::new(File::create(&base).unwrap());
            z.start_file("AndroidManifest.xml", SimpleFileOptions::default()).unwrap();
            z.write_all(b"m").unwrap();
            z.finish().unwrap();
        }
        {
            let mut z = ZipWriter::new(File::create(&split).unwrap());
            z.start_file("lib/arm64-v8a/libflutter.so", SimpleFileOptions::default()).unwrap();
            z.write_all(b"F").unwrap();
            z.finish().unwrap();
        }
        let info = inspect_bundle_dir(&bdir).unwrap();
        assert_eq!(info.base_rel, "base.apk");
        assert_eq!(info.abis, vec!["arm64-v8a"]);
        assert_eq!(info.abi_owners.get("arm64-v8a").map(|s| s.as_str()), Some("split_config.arm64_v8a.apk"));

        let gadget = td.path().join("g.so");
        fs::write(&gadget, vec![b'G'; 512]).unwrap();
        let out_split = td.path().join("out.apk");
        let mut add = HashMap::new();
        add.insert("lib/arm64-v8a/libcore-runtime.so".into(), gadget);
        patch_apk_zip(&split, &out_split, "gadget", "libcore-runtime", &HashSet::new(), &add).unwrap();
        assert_eq!(zip_entry_compression(&out_split, "lib/arm64-v8a/libcore-runtime.so").unwrap().0, "deflated");
        assert_eq!(zip_entry_compression(&out_split, "lib/arm64-v8a/libflutter.so").unwrap().0, "stored");
    }
}
