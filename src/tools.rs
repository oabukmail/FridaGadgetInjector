use anyhow::{bail, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct Tools {
    pub java: PathBuf,
    pub keytool: PathBuf,
    pub zipalign: PathBuf,
    pub apksigner: PathBuf,
    pub zipalign_has_p: bool,
    pub patchelf: Option<PathBuf>,
    pub node: Option<PathBuf>,
    pub adb: Option<PathBuf>,
    #[allow(dead_code)]
    pub frida: Option<PathBuf>,
    pub xz: Option<PathBuf>,
}

pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "bat", "cmd"] {
                let c = dir.join(format!("{name}.{ext}"));
                if c.is_file() {
                    return Some(c);
                }
            }
        }
    }
    None
}

pub fn find_build_tool(name: &str) -> Option<PathBuf> {
    if let Some(p) = find_in_path(name) {
        return Some(p);
    }
    let mut roots = Vec::new();
    for env in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(v) = std::env::var_os(env) {
            roots.push(PathBuf::from(v));
        }
    }
    if let Some(home) = dirs::home_dir() {
        roots.push(home.join("Android").join("Sdk"));
        roots.push(home.join("Library").join("Android").join("sdk"));
    }
    roots.push(PathBuf::from("/opt/android-sdk"));
    roots.push(PathBuf::from("/usr/lib/android-sdk"));

    let mut matches = Vec::new();
    for root in roots {
        let bt = root.join("build-tools");
        if let Ok(rd) = std::fs::read_dir(&bt) {
            for ent in rd.filter_map(|e| e.ok()) {
                let p = ent.path().join(name);
                if p.is_file() {
                    matches.push(p);
                }
                #[cfg(windows)]
                {
                    let pbat = ent.path().join(format!("{name}.bat"));
                    if pbat.is_file() {
                        matches.push(pbat);
                    }
                    let pexe = ent.path().join(format!("{name}.exe"));
                    if pexe.is_file() {
                        matches.push(pexe);
                    }
                }
            }
        }
    }
    matches.sort();
    matches.pop()
}

pub fn detect_zipalign_p_flag(zipalign: &Path) -> bool {
    let Ok(out) = Command::new(zipalign).output() else {
        return false;
    };
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    text.contains("-P <pagesize_kb>")
}

pub fn resolve_bundletool(explicit: Option<&Path>, cache_dir: &Path) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return p.is_file().then(|| p.to_path_buf());
    }
    if let Some(p) = find_in_path("bundletool") {
        return Some(p);
    }
    let cwd = std::env::current_dir().ok()?;
    let mut found = Vec::new();
    for dir in [cwd, cache_dir.to_path_buf()] {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for ent in rd.filter_map(|e| e.ok()) {
                let n = ent.file_name().to_string_lossy().to_ascii_lowercase();
                if n.starts_with("bundletool") && n.ends_with(".jar") && ent.path().is_file() {
                    found.push(ent.path());
                }
            }
        }
    }
    found.sort();
    found.pop()
}

pub fn discover_tools() -> Result<Tools> {
    let java = find_in_path("java").ok_or_else(|| anyhow::anyhow!("java not found in PATH"))?;
    let keytool =
        find_in_path("keytool").ok_or_else(|| anyhow::anyhow!("keytool not found in PATH"))?;
    let zipalign = find_build_tool("zipalign")
        .ok_or_else(|| anyhow::anyhow!("zipalign not found (install Android build-tools)"))?;
    let apksigner = find_build_tool("apksigner")
        .ok_or_else(|| anyhow::anyhow!("apksigner not found (install Android build-tools)"))?;
    let zipalign_has_p = detect_zipalign_p_flag(&zipalign);

    Ok(Tools {
        java,
        keytool,
        zipalign,
        apksigner,
        zipalign_has_p,
        patchelf: find_in_path("patchelf"),
        node: find_in_path("node"),
        adb: find_in_path("adb"),
        frida: find_in_path("frida"),
        xz: find_in_path("xz"),
    })
}

pub fn resolve_page_align(req: &str, has_p: bool) -> u16 {
    match req {
        "16" => {
            if has_p {
                16
            } else {
                eprintln!("[!] zipalign lacks -P 16 (build-tools 35+) - falling back to 4 KB");
                4
            }
        }
        "4" => 4,
        _ => if has_p { 16 } else { 4 },
    }
}

pub fn ensure_disk_ok(_cwd: &Path, _total_input_bytes: u64) -> Result<()> {
    // Non-fatal placeholder: cross-platform free-space probing can be added without libc/nix deps.
    if _total_input_bytes == 0 {
        bail!("Input size check failed");
    }
    Ok(())
}
