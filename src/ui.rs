use anyhow::{bail, Result};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn read_line_default(prompt: &str, default: &str) -> Result<String> {
    if default.is_empty() {
        eprint!("{prompt}: ");
    } else {
        eprint!("{prompt} [{default}]: ");
    }
    io::stderr().flush()?;
    let mut line = String::new();
    let n = io::stdin().lock().read_line(&mut line)?;
    if n == 0 {
        return Ok(default.to_string());
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Ok(default.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

pub fn ask_yn(prompt: &str, default_yes: bool) -> Result<bool> {
    let hint = if default_yes { "Y/n" } else { "y/N" };
    eprint!("{prompt} [{hint}] ");
    io::stderr().flush()?;
    let mut line = String::new();
    let n = io::stdin().lock().read_line(&mut line)?;
    if n == 0 {
        return Ok(default_yes);
    }
    let t = line.trim().to_ascii_lowercase();
    if t.is_empty() {
        Ok(default_yes)
    } else {
        Ok(matches!(t.as_str(), "y" | "yes"))
    }
}

pub fn read_secret(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    #[cfg(unix)]
    let _ = Command::new("stty").arg("-echo").status();
    let mut line = String::new();
    let res = io::stdin().lock().read_line(&mut line);
    #[cfg(unix)]
    let _ = Command::new("stty").arg("echo").status();
    eprintln!();
    res?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

pub fn list_cwd_files(exts: &[&str], exclude_frida_out: bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(".") {
        for ent in rd.filter_map(|e| e.ok()) {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let name = p
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            if exclude_frida_out
                && (name.contains("-frida-listen.") || name.contains("-frida-script."))
            {
                continue;
            }
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if exts.contains(&ext.as_str()) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

pub fn select_apk_interactive() -> Result<PathBuf> {
    let list = list_cwd_files(&["apk", "xapk", "apks", "apkm", "aab"], true);
    if list.is_empty() {
        bail!("No .apk / .xapk / .apks / .apkm / .aab files found in current directory");
    }
    eprintln!("\nAPKs / bundles in current directory:");
    for (i, p) in list.iter().enumerate() {
        eprintln!("  {:2}) {}", i + 1, p.file_name().unwrap().to_string_lossy());
    }
    eprintln!("   0) enter a path manually");
    loop {
        let sel = read_line_default(&format!("Select APK [1-{}]", list.len()), "1")?;
        if sel == "0" {
            let manual = read_line_default("Path to APK", "")?;
            let p = expand_tilde(&manual);
            if p.is_file() {
                return Ok(std::fs::canonicalize(p)?);
            }
            eprintln!("[!] File not found: {}", manual);
            continue;
        }
        if let Ok(idx) = sel.parse::<usize>() {
            if idx >= 1 && idx <= list.len() {
                return Ok(std::fs::canonicalize(&list[idx - 1])?);
            }
        }
        eprintln!("[!] Invalid selection: {sel}");
    }
}

pub fn expand_tilde(s: &str) -> PathBuf {
    if let Some(rest) = s.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(s)
}

pub fn abs_existing(p: &Path) -> Result<PathBuf> {
    let ep = expand_tilde(&p.to_string_lossy());
    if !ep.is_file() {
        bail!("File not found: {}", ep.display());
    }
    Ok(std::fs::canonicalize(ep)?)
}
