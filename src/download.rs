use crate::config::abi_to_frida_tag;
use anyhow::{bail, Context, Result};
use regex::Regex;
use reqwest::blocking::Client;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use zip::ZipArchive;

fn http_client() -> Result<Client> {
    Ok(Client::builder()
        .timeout(Duration::from_secs(600))
        .user_agent("frida-gadget-injector/2.1.0")
        .build()?)
}

fn sha256_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn verify_sha256(path: &Path, expected: &str, label: &str) -> Result<()> {
    let data = fs::read(path)?;
    let actual = sha256_bytes(&data);
    if !actual.eq_ignore_ascii_case(expected) {
        bail!("SHA-256 mismatch for {label}: expected {expected}, got {actual}");
    }
    println!("[+] SHA-256 verified for {label}: {actual}");
    Ok(())
}

pub fn resolve_apktool(
    pinned: Option<&str>,
    expected_sha: Option<&str>,
    cache_dir: &Path,
    offline: bool,
) -> Result<(PathBuf, String)> {
    let cwd = std::env::current_dir()?;
    let ver_re = Regex::new(r"(?i)^apktool_(\d+)\.(\d+)\.(\d+)\.jar$")?;

    let pick_jar = |dir: &Path, exact: Option<&str>| -> Option<PathBuf> {
        let mut jars = Vec::new();
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.filter_map(|e| e.ok()) {
                let name = ent.file_name().to_string_lossy().into_owned();
                if let Some(ex) = exact {
                    if name == ex && ent.path().is_file() {
                        return Some(ent.path());
                    }
                } else if name.to_ascii_lowercase().starts_with("apktool")
                    && name.to_ascii_lowercase().ends_with(".jar")
                    && ent.path().is_file()
                {
                    jars.push(ent.path());
                }
            }
        }
        jars.sort();
        jars.pop()
    };

    let exact = pinned.map(|v| format!("apktool_{}.jar", v.trim_start_matches('v')));
    if let Some(p) = pick_jar(&cwd, exact.as_deref()) {
        return Ok((p.clone(), format!("local: {}", p.display())));
    }
    if let Some(p) = pick_jar(cache_dir, exact.as_deref()) {
        let dst = cwd.join(p.file_name().unwrap());
        let chosen = if fs::hard_link(&p, &dst).is_ok() || fs::copy(&p, &dst).is_ok() {
            dst
        } else {
            p
        };
        return Ok((chosen.clone(), format!("cache: {}", chosen.display())));
    }
    if offline {
        bail!(
            "--offline set and no matching apktool JAR found in {} or {}",
            cwd.display(),
            cache_dir.display()
        );
    }

    println!("[*] Fetching apktool metadata from Bitbucket ...");
    let client = http_client()?;
    let resp: serde_json::Value = client
        .get("https://api.bitbucket.org/2.0/repositories/iBotPeaches/apktool/downloads?pagelen=100")
        .send()?
        .error_for_status()?
        .json()?;

    let mut best: Option<((u64, u64, u64), String, String, Option<String>)> = None;
    let exact_name = exact.clone();
    if let Some(items) = resp.get("values").and_then(|v| v.as_array()) {
        for item in items {
            let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(cap) = ver_re.captures(name) else {
                continue;
            };
            if let Some(ref ex) = exact_name {
                if name != ex {
                    continue;
                }
            }
            let key = (
                cap[1].parse().unwrap_or(0),
                cap[2].parse().unwrap_or(0),
                cap[3].parse().unwrap_or(0),
            );
            let Some(href) = item
                .pointer("/links/self/href")
                .and_then(|v| v.as_str())
            else {
                continue;
            };
            let api_sha = ["sha256", "hash"].iter().find_map(|k| {
                let s = item.get(*k).and_then(|v| v.as_str())?;
                (s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
                    .then(|| s.to_ascii_lowercase())
            });
            if best.as_ref().map(|b| key > b.0).unwrap_or(true) {
                best = Some((key, name.to_string(), href.to_string(), api_sha));
            }
        }
    }
    let Some((_, name, url, api_sha)) = best else {
        bail!("Could not locate apktool JAR download URL on Bitbucket");
    };

    println!("[*] Downloading {name} ...");
    let dst = cwd.join(&name);
    let bytes = client.get(&url).send()?.error_for_status()?.bytes()?;
    fs::write(&dst, &bytes)?;

    // Verify ZIP/JAR integrity
    if bytes.len() < 2 || &bytes[0..2] != b"PK" || ZipArchive::new(File::open(&dst)?).is_err() {
        let _ = fs::remove_file(&dst);
        bail!("Downloaded apktool file failed JAR/zip integrity check");
    }
    if let Some(pin) = expected_sha {
        if let Err(e) = verify_sha256(&dst, pin, &name) {
            let _ = fs::remove_file(&dst);
            return Err(e);
        }
    } else if let Some(sha) = api_sha {
        verify_sha256(&dst, &sha, &name)?;
    } else {
        eprintln!("[!] Bitbucket API did not supply a SHA-256 for {name} (zip integrity passed)");
    }

    let _ = fs::create_dir_all(cache_dir);
    let _ = fs::copy(&dst, cache_dir.join(&name));
    Ok((dst.clone(), format!("downloaded: {}", dst.display())))
}

pub fn resolve_frida_version_and_digests(
    pinned: Option<&str>,
    cache_dir: &Path,
    offline: bool,
) -> Result<(String, HashMap<String, String>)> {
    let mut digests = HashMap::new();
    let cwd = std::env::current_dir()?;

    if offline {
        if let Some(v) = pinned {
            return Ok((v.trim_start_matches('v').to_string(), digests));
        }
        let re = Regex::new(r"^frida-gadget-([0-9][0-9.]*)-android-.*\.so$")?;
        let mut best: Option<String> = None;
        for dir in [cache_dir.join("gadgets"), cwd] {
            if let Ok(rd) = fs::read_dir(dir) {
                for ent in rd.filter_map(|e| e.ok()) {
                    let n = ent.file_name().to_string_lossy().into_owned();
                    if let Some(c) = re.captures(&n) {
                        let v = c[1].to_string();
                        if best.as_ref().map(|b| v > *b).unwrap_or(true) {
                            best = Some(v);
                        }
                    }
                }
            }
        }
        let v = best.ok_or_else(|| {
            anyhow::anyhow!("--offline set and no cached Frida Gadget found (pass --gadget FILE)")
        })?;
        return Ok((v, digests));
    }

    let client = http_client()?;
    let url = if let Some(v) = pinned {
        format!(
            "https://api.github.com/repos/frida/frida/releases/tags/{}",
            v.trim_start_matches('v')
        )
    } else {
        "https://api.github.com/repos/frida/frida/releases/latest".to_string()
    };

    let mut req = client
        .get(&url)
        .header("Accept", "application/vnd.github+json");
    if let Ok(tok) = std::env::var("GITHUB_TOKEN") {
        if !tok.is_empty() {
            req = req.bearer_auth(tok);
        }
    }

    let asset_re = Regex::new(r"^frida-gadget-[^-]+-android-(arm64|arm|x86_64|x86)\.so\.xz$")?;
    let mut ver = pinned.map(|v| v.trim_start_matches('v').to_string());
    if let Ok(resp) = req.send().and_then(|r| r.error_for_status()) {
        if let Ok(json) = resp.json::<serde_json::Value>() {
            if ver.is_none() {
                ver = json
                    .get("tag_name")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim_start_matches('v').to_string());
            }
            if let Some(assets) = json.get("assets").and_then(|v| v.as_array()) {
                for a in assets {
                    let Some(name) = a.get("name").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let Some(c) = asset_re.captures(name) else {
                        continue;
                    };
                    let abi = match &c[1] {
                        "arm64" => "arm64-v8a",
                        "arm" => "armeabi-v7a",
                        "x86_64" => "x86_64",
                        "x86" => "x86",
                        _ => continue,
                    };
                    if let Some(dig) = a.get("digest").and_then(|v| v.as_str()) {
                        if let Some(hex_s) = dig.strip_prefix("sha256:") {
                            if hex_s.len() == 64 {
                                digests.insert(abi.to_string(), hex_s.to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
        }
    }

    let version = ver.unwrap_or_else(|| "17.32.3".to_string());
    Ok((version, digests))
}

pub fn ensure_gadget_file(
    abi: &str,
    version: &str,
    api_digests: &HashMap<String, String>,
    pinned_sha: Option<&str>,
    cache_dir: &Path,
    work_dir: &Path,
    xz_bin: Option<&Path>,
    offline: bool,
) -> Result<PathBuf> {
    let atag = abi_to_frida_tag(abi)
        .ok_or_else(|| anyhow::anyhow!("No Frida Gadget build for ABI {abi}"))?;
    let fname = format!("frida-gadget-{version}-android-{atag}.so");
    let cwd = std::env::current_dir()?;
    let local = cwd.join(&fname);
    if local.is_file() {
        return Ok(local);
    }
    let cached = cache_dir.join("gadgets").join(&fname);
    if cached.is_file() {
        if fs::hard_link(&cached, &local).is_ok() || fs::copy(&cached, &local).is_ok() {
            return Ok(local);
        }
        return Ok(cached);
    }
    if offline {
        bail!("--offline set and {fname} is not cached in {}", cache_dir.display());
    }
    let xz = xz_bin.ok_or_else(|| {
        anyhow::anyhow!("`xz` is required to decompress downloaded Frida Gadget .so.xz files")
    })?;

    let url = format!(
        "https://github.com/frida/frida/releases/download/{version}/frida-gadget-{version}-android-{atag}.so.xz"
    );
    println!("[*] Downloading {fname} ...");
    let client = http_client()?;
    let mut req = client.get(&url);
    if let Ok(tok) = std::env::var("GITHUB_TOKEN") {
        if !tok.is_empty() {
            req = req.bearer_auth(tok);
        }
    }
    let bytes = req.send()?.error_for_status()?.bytes()?;
    let tmp_xz = work_dir.join(format!("dl-{atag}.so.xz"));
    let mut f = File::create(&tmp_xz)?;
    f.write_all(&bytes)?;
    drop(f);

    if !Command::new(xz).args(["-t"]).arg(&tmp_xz).status()?.success() {
        let _ = fs::remove_file(&tmp_xz);
        bail!("Downloaded gadget archive failed xz integrity check");
    }
    if let Some(dig) = api_digests.get(abi) {
        verify_sha256(&tmp_xz, dig, &format!("{fname}.xz"))?;
    }

    let out = Command::new(xz)
        .args(["-dc"])
        .arg(&tmp_xz)
        .output()
        .context("xz -dc failed")?;
    if !out.status.success() {
        bail!("xz decompression failed for {fname}");
    }
    fs::write(&local, &out.stdout)?;

    if let Some(pin) = pinned_sha {
        let xz_h = sha256_bytes(&bytes);
        let so_h = sha256_bytes(&out.stdout);
        if !xz_h.eq_ignore_ascii_case(pin) && !so_h.eq_ignore_ascii_case(pin) {
            let _ = fs::remove_file(&local);
            bail!("SHA-256 verification failed for {fname}");
        }
        println!("[+] SHA-256 verified for {fname}");
    }

    let _ = fs::remove_file(&tmp_xz);
    let gdir = cache_dir.join("gadgets");
    let _ = fs::create_dir_all(&gdir);
    let _ = fs::copy(&local, gdir.join(&fname));
    Ok(local)
}
