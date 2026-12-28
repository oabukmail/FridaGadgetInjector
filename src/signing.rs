use crate::tools::Tools;
use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

#[derive(Debug, Clone)]
pub struct KeystoreCreds {
    pub path: PathBuf,
    pub alias: String,
    pub ks_pass: String,
    pub key_pass: String,
}

pub fn resolve_pass_spec(spec: &str) -> Result<String> {
    if let Some(var) = spec.strip_prefix("env:") {
        let v = std::env::var(var).unwrap_or_default();
        if v.is_empty() {
            bail!("Environment variable '{var}' (from env:{var}) is empty or not set");
        }
        Ok(v)
    } else if let Some(p) = spec.strip_prefix("pass:") {
        Ok(p.to_string())
    } else {
        Ok(spec.to_string())
    }
}

pub fn generate_keystore(
    keytool: &Path,
    path: &Path,
    alias: &str,
    ks_pass: &str,
    key_pass: &str,
    dname: &str,
) -> Result<()> {
    let st = Command::new(keytool)
        .args([
            "-genkeypair",
            "-keystore",
        ])
        .arg(path)
        .args([
            "-storepass:env",
            "FG_KS_PASS",
            "-keypass:env",
            "FG_KEY_PASS",
            "-alias",
            alias,
            "-keyalg",
            "RSA",
            "-keysize",
            "2048",
            "-validity",
            "10000",
            "-dname",
            dname,
        ])
        .env("FG_KS_PASS", ks_pass)
        .env("FG_KEY_PASS", key_pass)
        .output()
        .context("Failed to execute keytool")?;
    if !st.status.success() {
        bail!(
            "keytool failed to create {}: {}",
            path.display(),
            String::from_utf8_lossy(&st.stderr)
        );
    }
    Ok(())
}

pub fn list_private_key_aliases(keytool: &Path, path: &Path, ks_pass: &str) -> Result<Vec<String>> {
    let out = Command::new(keytool)
        .args(["-list", "-v", "-keystore"])
        .arg(path)
        .args(["-storepass:env", "FG_KS_PASS"])
        .env("FG_KS_PASS", ks_pass)
        .env("LC_ALL", "C")
        .output()
        .context("Failed to execute keytool")?;
    if !out.status.success() {
        bail!("Cannot open keystore with supplied password");
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut cur = String::new();
    let mut aliases = Vec::new();
    for line in text.lines() {
        if let Some(a) = line.strip_prefix("Alias name: ") {
            cur = a.trim().to_string();
        } else if line.starts_with("Entry type: PrivateKeyEntry") && !cur.is_empty() {
            aliases.push(cur.clone());
        }
    }
    Ok(aliases)
}

pub fn preflight_sign(tools: &Tools, creds: &KeystoreCreds, work_dir: &Path) -> Result<()> {
    let tiny = work_dir.join("tiny.apk");
    let signed = work_dir.join("tiny-signed.apk");
    {
        let mut z = ZipWriter::new(fs::File::create(&tiny)?);
        z.start_file("preflight.txt", SimpleFileOptions::default())?;
        z.write_all(b"frida-gadget-injector signing preflight\n")?;
        z.finish()?;
    }
    let out = Command::new(&tools.apksigner)
        .args(["sign", "--ks"])
        .arg(&creds.path)
        .args([
            "--ks-key-alias",
            &creds.alias,
            "--ks-pass",
            "env:FG_KS_PASS",
            "--key-pass",
            "env:FG_KEY_PASS",
            "--min-sdk-version",
            "24",
            "--v4-signing-enabled",
            "false",
            "--out",
        ])
        .arg(&signed)
        .arg(&tiny)
        .env("FG_KS_PASS", &creds.ks_pass)
        .env("FG_KEY_PASS", &creds.key_pass)
        .output()?;
    if !out.status.success() {
        bail!(
            "Signing preflight failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

pub fn zipalign_file(tools: &Tools, page_align: u16, in_apk: &Path, out_apk: &Path) -> Result<()> {
    let mut cmd = Command::new(&tools.zipalign);
    if page_align == 16 {
        cmd.args(["-P", "16", "-f", "4"]);
    } else {
        cmd.args(["-p", "-f", "4"]);
    }
    let out = cmd.arg(in_apk).arg(out_apk).output()?;
    if !out.status.success() {
        bail!(
            "zipalign failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

pub fn zipalign_check(tools: &Tools, page_align: u16, apk: &Path) -> Result<()> {
    let mut cmd = Command::new(&tools.zipalign);
    if page_align == 16 {
        cmd.args(["-c", "-P", "16", "4"]);
    } else {
        cmd.args(["-c", "-p", "4"]);
    }
    let out = cmd.arg(apk).output()?;
    if !out.status.success() {
        bail!(
            "zipalign ({page_align} KB) check failed on {}",
            apk.display()
        );
    }
    Ok(())
}

pub fn sign_and_verify(
    tools: &Tools,
    creds: &KeystoreCreds,
    page_align: u16,
    aligned_in: &Path,
    signed_out: &Path,
) -> Result<String> {
    let out = Command::new(&tools.apksigner)
        .args(["sign", "--ks"])
        .arg(&creds.path)
        .args([
            "--ks-key-alias",
            &creds.alias,
            "--ks-pass",
            "env:FG_KS_PASS",
            "--key-pass",
            "env:FG_KEY_PASS",
            "--v4-signing-enabled",
            "false",
            "--out",
        ])
        .arg(signed_out)
        .arg(aligned_in)
        .env("FG_KS_PASS", &creds.ks_pass)
        .env("FG_KEY_PASS", &creds.key_pass)
        .output()?;
    if !out.status.success() {
        bail!(
            "apksigner sign failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let ver = Command::new(&tools.apksigner)
        .args(["verify", "--verbose", "--print-certs"])
        .arg(signed_out)
        .output()?;
    if !ver.status.success() {
        bail!(
            "apksigner verify failed:\n{}",
            String::from_utf8_lossy(&ver.stderr)
        );
    }
    zipalign_check(tools, page_align, signed_out)?;
    Ok(String::from_utf8_lossy(&ver.stdout).into_owned())
}
