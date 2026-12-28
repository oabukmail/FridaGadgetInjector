use crate::bundle::pack_apks_list;
use anyhow::{bail, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn connected_devices(adb: &Path) -> Vec<String> {
    let Ok(out) = Command::new(adb).arg("devices").output() else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut cols = line.split_whitespace();
            let serial = cols.next()?;
            let state = cols.next()?;
            (state == "device").then(|| serial.to_string())
        })
        .collect()
}

pub fn pick_device(adb: &Path, serial: Option<&str>) -> Result<Vec<String>> {
    let devs = connected_devices(adb);
    if devs.is_empty() {
        bail!("No adb device in 'device' state");
    }
    if let Some(s) = serial {
        if !devs.iter().any(|d| d == s) {
            bail!("adb serial '{s}' is not connected ({})", devs.join(", "));
        }
        return Ok(vec!["-s".into(), s.into()]);
    }
    if devs.len() > 1 {
        bail!(
            "Multiple adb devices connected ({}); pass --serial SERIAL",
            devs.join(", ")
        );
    }
    Ok(Vec::new())
}

pub fn pull_package_from_device(
    adb: &Path,
    serial: Option<&str>,
    pkg: &str,
    work_dir: &Path,
) -> Result<PathBuf> {
    let prefix = pick_device(adb, serial)?;
    let out = Command::new(adb)
        .args(&prefix)
        .args(["shell", "pm", "path", pkg])
        .output()?;
    let paths: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.trim().strip_prefix("package:").map(|s| s.to_string()))
        .collect();
    if paths.is_empty() {
        bail!("Package '{pkg}' not found on device");
    }
    let pull_dir = work_dir.join(format!("pulled_{pkg}"));
    fs::create_dir_all(&pull_dir)?;
    let mut local_apks = Vec::new();
    for remote in paths {
        let name = remote.rsplit('/').next().unwrap_or("base.apk");
        let dst = pull_dir.join(name);
        println!("[*] Pulling {remote} ...");
        let st = Command::new(adb)
            .args(&prefix)
            .args(["pull", &remote])
            .arg(&dst)
            .status()?;
        if !st.success() {
            bail!("adb pull failed for {remote}");
        }
        local_apks.push(dst);
    }
    if local_apks.len() == 1 {
        Ok(local_apks.remove(0))
    } else {
        let out_apks = pull_dir.join(format!("{pkg}.apks"));
        pack_apks_list(&local_apks, &out_apks)?;
        println!(
            "[+] Pulled {} split APKs into {}",
            local_apks.len(),
            out_apks.display()
        );
        Ok(out_apks)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn handoff(
    adb: &Path,
    serial: Option<&str>,
    pkg: &str,
    launcher: &str,
    final_apk: &Path,
    bundle_apks: Option<&[PathBuf]>,
    sig_changed: bool,
    mode: &str,
    interaction: &str,
    port_final: u16,
    connect_host: &str,
    connect_port: u16,
    script_dir: &str,
) -> Result<()> {
    let prefix = match pick_device(adb, serial) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[!] Skipping adb handoff: {e}");
            return Ok(());
        }
    };

    if sig_changed && !pkg.is_empty() {
        println!("[*] Signature changed - uninstalling {pkg} first ...");
        let _ = Command::new(adb)
            .args(&prefix)
            .args(["uninstall", pkg])
            .status();
    }

    let inst = if let Some(apks) = bundle_apks {
        let mut cmd = Command::new(adb);
        cmd.args(&prefix).args(["install-multiple", "-r"]);
        for a in apks {
            cmd.arg(a);
        }
        cmd.output()?
    } else {
        Command::new(adb)
            .args(&prefix)
            .args(["install", "-r"])
            .arg(final_apk)
            .output()?
    };
    if !inst.status.success() {
        eprintln!(
            "[!] adb install failed:\n{}{}",
            String::from_utf8_lossy(&inst.stdout),
            String::from_utf8_lossy(&inst.stderr)
        );
        return Ok(());
    }
    println!("[+] Installed {}", final_apk.display());

    if !pkg.is_empty() {
        if !launcher.is_empty() {
            let _ = Command::new(adb)
                .args(&prefix)
                .args(["shell", "am", "start", "-n", &format!("{pkg}/{launcher}")])
                .output();
        } else {
            let _ = Command::new(adb)
                .args(&prefix)
                .args([
                    "shell",
                    "monkey",
                    "-p",
                    pkg,
                    "-c",
                    "android.intent.category.LAUNCHER",
                    "1",
                ])
                .output();
        }
        println!("[+] Launched {pkg}");
    }

    let s_arg = serial.map(|s| format!(" -s {s}")).unwrap_or_default();
    if mode == "script" {
        println!("\nWatch script output:\n  adb{s_arg} logcat | grep -i frida");
    } else if interaction == "script-directory" {
        println!(
            "\nScript-directory mode:\n  adb{s_arg} shell mkdir -p \"{script_dir}\"\n  adb{s_arg} push your_script.js \"{script_dir}/\"\n  adb{s_arg} logcat | grep -i frida"
        );
    } else if interaction == "connect" {
        println!(
            "\nConnect-back mode:\n  frida-portal --cluster-endpoint=0.0.0.0:27052 --control-endpoint=0.0.0.0:{connect_port}\n  frida -H {connect_host}:{connect_port} -n Gadget -l your_script.js"
        );
    } else {
        let _ = Command::new(adb)
            .args(&prefix)
            .args([
                "forward",
                &format!("tcp:{port_final}"),
                &format!("tcp:{port_final}"),
            ])
            .status();
        println!(
            "\n[+] adb forward tcp:{port_final} tcp:{port_final}\nAttach:\n  frida -H 127.0.0.1:{port_final} -n Gadget -l your_script.js"
        );
    }
    Ok(())
}
