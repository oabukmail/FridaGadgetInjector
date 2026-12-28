mod adb;
mod apsig;
mod axml;
mod bundle;
mod cli;
mod config;
mod download;
mod elf;
mod patcher;
mod scripts;
mod signing;
mod tools;
mod ui;

use anyhow::{bail, Context, Result};
use clap::Parser;
use cli::Cli;
use config::{AppConfig, SUPPORTED_ABIS};
use sha2::{Digest, Sha256};
use signing::KeystoreCreds;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

const VERSION: &str = "2.1.0";

fn main() {
    if let Err(err) = run() {
        eprintln!("[x] {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let mut cfg = AppConfig::from_cli_and_profile(&cli)?;

    if cfg.log_enabled {
        let log_path = cfg.log_file.clone().unwrap_or_else(|| {
            let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
            PathBuf::from(format!("frida-injector-{ts}.log"))
        });
        let _ = fs::OpenOptions::new().create(true).append(true).open(&log_path);
        cfg.log_file = Some(log_path);
    }

    eprintln!("Frida Gadget Injector (Rust) v{VERSION}");
    let t = tools::discover_tools()?;
    cfg.page_align_final = tools::resolve_page_align(&cfg.page_align, t.zipalign_has_p);

    let cwd = std::env::current_dir()?;
    let tmp_guard = TempDir::new_in(&cwd).context("Cannot create temp work directory in cwd")?;
    let work_dir = if cfg.keep_work {
        tmp_guard.keep()
    } else {
        tmp_guard.path().to_path_buf()
    };

    let builtin_dir = work_dir.join("builtin");
    let sig_builtin_path = builtin_dir.join("sig_bypass.js");
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| cwd.clone());

    let mut apktool_jar: Option<PathBuf> = None;
    let skip_initial_apktool = cfg.fast_elf
        && cfg.is_elf_target()
        && !cfg.debuggable
        && !cfg.cleartext
        && !cfg.user_ca;
    if skip_initial_apktool {
        eprintln!("[*] fast-elf requested: skipping apktool download unless fallback is needed");
    } else {
        let (jar, src) = download::resolve_apktool(
            cfg.apktool_version.as_deref(),
            cfg.apktool_sha256.as_deref(),
            &cfg.cache_dir,
            cfg.offline,
        )?;
        eprintln!("[+] apktool: {src}");
        apktool_jar = Some(jar);
    }

    let mut apk_list: Vec<PathBuf> = Vec::new();
    if let Some(ref pkg) = cfg.from_device {
        let adb_bin = t
            .adb
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("--from-device requires adb in PATH"))?;
        let pulled = adb::pull_package_from_device(
            adb_bin,
            cfg.adb_serial.as_deref(),
            pkg,
            &work_dir,
        )?;
        apk_list.push(pulled);
    }
    for p in &cfg.apk_inputs {
        apk_list.push(ui::abs_existing(p)?);
    }
    if apk_list.is_empty() {
        if cfg.assume_yes {
            bail!("No APK given - use --apk FILE or --from-device PKG");
        }
        apk_list.push(ui::select_apk_interactive()?);
    }

    let total_bytes: u64 = apk_list
        .iter()
        .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
        .sum();
    tools::ensure_disk_ok(&cwd, total_bytes)?;

    let mut first_abis = bundle::detect_abis(&apk_list[0]);
    if first_abis.is_empty() {
        eprintln!("[!] APK/bundle has no lib/<abi>/ libs - defaulting ABI to arm64-v8a");
        first_abis.push("arm64-v8a".into());
    }
    eprintln!("[*] APK ABIs: {}", first_abis.join(" "));

    // Gadget source resolution
    let (local_gadget, frida_ver, api_digests): (
        Option<(PathBuf, String)>,
        String,
        HashMap<String, String>,
    ) = if let Some(ref gp) = cfg.gadget_path {
        let abs = ui::abs_existing(gp)?;
        let abi = elf::detect_abi(&abs)
            .map(|s| s.to_string())
            .or_else(|| {
                if cfg.assume_yes {
                    None
                } else {
                    ui::read_line_default(
                        "ABI of gadget (arm64-v8a/armeabi-v7a/x86_64/x86)",
                        "arm64-v8a",
                    )
                    .ok()
                }
            })
            .ok_or_else(|| anyhow::anyhow!("Could not detect ABI of {}", abs.display()))?;
        if !SUPPORTED_ABIS.contains(&abi.as_str()) {
            bail!("Unsupported gadget ABI: {abi}");
        }
        eprintln!("[+] Using gadget: {} [{abi}]", abs.display());
        (Some((abs, abi)), String::new(), HashMap::new())
    } else {
        let want_ver = cfg.frida_version.clone();
        let (v, d) = download::resolve_frida_version_and_digests(
            want_ver.as_deref(),
            &cfg.cache_dir,
            cfg.offline,
        )?;
        eprintln!("[*] Frida Gadget version: {v}");
        (None, v, d)
    };

    // Mode selection
    if cfg.mode.is_none() {
        if cfg.assume_yes {
            cfg.mode = Some("listen".into());
        } else {
            let ans = ui::read_line_default("Mode: 1) listen  2) script", "1")?;
            cfg.mode = Some(
                if matches!(ans.as_str(), "2" | "script" | "s") {
                    "script"
                } else {
                    "listen"
                }
                .into(),
            );
        }
    }
    let mode = cfg.mode.clone().unwrap_or_else(|| "listen".into());

    // Scripts
    let mut js_files: Vec<PathBuf> = Vec::new();
    let mut user_scripts_for_profile: Vec<String> = Vec::new();
    if mode == "script" {
        for bt in &cfg.builtins_cli {
            js_files.push(scripts::resolve_builtin(bt, &builtin_dir, &exe_dir)?);
        }
        for sf in &cfg.scripts_cli {
            let abs = ui::abs_existing(Path::new(sf))?;
            user_scripts_for_profile.push(abs.display().to_string());
            js_files.push(abs);
        }
        if js_files.is_empty() {
            if cfg.assume_yes {
                bail!("Script mode with --yes needs --scripts or --builtin");
            }
            let manual = ui::read_line_default("Path to .js script", "")?;
            let abs = ui::abs_existing(Path::new(&manual))?;
            user_scripts_for_profile.push(abs.display().to_string());
            js_files.push(abs);
        }
        js_files = scripts::dedupe_scripts(js_files)?;
    }

    if cfg.interaction == "connect" && cfg.connect_host.is_empty() {
        bail!("--interaction connect requires --connect-host HOST");
    }

    cfg.resolve_port_final();

    // Print plan
    eprintln!("\n==================== PLAN ====================");
    eprintln!(
        "  APK(s)     : {}",
        apk_list
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(" ")
    );
    eprintln!("  Mode       : {mode} (interaction={})", cfg.interaction);
    eprintln!(
        "  Gadget lib : {} (loadLibrary(\"{}\"))",
        cfg.lib_name, cfg.lib_load_name
    );
    if cfg.stealth
        || !cfg.wrapper_class.is_empty()
        || !cfg.provider_class.is_empty()
        || !cfg.nsc_name.is_empty()
    {
        eprintln!(
            "  Naming     : wrapper={}, provider={}, nsc={}",
            cfg.eff_wrapper_class(),
            cfg.eff_provider_class(),
            cfg.eff_nsc_name()
        );
    }
    eprintln!(
        "  Targets    : {}{}",
        if cfg.targets.is_empty() {
            "launcher".into()
        } else {
            cfg.targets.join(",")
        },
        if cfg.fast_elf { " [fast-elf]" } else { "" }
    );
    eprintln!(
        "  Compression: {} | page-align={} KB",
        cfg.compress_mode, cfg.page_align_final
    );
    eprintln!(
        "  Flags      : debuggable={}, cleartext={}, user_ca={} | dex={}",
        cfg.debuggable,
        cfg.cleartext,
        cfg.user_ca,
        if cfg.same_dex {
            "same-dex"
        } else {
            "smali_classesN"
        }
    );
    eprintln!("  Offline    : {}", cfg.offline);
    eprintln!("==============================================");

    if let Some(ref sp) = cfg.save_profile {
        cfg.save_profile_to(sp, &apk_list, &user_scripts_for_profile, &cfg.builtins_cli)?;
        eprintln!("[+] Saved profile: {}", sp.display());
    }
    if cfg.dry_run {
        eprintln!("[+] Dry run: stopping before the build");
        return Ok(());
    }
    if !cfg.assume_yes && !ui::ask_yn("Proceed with the build?", true)? {
        bail!("Aborted");
    }

    let creds = resolve_keystore(&t, &cfg, &work_dir)?;
    signing::preflight_sign(&t, &creds, &work_dir)?;
    eprintln!(
        "[+] Signing preflight OK for alias '{}'",
        creds.alias
    );

    let gadget_cfg_json = cfg.build_gadget_config_json()?;
    let mut outputs = Vec::new();
    for (idx, input) in apk_list.iter().enumerate() {
        let out_path = process_one(
            &t,
            &mut cfg,
            &mut apktool_jar,
            &creds,
            input,
            idx + 1,
            &work_dir,
            &gadget_cfg_json,
            &local_gadget,
            &frida_ver,
            &api_digests,
            &js_files,
            &sig_builtin_path,
        )?;
        outputs.push(out_path);
    }

    eprintln!("\nBuilt {} output(s):", outputs.len());
    for o in &outputs {
        eprintln!("  {}", o.display());
    }
    if cfg.log_enabled {
        if let Some(ref lp) = cfg.log_file {
            let line = format!(
                "[{}] built {} output(s): {}\n",
                chrono::Local::now().to_rfc3339(),
                outputs.len(),
                outputs.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")
            );
            if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(lp) {
                let _ = f.write_all(line.as_bytes());
            }
            eprintln!("  Log: {}", lp.display());
        }
    }
    if cfg.keep_work {
        eprintln!("[!] Kept work directory: {}", work_dir.display());
    }
    Ok(())
}

fn resolve_keystore(t: &tools::Tools, cfg: &AppConfig, _work_dir: &Path) -> Result<KeystoreCreds> {
    let cwd = std::env::current_dir()?;
    let ks_pass = match cfg.ks_pass_spec.as_deref() {
        Some(s) => Some(signing::resolve_pass_spec(s)?),
        None => None,
    };
    let key_pass = match cfg.key_pass_spec.as_deref() {
        Some(s) => Some(signing::resolve_pass_spec(s)?),
        None => None,
    };

    let ks_path = if let Some(ref p) = cfg.ks_path {
        ui::abs_existing(p)?
    } else if cfg.assume_yes {
        let dbg = cwd.join("frida-debug.keystore");
        if !dbg.is_file() {
            signing::generate_keystore(
                &t.keytool,
                &dbg,
                "androiddebugkey",
                "android",
                "android",
                "CN=Android Debug, O=Android, C=US",
            )?;
            eprintln!("[+] Created debug keystore (auto): {}", dbg.display());
        }
        return Ok(KeystoreCreds {
            path: dbg,
            alias: "androiddebugkey".into(),
            ks_pass: "android".into(),
            key_pass: "android".into(),
        });
    } else {
        let list = ui::list_cwd_files(&["keystore", "jks", "p12"], false);
        for (i, p) in list.iter().enumerate() {
            eprintln!("  {:2}) {}", i + 1, p.file_name().unwrap().to_string_lossy());
        }
        eprintln!("   g) generate debug keystore");
        let sel = ui::read_line_default("Select keystore", if list.is_empty() { "g" } else { "1" })?;
        if sel.eq_ignore_ascii_case("g") {
            let dbg = cwd.join("frida-debug.keystore");
            if !dbg.is_file() {
                signing::generate_keystore(
                    &t.keytool,
                    &dbg,
                    "androiddebugkey",
                    "android",
                    "android",
                    "CN=Android Debug, O=Android, C=US",
                )?;
            }
            return Ok(KeystoreCreds {
                path: dbg,
                alias: "androiddebugkey".into(),
                ks_pass: "android".into(),
                key_pass: "android".into(),
            });
        }
        let idx: usize = sel.parse().context("Invalid keystore selection")?;
        ui::abs_existing(&list[idx - 1])?
    };

    let ks_pw = match ks_pass {
        Some(p) => p,
        None => ui::read_secret("Keystore password: ")?,
    };
    let aliases = signing::list_private_key_aliases(&t.keytool, &ks_path, &ks_pw)?;
    if aliases.is_empty() {
        bail!("Keystore has no PrivateKeyEntry alias");
    }
    let alias = if let Some(ref a) = cfg.ks_alias {
        if !aliases.contains(a) {
            bail!("Alias '{a}' not found in keystore");
        }
        a.clone()
    } else if aliases.len() == 1 {
        aliases[0].clone()
    } else if cfg.assume_yes {
        bail!("Multiple key aliases found; pass --alias ({})", aliases.join(", "));
    } else {
        for (i, a) in aliases.iter().enumerate() {
            eprintln!("  {:2}) {a}", i + 1);
        }
        let sel = ui::read_line_default("Select alias", "1")?;
        let idx: usize = sel.parse()?;
        aliases[idx - 1].clone()
    };

    let key_pw = match key_pass {
        Some(p) => p,
        None if cfg.assume_yes => ks_pw.clone(),
        None => {
            let s = ui::read_secret("Key password (blank = same as keystore): ")?;
            if s.is_empty() { ks_pw.clone() } else { s }
        }
    };

    Ok(KeystoreCreds {
        path: ks_path,
        alias,
        ks_pass: ks_pw,
        key_pass: key_pw,
    })
}

#[allow(clippy::too_many_arguments)]
fn process_one(
    t: &tools::Tools,
    cfg: &mut AppConfig,
    apktool_jar: &mut Option<PathBuf>,
    creds: &KeystoreCreds,
    input: &Path,
    idx: usize,
    work_dir: &Path,
    gadget_cfg_json: &str,
    local_gadget: &Option<(PathBuf, String)>,
    frida_ver: &str,
    api_digests: &HashMap<String, String>,
    js_files: &[PathBuf],
    sig_builtin_path: &Path,
) -> Result<PathBuf> {
    let apk_work = work_dir.join(format!("apk_{idx}"));
    fs::create_dir_all(&apk_work)?;
    let mode = cfg.mode.as_deref().unwrap_or("listen").to_string();

    eprintln!(
        "\n================ Processing {} ================",
        input.file_name().unwrap_or_default().to_string_lossy()
    );

    let mut ext = input
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let actual_input = if ext == "aab" {
        let bt = tools::resolve_bundletool(cfg.bundletool.as_deref(), &cfg.cache_dir)
            .ok_or_else(|| anyhow::anyhow!(".aab input requires bundletool (--bundletool PATH)"))?;
        let out_apks = apk_work.join("aab_bundle.apks");
        let mut cmd = if bt.extension().and_then(|e| e.to_str()) == Some("jar") {
            let mut c = Command::new(&t.java);
            c.arg("-jar").arg(&bt);
            c
        } else {
            Command::new(&bt)
        };
        let st = cmd
            .arg("build-apks")
            .arg(format!("--bundle={}", input.display()))
            .arg(format!("--output={}", out_apks.display()))
            .arg("--overwrite")
            .status()?;
        if !st.success() {
            bail!("bundletool build-apks failed");
        }
        ext = "apks".into();
        out_apks
    } else {
        input.to_path_buf()
    };

    let bundle_mode = matches!(ext.as_str(), "xapk" | "apks" | "apkm" | "zip");
    let bundle_dir = apk_work.join("bundle");
    let (src_apk, binfo) = if bundle_mode {
        bundle::extract_zip(&actual_input, &bundle_dir)?;
        let bi = bundle::inspect_bundle_dir(&bundle_dir)?;
        eprintln!(
            "[+] Split bundle ({ext}): base={}, {} split(s)",
            bi.base_rel,
            bi.splits_rel.len()
        );
        (bundle_dir.join(&bi.base_rel), Some(bi))
    } else {
        (actual_input.clone(), None)
    };

    let mut apk_abis = if let Some(ref bi) = binfo {
        bi.abis.clone()
    } else {
        bundle::detect_abis(&src_apk)
    };
    if apk_abis.is_empty() {
        apk_abis.push("arm64-v8a".into());
    }
    let mut inject_abis = if cfg.abis_sel.is_empty() {
        apk_abis.clone()
    } else {
        cfg.abis_sel
            .iter()
            .filter(|a| apk_abis.contains(a))
            .cloned()
            .collect()
    };
    if inject_abis.is_empty() {
        bail!("None of the selected ABIs exist in {}", input.display());
    }

    let mut gadget_for_abi: BTreeMap<String, PathBuf> = BTreeMap::new();
    if let Some((ref gpath, ref gabi)) = local_gadget {
        if inject_abis.contains(gabi) {
            inject_abis = vec![gabi.clone()];
        } else {
            eprintln!("[!] Local gadget ABI ({gabi}) not in APK ABIs; injecting into lib/{gabi}/");
            inject_abis = vec![gabi.clone()];
        }
        gadget_for_abi.insert(gabi.clone(), gpath.clone());
    } else {
        for a in &inject_abis {
            let p = download::ensure_gadget_file(
                a,
                frida_ver,
                api_digests,
                cfg.gadget_sha256.as_deref(),
                &cfg.cache_dir,
                work_dir,
                t.xz.as_deref(),
                cfg.offline,
            )?;
            gadget_for_abi.insert(a.clone(), p);
        }
    }

    let old_signer = apsig::extract_signer(&src_apk);
    let orig_cert_b64 = old_signer
        .as_ref()
        .map(|s| s.cert_b64.clone())
        .unwrap_or_default();

    let combined_js = if mode == "script" {
        let p = scripts::build_combined_payload(js_files, sig_builtin_path, &orig_cert_b64, &apk_work)?;
        scripts::check_js_syntax(t.node.as_deref(), &p)?;
        Some(p)
    } else {
        None
    };

    let target_is_elf = cfg.is_elf_target();
    let mut app_pkg = String::new();
    let mut launcher = String::new();
    let mut have_java_target = false;
    let mut used_fast_elf = false;
    let mut base_staged_add: HashMap<String, PathBuf> = HashMap::new();
    let base_staged_rem: HashSet<String> = HashSet::new();
    let mut split_staged_add: HashMap<String, HashMap<String, PathBuf>> = HashMap::new();
    let mut split_staged_rem: HashMap<String, HashSet<String>> = HashMap::new();

    if target_is_elf && cfg.fast_elf && !cfg.debuggable && !cfg.cleartext && !cfg.user_ca {
        if let Ok(raw_xml) = bundle::read_zip_entry(&src_apk, "AndroidManifest.xml") {
            match axml::inspect_and_patch(&raw_xml, true) {
                Ok((info, Some(patched_xml))) => {
                    let mp = apk_work.join("manifest_patched.xml");
                    fs::write(&mp, patched_xml)?;
                    base_staged_add.insert("AndroidManifest.xml".into(), mp);
                    app_pkg = info.pkg;
                    launcher = info.launcher;
                    used_fast_elf = true;
                    eprintln!(
                        "[+] Fast-ELF binary AXML patched (extractNativeLibs=true, action={}, skipped apktool!)",
                        info.action
                    );
                }
                _ => eprintln!("[!] Fast-ELF AXML patch unavailable - falling back to apktool"),
            }
        }
    }

    let dec = apk_work.join("dec");
    if !used_fast_elf {
        if apktool_jar.is_none() {
            let (jar, src) = download::resolve_apktool(
                cfg.apktool_version.as_deref(),
                cfg.apktool_sha256.as_deref(),
                &cfg.cache_dir,
                cfg.offline,
            )?;
            eprintln!("[+] apktool: {src}");
            *apktool_jar = Some(jar);
        }
        let jar = apktool_jar.as_ref().unwrap();
        let mut dec_cmd = Command::new(&t.java);
        dec_cmd.arg("-jar").arg(jar).arg("d").arg(&src_apk).arg("-o").arg(&dec).arg("-f");
        if cfg.no_res {
            dec_cmd.arg("-r");
        }
        if target_is_elf && !cfg.no_res {
            dec_cmd.arg("-s");
        }
        eprintln!("[*] Decompiling with apktool ...");
        let st = dec_cmd.output()?;
        if !st.status.success() {
            bail!(
                "apktool decode failed:\n{}",
                String::from_utf8_lossy(&st.stderr)
            );
        }

        let manifest_bytes = fs::read(dec.join("AndroidManifest.xml"))?;
        if cfg.no_res && axml::is_binary_axml(&manifest_bytes) {
            if cfg.debuggable || cfg.cleartext || cfg.user_ca {
                bail!("--no-res leaves AndroidManifest.xml binary; omit --no-res for manifest flags");
            }
            let (info, Some(patched)) = axml::inspect_and_patch(&manifest_bytes, true)? else {
                bail!("Binary AXML patch failed under --no-res");
            };
            fs::write(dec.join("AndroidManifest.xml"), patched)?;
            app_pkg = info.pkg;
            launcher = info.launcher;
            if !target_is_elf {
                if launcher.is_empty() {
                    bail!("--no-res: MAIN/LAUNCHER activity not found");
                }
                let rel = format!("{}.smali", launcher.replace('.', "/"));
                let mut patched_l = false;
                for ent in fs::read_dir(&dec)?.filter_map(|e| e.ok()) {
                    if ent.file_name().to_string_lossy().starts_with("smali") {
                        let cand = ent.path().join(&rel);
                        if cand.is_file() {
                            patcher::patch_launcher_smali(&cand, &cfg.lib_load_name)?;
                            patched_l = true;
                            break;
                        }
                    }
                }
                if !patched_l {
                    bail!("--no-res: launcher smali not found ({rel})");
                }
                have_java_target = true;
            }
        } else {
            let patch_targets = if target_is_elf {
                vec!["none".to_string()]
            } else if cfg.targets.is_empty() {
                vec!["launcher".to_string()]
            } else {
                cfg.targets.clone()
            };
            let report = patcher::patch_decoded_dir(
                &dec,
                &patcher::PatchOpts {
                    lib_load_name: &cfg.lib_load_name,
                    targets: &patch_targets,
                    debuggable: cfg.debuggable,
                    cleartext: cfg.cleartext,
                    user_ca: cfg.user_ca,
                    wrapper_class: cfg.eff_wrapper_class(),
                    provider_class: cfg.eff_provider_class(),
                    authority_spec: cfg.eff_authority_spec(),
                    nsc_name: cfg.eff_nsc_name(),
                    same_dex: cfg.same_dex,
                },
            )?;
            app_pkg = report.pkg;
            launcher = report.launcher;
            have_java_target = !report.active_targets.is_empty();
            eprintln!("[+] Manifest/smali patched: {}", report.actions.join("; "));
        }
    }

    let abi_owner = |abi: &str| -> String {
        binfo
            .as_ref()
            .and_then(|bi| bi.abi_owners.get(abi))
            .cloned()
            .unwrap_or_else(|| "base".into())
    };

    // Clean stale gadget entries in splits
    let stale_names = [
        "libfrida-gadget.so".to_string(),
        "libfrida-gadget.config.so".to_string(),
        "libfrida-gadget.script.so".to_string(),
        cfg.lib_name.clone(),
        format!("{}.config.so", cfg.lib_base),
        format!("{}.script.so", cfg.lib_base),
    ];
    if let Some(ref bi) = binfo {
        for rel in &bi.splits_rel {
            if let Ok(entries) = bundle::list_zip_entries(&bundle_dir.join(rel)) {
                for en in entries {
                    let bn = en.rsplit('/').next().unwrap_or("");
                    if en.starts_with("lib/") && stale_names.iter().any(|s| s == bn) {
                        split_staged_rem.entry(rel.clone()).or_default().insert(en);
                    }
                }
            }
        }
    }

    let cfg_file = apk_work.join("gadget.config.so");
    fs::write(&cfg_file, format!("{gadget_cfg_json}\n"))?;

    for abi in &inject_abis {
        let gsrc = &gadget_for_abi[abi];
        let owner = abi_owner(abi);
        if owner != "base" {
            let map = split_staged_add.entry(owner.clone()).or_default();
            map.insert(format!("lib/{abi}/{}", cfg.lib_name), gsrc.clone());
            map.insert(
                format!("lib/{abi}/{}.config.so", cfg.lib_base),
                cfg_file.clone(),
            );
            if let Some(ref js) = combined_js {
                map.insert(format!("lib/{abi}/{}.script.so", cfg.lib_base), js.clone());
            }
            eprintln!("[+] Staged gadget for {abi} into split {owner}");
        } else if used_fast_elf {
            base_staged_add.insert(format!("lib/{abi}/{}", cfg.lib_name), gsrc.clone());
            base_staged_add.insert(
                format!("lib/{abi}/{}.config.so", cfg.lib_base),
                cfg_file.clone(),
            );
            if let Some(ref js) = combined_js {
                base_staged_add.insert(format!("lib/{abi}/{}.script.so", cfg.lib_base), js.clone());
            }
        } else {
            let dst_dir = dec.join("lib").join(abi);
            fs::create_dir_all(&dst_dir)?;
            for s in &stale_names {
                let _ = fs::remove_file(dst_dir.join(s));
            }
            fs::copy(gsrc, dst_dir.join(&cfg.lib_name))?;
            fs::copy(&cfg_file, dst_dir.join(format!("{}.config.so", cfg.lib_base)))?;
            if let Some(ref js) = combined_js {
                fs::copy(js, dst_dir.join(format!("{}.script.so", cfg.lib_base)))?;
            }
            eprintln!("[+] Injected lib/{abi}/{}", cfg.lib_name);
        }
    }

    // ELF DT_NEEDED patching across base and splits
    let mut elf_injected: Option<String> = None;
    if target_is_elf {
        let mut target_lib = cfg.elf_target.clone();
        if target_lib.is_none() {
            for a in &inject_abis {
                let owner = abi_owner(a);
                let container = if owner != "base" {
                    bundle_dir.join(&owner)
                } else {
                    src_apk.clone()
                };
                if let Ok(entries) = bundle::list_zip_entries(&container) {
                    if entries.iter().any(|e| e == &format!("lib/{a}/libflutter.so")) {
                        target_lib = Some("libflutter.so".into());
                        break;
                    }
                    if let Some(first) = entries.iter().find(|e| {
                        e.starts_with(&format!("lib/{a}/"))
                            && e.ends_with(".so")
                            && !stale_names
                                .iter()
                                .any(|s| e.rsplit('/').next() == Some(s.as_str()))
                    }) {
                        target_lib = first.rsplit('/').next().map(|s| s.to_string());
                        break;
                    }
                }
            }
        }
        let lib_to_patch = target_lib
            .ok_or_else(|| anyhow::anyhow!("No native library found to patch (pass --elf-target)"))?;
        let rem_libs: Vec<&str> = if cfg.lib_name != "libfrida-gadget.so" {
            vec!["libfrida-gadget.so"]
        } else {
            Vec::new()
        };
        let min_align = if cfg.page_align_final == 16 { 16384 } else { 0 };
        let mut patched_any = false;
        for a in &inject_abis {
            let owner = abi_owner(a);
            let arc = format!("lib/{a}/{lib_to_patch}");
            let elf_file = if owner != "base" || used_fast_elf {
                let container = if owner != "base" {
                    bundle_dir.join(&owner)
                } else {
                    src_apk.clone()
                };
                let Ok(bytes) = bundle::read_zip_entry(&container, &arc) else {
                    continue;
                };
                let f = apk_work.join(format!("elf_{a}_{lib_to_patch}"));
                fs::write(&f, bytes)?;
                f
            } else {
                let f = dec.join("lib").join(a).join(&lib_to_patch);
                if !f.is_file() {
                    continue;
                }
                f
            };
            let rep = elf::patch_dt_needed(
                &elf_file,
                &cfg.lib_name,
                &rem_libs,
                &cfg.elf_backend,
                t.patchelf.as_deref(),
                min_align,
            )?;
            eprintln!(
                "[+] ELF patched ({owner}): {arc} DT_NEEDED += {} (backend={}, align {}->{}, congruent={})",
                cfg.lib_name, rep.backend, rep.before_align, rep.after_align, rep.congruent
            );
            if let Some(w) = rep.warning {
                eprintln!("[!] PT_LOAD alignment warning: {w}");
            }
            if owner != "base" {
                split_staged_add.entry(owner).or_default().insert(arc, elf_file);
            } else if used_fast_elf {
                base_staged_add.insert(arc, elf_file);
            }
            patched_any = true;
        }
        if !patched_any {
            bail!("Could not patch any ABI for target {lib_to_patch}");
        }
        elf_injected = Some(lib_to_patch);
    }

    let unsigned = apk_work.join("unsigned.apk");
    if used_fast_elf {
        eprintln!("[*] Rebuilding base APK directly (fast-elf) ...");
        bundle::patch_apk_zip(
            &src_apk,
            &unsigned,
            &cfg.compress_mode,
            &cfg.lib_base,
            &base_staged_rem,
            &base_staged_add,
        )?;
    } else {
        let comp_msg = patcher::update_do_not_compress(&dec, &cfg.compress_mode, &cfg.lib_base)?;
        eprintln!("[+] {comp_msg}");
        eprintln!("[*] Rebuilding with apktool ...");
        let jar = apktool_jar.as_ref().unwrap();
        let mut bld = Command::new(&t.java);
        bld.arg("-jar").arg(jar).arg("b").arg(&dec).arg("-o").arg(&unsigned);
        if cfg.use_aapt2 {
            bld.arg("--use-aapt2");
        }
        let out = bld.output()?;
        if !out.status.success() {
            bail!("apktool build failed:\n{}", String::from_utf8_lossy(&out.stderr));
        }
    }

    // Verify base + modified splits
    if have_java_target {
        let entries = bundle::list_zip_entries(&unsigned)?;
        let needle = cfg.lib_load_name.as_bytes();
        let mut found_dex = false;
        for en in entries {
            if en.starts_with("classes") && en.ends_with(".dex") {
                if let Ok(bytes) = bundle::read_zip_entry(&unsigned, &en) {
                    if bytes.windows(needle.len()).any(|w| w == needle) {
                        found_dex = true;
                        break;
                    }
                }
            }
        }
        if !found_dex {
            bail!("Post-build check failed: '{}' not found in classes*.dex", cfg.lib_load_name);
        }
    }

    let aligned = apk_work.join("aligned.apk");
    let signed = apk_work.join("signed.apk");
    signing::zipalign_file(t, cfg.page_align_final, &unsigned, &aligned)?;
    let _verify_out = signing::sign_and_verify(t, creds, cfg.page_align_final, &aligned, &signed)?;
    let new_signer = apsig::extract_signer(&signed);
    eprintln!("[+] Signed and verified (page-align={} KB)", cfg.page_align_final);

    // Compute output path
    let stem = input.file_stem().unwrap_or_default().to_string_lossy();
    let out_ext = if input
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("aab"))
        .unwrap_or(false)
    {
        "apks".to_string()
    } else {
        input
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("apk")
            .to_string()
    };
    let final_path = if let Some(ref op) = cfg.out_path {
        if op.is_dir()
            || !matches!(
                op.extension().and_then(|e| e.to_str()).unwrap_or(""),
                "apk" | "xapk" | "apks" | "apkm"
            )
        {
            fs::create_dir_all(op)?;
            op.join(format!("{stem}-frida-{mode}.{out_ext}"))
        } else {
            if let Some(p) = op.parent() {
                let _ = fs::create_dir_all(p);
            }
            op.clone()
        }
    } else {
        std::env::current_dir()?.join(format!("{stem}-frida-{mode}.{out_ext}"))
    };

    let mut bundle_apks_out: Option<Vec<PathBuf>> = None;
    if let Some(ref bi) = binfo {
        let out_dir = apk_work.join("bundle_out");
        copy_dir_all(&bundle_dir, &out_dir)?;
        fs::copy(&signed, out_dir.join(&bi.base_rel))?;
        let mut all_apks = vec![out_dir.join(&bi.base_rel)];
        for rel in &bi.splits_rel {
            let key = rel.replace(['/', ' '], "__");
            let modified = split_staged_add.contains_key(rel) || split_staged_rem.contains_key(rel);
            let src_split = if modified {
                let rebuilt = apk_work.join(format!("split_rebuilt_{key}.apk"));
                let adds = split_staged_add.get(rel).cloned().unwrap_or_default();
                let rems = split_staged_rem.get(rel).cloned().unwrap_or_default();
                bundle::patch_apk_zip(
                    &bundle_dir.join(rel),
                    &rebuilt,
                    &cfg.compress_mode,
                    &cfg.lib_base,
                    &rems,
                    &adds,
                )?;
                let al = apk_work.join(format!("split_aligned_{key}.apk"));
                signing::zipalign_file(t, cfg.page_align_final, &rebuilt, &al)?;
                al
            } else {
                out_dir.join(rel)
            };
            let s_out = apk_work.join(format!("split_signed_{key}.apk"));
            eprintln!("[*] Signing split{}: {rel}", if modified { " (modified)" } else { "" });
            let _ = signing::sign_and_verify(t, creds, cfg.page_align_final, &src_split, &s_out)?;
            let dst = out_dir.join(rel);
            fs::copy(&s_out, &dst)?;
            all_apks.push(dst);
        }
        bundle::pack_dir_to_zip(&out_dir, &final_path, false)?;
        bundle_apks_out = Some(all_apks);
    } else {
        fs::copy(&signed, &final_path)?;
    }

    let final_bytes = fs::read(&final_path)?;
    let final_sha = hex::encode(Sha256::digest(&final_bytes));
    eprintln!("\n==================== RESULT ====================");
    eprintln!("  Output   : {}", final_path.display());
    eprintln!("  Size     : {} bytes", final_bytes.len());
    eprintln!("  SHA-256  : {final_sha}");
    eprintln!("  ABIs     : {}", inject_abis.join(" "));
    if let Some(el) = elf_injected {
        eprintln!("  ELF      : DT_NEEDED {} in {el}", cfg.lib_name);
    }
    if let (Some(o), Some(n)) = (&old_signer, &new_signer) {
        eprintln!(
            "  Signer   : {} -> {} ({})",
            &o.sha256_hex[..12],
            &n.sha256_hex[..12],
            if o.sha256_hex == n.sha256_hex { "unchanged" } else { "changed" }
        );
    }
    eprintln!("================================================");

    if cfg.do_adb == Some(true) {
        if let Some(ref adb_bin) = t.adb {
            let sig_changed = match (&old_signer, &new_signer) {
                (Some(o), Some(n)) => o.sha256_hex != n.sha256_hex,
                _ => false,
            };
            adb::handoff(
                adb_bin,
                cfg.adb_serial.as_deref(),
                &app_pkg,
                &launcher,
                &final_path,
                bundle_apks_out.as_deref(),
                sig_changed,
                &mode,
                &cfg.interaction,
                cfg.port_final,
                &cfg.connect_host,
                cfg.connect_port,
                &cfg.script_dir,
            )?;
        } else {
            eprintln!("[!] adb not found - skipping device handoff");
        }
    }

    let _ = std::io::stdout().flush();
    Ok(final_path)
}

fn copy_dir_all(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let e = entry?;
        let ty = e.file_type()?;
        if ty.is_dir() {
            copy_dir_all(&e.path(), &dst.join(e.file_name()))?;
        } else {
            fs::copy(e.path(), dst.join(e.file_name()))?;
        }
    }
    Ok(())
}
