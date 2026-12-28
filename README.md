# Frida APK Injector

Interactive and CLI-scriptable Bash tool ([`frida_apk_injector.sh`](frida_apk_injector.sh), v2.1.0) that injects [Frida Gadget](https://frida.re/docs/gadget/) into Android APKs, split APK bundles (`.apk`, `.xapk`, `.apks`, `.apkm`, `.zip`), and Android App Bundles (`.aab` via `bundletool`), rebuilds, zipaligns (auto 16 KB page alignment on build-tools 35+), signs, verifies, and optionally pulls from / deploys to a connected device over `adb`.

## Requirements

### Required
- `bash` 4+
- `java`, `python3`, `curl`, `unzip`, `xz`, `keytool`, `sha256sum`
- Android SDK build-tools: `zipalign` and `apksigner` (located via `PATH`, `$ANDROID_HOME`, `$ANDROID_SDK_ROOT`, `~/Android/Sdk`, `/opt/android-sdk`, or `/usr/lib/android-sdk`)

### Optional
- `readelf` or `file` — optional fallback for ABI detection (built-in pure-Python ELF header parser handles ABI, `DT_NEEDED`, and `PT_LOAD` `p_align` checks automatically)
- `patchelf` or Python `lief` — required for `--target elf` (ELF `DT_NEEDED` injection; `--elf-backend auto|patchelf|lief` verifies `PT_LOAD` page alignment post-patch)
- `bundletool` — required for `.aab` inputs (`--bundletool PATH`, `PATH`, `$PWD`, or cache)
- `node` — runs `node --check` on the combined JavaScript payload before rebuilding in script mode
- `adb` — required for `--from-device` pulling and `--adb` device handoff (uninstall, install, launch, port forwarding)
- `frida` / `frida-portal` — for attaching to `listen` or `connect` gadgets (interactive `adb` handoff can launch `frida` directly)

> **Automatic downloads, integrity verification & caching:** If not already present in the current directory or cache (`~/.cache/frida-injector`, override with `FRIDA_INJECTOR_CACHE`), the script automatically downloads `apktool_*.jar` from Bitbucket (`iBotPeaches/apktool/downloads`) and the requested Frida Gadget `.so.xz` binaries from GitHub (`frida/frida/releases`) for each target ABI. Downloads verify GitHub release SHA-256 `digest`s when supplied, JAR/`xz` integrity, and optional `--apktool-sha256` / `--gadget-sha256` pins. Pass `--offline` to require local/cached artifacts only, and `--apktool-version VER` to pin `apktool`. A distro-installed `apktool` in `PATH` is intentionally skipped because it is often outdated.

## Quick Start

### Interactive Mode

Run without arguments from the directory containing your target APK/bundle (and optional `.js` scripts or keystores):

```bash
chmod +x frida_apk_injector.sh
./frida_apk_injector.sh
```

The interactive flow guides you through selecting the APK, Gadget source, injection mode (and scripts), an optional **Advanced options** menu (press `Enter` or `c` to keep defaults), a build-plan confirmation, and keystore selection/generation.

### Scriptable / CLI Examples

```bash
# Non-interactive script injection with keystore password from an env var
KS_PASS='secret' ./frida_apk_injector.sh app.apk -y \
  --mode script --scripts bypass.js \
  --ks my.keystore --ks-pass env:KS_PASS

# Stealth defaults + ContentProvider injection + arm64-v8a only + compressed gadget
./frida_apk_injector.sh app.apk \
  --stealth --target provider \
  --abis arm64-v8a --compress gadget

# Fast no-apktool ELF DT_NEEDED injection (direct ZIP + binary AXML extractNativeLibs patch)
./frida_apk_injector.sh app.xapk \
  --target elf --fast-elf --elf-target libflutter.so

# Pull base + splits from device, configure live-reload script-directory mode, reinstall
./frida_apk_injector.sh --from-device com.example.app -y \
  --script-dir /data/local/tmp/frida-scripts --on-change reload --adb

# Offline mode using cached/local artifacts and explicit 16 KB page alignment
./frida_apk_injector.sh app.apk -y --offline --page-align 16 --apktool-version 2.11.1

# Batch inject multiple APKs in listen mode with a random high port
./frida_apk_injector.sh --apk a.apk --apk b.apk -y \
  --mode listen --port auto \
  --ks debug.keystore --ks-pass android

# Built-in SSL unpinning + original-signature bypass + adb handoff
./frida_apk_injector.sh app.apk -y \
  --mode script --builtin ssl,sig --adb
```

Output is saved by default as `<name>-frida-listen.<ext>` or `<name>-frida-script.<ext>` in the current directory (configurable via `--out`).

## Modes & Gadget Configuration

### 1. Listen / Normal Mode (`--mode listen`, default)

Supports two Frida Gadget interaction types:

- **Listen (`--interaction listen`, default):** Gadget listens on `--bind` (default `127.0.0.1`; use `0.0.0.0` for all interfaces) and `--port` (default `27043`, or `auto` for a random high port in `30000–60999` excluding `27042`/`27043`) with `--on-load wait|resume` (default `wait`, pausing startup until a client attaches):
  ```bash
  adb forward tcp:27043 tcp:27043
  frida -H 127.0.0.1:27043 -n Gadget -l your_script.js
  ```
- **Connect-back (`--interaction connect`):** Gadget connects outbound to `--connect-host HOST` and `--connect-port PORT` (default `27042`) with `--on-load wait|resume` — useful when `adb forward` is unavailable:
  ```bash
  frida-portal --cluster-endpoint=0.0.0.0:27052 --control-endpoint=0.0.0.0:27042
  frida -H <host>:27042 -n Gadget -l your_script.js
  ```

- **Script-directory / live-reload mode (`--interaction script-dir` / `--script-dir PATH`):** Configures Gadget with `"type": "script-directory"` and optional `--on-change reload|ignore` so you can `adb push` updated scripts to the device without rebuilding or re-signing the APK.
- **`--on-change reload|ignore` in script mode:** Also supported on `"type": "script"` configs.

### 2. Script Mode (`--mode script`)

Embeds one or more JavaScript payloads as `<lib-base>.script.so` and configures Gadget with `"interaction": { "type": "script", "path": "<lib-base>.script.so" }` so they execute automatically on launch.

- **Multi-script bundling:** A single script is copied verbatim. Multiple scripts are combined into one payload in your chosen load order, with UTF-8 BOM stripping and each script wrapped in an IIFE (`;(function () { ... }).call(this);`) so top-level declarations do not collide.
- **Deduplication & ordering:** Scripts are deduplicated by SHA-256 hash. In interactive mode, you can pick scripts by number (`1 3` or `1,3`), select all (`a`), enter a manual path (`0`), open the built-in library (`l`), add more in a loop, and reorder the load order.
- **Syntax check:** If `node` is available, the final payload is checked with `node --check` before rebuilding.
- Watch execution logs with:
  ```bash
  adb logcat | grep -i frida
  ```

### Built-in Script Library (`--builtin` / interactive `l` or Advanced menu `6`)

Available in script mode (added in order before any `--scripts`):

| Key | Description |
| --- | --- |
| `generic` | Loads `generic_root_frida_bypass.js` from the current directory or next to `frida_apk_injector.sh` (if present). |
| `ssl` | Hooks Android Conscrypt `TrustManagerImpl`, `sun.security.ssl.X509TrustManagerImpl`, OkHttp3 `CertificatePinner`, and `SSLContext.init()` (injecting a trust-all `X509TrustManager`), plus best-effort native BoringSSL hooks (`SSL_get_verify_result`, `X509_verify_cert`) for apps such as Flutter/Dart. |
| `sig` | Extracts each target APK's **original** signing certificate (APK Signature Scheme v2/v3/v3.1) and embeds it per APK, hooking `SigningInfo`, `PackageManager.getPackageInfo`, and `PackageManager.getPackageArchiveInfo` to return the original certificate after re-signing. |

### Stealth / Custom Naming (`--stealth`, `--lib-name`, `--class-name`, `--provider-name`, `--authority`, `--nsc-name`)

By default the Gadget is named `libfrida-gadget.so` and generated classes/resources use `FridaApplication`, `FridaProvider`, `<pkg>.fridainject`, and `frida_network_security_config`. Passing `--stealth` switches all defaults to harmless names (`libcore-runtime.so`, `CoreAppDelegate`, `CoreInitProvider`, `<pkg>.coreinit`, `network_sec_cfg`) unless overridden individually:
- `--lib-name libcore-helper.so` (or `core-helper`, normalized to `lib[A-Za-z0-9_-]+.so`): renames Gadget, `.config.so`, `.script.so`, `System.loadLibrary(...)`, and `DT_NEEDED`.
- `--class-name NAME`: wrapper `Application` class name.
- `--provider-name NAME` / `--authority NAME`: `ContentProvider` class name and authority.
- `--nsc-name NAME`: `res/xml/<name>.xml` resource name when creating a new network security config (existing app NSC files are merged in place to preserve domain rules).

### Resilience & Fast-Path Options
- **`apktool` XML & multidex hardening:** `AndroidManifest.xml` is parsed with `xml.etree.ElementTree` (preserving namespaces, multiline tags, and custom attribute ordering). Generated classes are written to a new `smali_classesN/` directory by default to avoid 65K DEX method-limit overflow (`--same-dex` reverts to `smali/`). Wrapping a `final` `Application` subclass automatically strips the `final` modifier.
- **`--fast-elf` (no-`apktool` path):** For `--target elf` without manifest flag edits, patches `android:extractNativeLibs="true"` directly in binary AXML, rewrites the APK/split ZIP directly, patches `DT_NEEDED`, and verifies `PT_LOAD` alignment — skipping `apktool` entirely (falls back to `apktool` if needed).
- **`--no-res` / `--use-aapt2`:** Passes `-r` to `apktool d` (supported for `--target elf` and `--target launcher` via binary AXML patching) or `--use-aapt2` to `apktool b`.

## Injection Targets (`--target`)

| Target | Behavior |
| --- | --- |
| `launcher` *(default)* | Locates the `MAIN`/`LAUNCHER` `<activity>` or `<activity-alias>` in `AndroidManifest.xml` and injects a `try/catch (Throwable)`-wrapped `System.loadLibrary(...)` into its `<clinit>` (patching an existing `<clinit>` and ensuring ≥ 2 locals/registers, or adding a new `<clinit>`). |
| `application` | Generates `<pkg>.FridaApplication` extending the app's original `Application` class (or `android.app.Application`), loads the Gadget in `attachBaseContext()` before calling `super`, and updates `<application android:name="...">`. |
| `provider` | Generates `<pkg>.FridaProvider` extending `ContentProvider`, loads the Gadget in its constructor (running before `Application.onCreate()`), and registers a non-exported `<provider>` with authority `<pkg>.fridainject`. |
| `both` | Combines `application` + `provider`. |
| `auto` | Uses `launcher` if a `MAIN`/`LAUNCHER` activity is found, otherwise falls back to `application`. |
| `elf` | Uses `patchelf --add-needed` to add the Gadget to a native library's ELF `DT_NEEDED` list — no `loadLibrary` string is added to `classes*.dex`. Targets `--elf-target LIB`, or automatically picks `libflutter.so` if present, else the first non-gadget `.so`. Cannot be combined with Java targets. |

Comma-separated Java targets are supported (for example `--target launcher,provider`).

### Idempotent Re-injection

Re-running the injector on an already-patched APK cleans up previous injections automatically:
- Removes any previous `FridaApplication` wrapper smali and restores the original `android:name` superclass.
- Removes any previous `FridaProvider` manifest entry and smali.
- Removes previous `libfrida-gadget*` and `<lib-name>*` files across all `lib/<abi>/` folders.
- Skips duplicating existing `<clinit>` `loadLibrary` calls or ELF `DT_NEEDED` entries (and removes stale `libfrida-gadget.so` `DT_NEEDED` entries when renaming).

## Split Bundles, ABIs & Compression

### Split APK Bundles (`.xapk`, `.apks`, `.apkm`, `.zip`) & `.aab`
- For `.aab` inputs, converts to `.apks` via `bundletool build-apks` (`--bundletool PATH`, `PATH`, `$PWD`, or cache).
- Extracts the bundle, identifies `base.apk`, and scans **all** splits plus `base.apk` for `lib/<abi>/*.so`.
- When native libraries live inside an ABI split (e.g. `split_config.arm64_v8a.apk`), injects the Gadget/config/script and applies `DT_NEEDED` ELF patching directly inside that owning split APK (preserving compression rules, zipaligning modified splits, and removing stale signatures/gadgets).
- Re-signs `base.apk` and all split APKs with the same keystore and repacks them into a bundle preserving the original extension (`.aab` outputs `.apks`).

### ABI Detection & Filtering (`--abis`)
- Inspects `lib/<abi>/` across the APK, **all** splits in a bundle, or `base/lib/<abi>/` in `.aab` for: `arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`.
- Defaults to `arm64-v8a` if no native libraries exist anywhere in the APK/bundle.
- Use `--abis arm64-v8a` (or a comma-separated list) to inject only a subset of ABIs.
- When using a local single-ABI Gadget (`--gadget` or selected from `$PWD`), only the matching ABI is injected (with an interactive confirmation or fallback if the APK doesn't already ship that ABI).

### Native Library Compression (`--compress`) & 16 KB Page Alignment (`--page-align`)
- `--compress none` *(default)* keeps native `.so` files stored/uncompressed; `gadget` deflates only the Gadget `.so`; `all` deflates all `.so` files.
- `--page-align auto` *(default)* uses `zipalign -P 16 -f 4` on build-tools 35+ for Android 15/16 16 KB page-size compatibility (falls back to `-p -f 4` on older build-tools). Override with `--page-align 16` or `--page-align 4`.
- Post-patch ELF `PT_LOAD` `p_align` congruency is verified automatically (with `--elf-backend auto` retrying via Python `lief` if `patchelf` degrades alignment and `lief` is installed).

## Manifest Patching & Pentest Flags

- **Always applied:** Sets `android:extractNativeLibs="true"` on `<application>` so Android extracts native libraries at install time.
- **Opt-in pentest flags** (CLI flags or Advanced menu option `4`):
  - `--debuggable` — sets `android:debuggable="true"`.
  - `--cleartext` — sets `android:usesCleartextTraffic="true"`.
  - `--user-ca` — merges `<certificates src="user" />` (and `system`, `cleartextTrafficPermitted="true"`) into any existing `networkSecurityConfig` XML (preserving `<domain-config>` rules), or creates `res/xml/<nsc-name>.xml` (`frida_network_security_config` by default, `network_sec_cfg` under `--stealth`).

## Signing, Preflight & Verification

### Keystore Selection & Generation
- Interactive mode lists `*.keystore`, `*.jks`, and `*.p12` files in the current directory, lets you enter a path manually (`0`), or generates a new 2048-bit RSA keystore valid for 10,000 days (`g`):
  - **debug** — alias `androiddebugkey`, store/key password `android` (`frida-debug.keystore`).
  - **release** — custom filename, alias, and password (minimum 6 characters).
- In non-interactive mode (`-y`/`--yes`) without `--ks`, automatically creates or reuses `./frida-debug.keystore`.

### Credential Security & Signing Preflight
- Prefer `--ks-pass env:VAR` and `--key-pass env:VAR` so passwords never appear in `ps` output; internally, passwords are always passed to `keytool` and `apksigner` via `env:`.
- Before decompiling/rebuilding, the script validates the keystore password with `keytool -list`, resolves/selects a `PrivateKeyEntry` alias, and runs a signing preflight against a tiny throw-away archive using `apksigner` to catch wrong keystore/key passwords or unusable aliases immediately.

### Post-Build Verification
Before and after signing, every APK is verified:
1. `unzip -tqq` archive integrity check.
2. Presence of `<lib-name>`, `<lib-base>.config.so`, and (in script mode) `<lib-base>.script.so` for every injected ABI.
3. JSON validity and `interaction.type` check on the embedded `.config.so`.
4. Presence of the `loadLibrary` name inside `classes*.dex` (Java targets) or the `DT_NEEDED` entry via `patchelf` (ELF target).
5. Compression method and byte size report for the injected Gadget.
6. `zipalign -p -f 4` alignment before signing and `zipalign -c -p 4` verification after signing.
7. `apksigner sign` with `--v4-signing-enabled false` (no `.idsig` sidecar files) followed by `apksigner verify --verbose --print-certs`.
8. Original vs. new signer certificate SHA-256 comparison (reads APK Signature Scheme v2/v3/v3.1 certificates directly, with `keytool` fallback for v1) and alerts when `adb uninstall` is required.

## Device Handoff (`--adb`)

Enable via `--adb` (or Advanced menu option `5`; disable with `--no-adb`; pick a specific device with `--serial SERIAL`):
1. Checks connected `adb` devices in `device` state.
2. If the new signing certificate SHA-256 differs from the original APK, offers/runs `adb uninstall <package>`.
3. Installs the output via `adb install -r` (single APK) or `adb install-multiple -r` (split bundle).
4. Launches the app (`am start` on the launcher activity, or `monkey` fallback).
5. Prints next steps:
   - **Listen mode:** runs `adb forward tcp:<port> tcp:<port>`, prints the `frida` attach command, and in interactive mode offers to launch `frida -H 127.0.0.1:<port> -n Gadget` right away if `frida` is installed.
   - **Connect mode:** prints the `frida-portal` and `frida` commands.
   - **Script mode:** prints the `adb logcat | grep -i frida` command.

## Automation, Profiles, Preflights & Logging

- **Advanced options menu (interactive):** Groups all v2 options into 6 categories — `1` Stealth & gadget config, `2` Injection target, `3` ABIs & compression, `4` Pentest manifest flags, `5` adb device handoff, `6` Built-in script library. Press `Enter` or `c` to keep defaults.
- **Disk space check:** Ensures at least `4 × total input size + 400 MB` of free space is available in the working directory before starting.
- **Dry run (`--dry-run`):** Resolves all inputs, prints the full build plan (and writes `--save-profile` if requested), then exits without building.
- **JSON profiles (`--profile FILE` / `--save-profile FILE`):** Persist and replay full configurations (APKs, mode, scripts, builtins, stealth settings, targets, ABIs, compression, keystore path/alias, manifest flags, adb settings, `keep_work`). Passwords are never saved to profiles. CLI flags override values loaded from a profile.
- **Batch processing:** Pass multiple APKs via repeatable `--apk FILE` or positional arguments. When processing multiple APKs (or when `--out` is a directory), outputs are written into `--out` as `<name>-frida-<mode>.<ext>`.
- **Run log:** Output is automatically logged to `./frida-injector-<YYYYMMDD-HHMMSS>.log` via `tee`. Override the path with `--log FILE` or disable with `--no-log`.
- **Debugging / work directory:** Temporary files live in `./.frida-inject.XXXXXX` and are removed automatically on exit. Pass `--keep-work` to preserve the directory (decoded smali, logs, intermediate APKs) for inspection.

## CLI Reference

| Flag | Description |
| --- | --- |
| `--apk FILE` | APK, split bundle (`.xapk`/`.apks`/`.apkm`/`.zip`), or `.aab` to inject; repeatable for batch mode (positional args also accepted). |
| `--from-device PKG` | Pull installed base + split APKs for `PKG` from a connected `adb` device and inject them. |
| `--target LIST` | `launcher` (default), `application`, `provider`, `both`, `auto`, `elf`, or comma-separated Java targets (e.g. `launcher,provider`). |
| `--elf-target LIB` | Native `.so` to patch with `DT_NEEDED` when `--target elf` (default: `libflutter.so` if present, else first `.so`). |
| `--elf-backend MODE` | `auto` (default), `patchelf`, or `lief` (with post-patch `PT_LOAD` alignment verification). |
| `--fast-elf` | Skip `apktool` for `--target elf` via direct ZIP + binary AXML `extractNativeLibs` patch. |
| `--stealth` | Switch default lib, wrapper class, provider class, authority, and NSC name to harmless defaults. |
| `--lib-name NAME` | Gadget library name (default: `libfrida-gadget.so`; `libcore-runtime.so` under `--stealth`). |
| `--class-name NAME` | Wrapper `Application` simple class name. |
| `--provider-name NAME` | `ContentProvider` simple class name. |
| `--authority NAME` | `ContentProvider` authority. |
| `--nsc-name NAME` | `network_security_config` resource name. |
| `--mode MODE` | `listen` (default; aliases `normal`, `n`) or `script` (alias `s`). |
| `--interaction TYPE` | `listen` (default), `connect`, or `script-dir` (`script-directory`). |
| `--script-dir PATH` | Remote directory for `--interaction script-dir` (live reload via `adb push`). |
| `--on-change MODE` | `reload` or `ignore` for `script` / `script-directory` configs. |
| `--bind ADDR` | Listen bind address (default: `127.0.0.1`). |
| `--port N\|auto` | Listen port (default: `27043`; `auto` picks a random high port). |
| `--on-load wait\|resume` | Gadget `on_load` behavior (default: `wait`). |
| `--connect-host HOST` | Target host for `--interaction connect`. |
| `--connect-port N` | Target port for `--interaction connect` (default: `27042`). |
| `--scripts a.js,b.js` | Comma-separated JS scripts to embed in script mode (order kept, deduped by SHA-256). |
| `--builtin LIST` | Comma-separated built-in scripts for script mode: `generic`, `ssl`, `sig` (prepended before `--scripts`). |
| `--gadget FILE` | Use a specific local Frida Gadget `.so` (single ABI). |
| `--frida-version VER` | Pin Frida Gadget version to download instead of latest GitHub release. |
| `--gadget-sha256 HEX` | Pin expected SHA-256 for downloaded Gadget `.so.xz` / `.so`. |
| `--apktool-version VER` | Pin `apktool_VER.jar` version. |
| `--apktool-sha256 HEX` | Pin expected SHA-256 for downloaded `apktool` JAR. |
| `--bundletool PATH` | Path to `bundletool` JAR or wrapper (for `.aab` inputs). |
| `--offline` | Disable all network access; require local/cached `apktool` and Gadget files. |
| `--abis LIST` | Comma-separated ABI subset to inject (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`; default: all APK/bundle ABIs). |
| `--compress MODE` | Native `.so` compression: `none` (default), `gadget`, or `all`. |
| `--page-align 4\|16\|auto` | `zipalign` page alignment for `.so` files (`auto` uses `-P 16` on build-tools 35+, else `-p`). |
| `--no-res` | Pass `-r` to `apktool d` (supported with `elf` and `launcher` targets via binary AXML patch). |
| `--use-aapt2` | Pass `--use-aapt2` to `apktool b`. |
| `--same-dex` | Write generated classes to `smali/` instead of a new `smali_classesN/`. |
| `--ks FILE` | Signing keystore (`.keystore`, `.jks`, `.p12`). |
| `--ks-pass PASS\|env:VAR` | Keystore password (`env:VAR` recommended). |
| `--alias NAME` | Key alias inside the keystore. |
| `--key-pass PASS\|env:VAR` | Key password (defaults to keystore password). |
| `--out PATH` | Output file path (single APK) or directory (batch). |
| `--debuggable` | Set `android:debuggable="true"`. |
| `--cleartext` | Set `android:usesCleartextTraffic="true"`. |
| `--user-ca` | Add or merge `networkSecurityConfig` trusting user-installed CAs. |
| `--adb` / `--no-adb` | Enable or disable `adb` device handoff. |
| `--serial SERIAL` | Target `adb` device serial (for multi-device setups). |
| `-y`, `--yes` | Non-interactive mode using defaults (auto-generates debug keystore if `--ks` omitted). |
| `--dry-run` | Resolve settings, print build plan (and save profile if set), and exit without building. |
| `--keep-work` | Keep the temporary `.frida-inject.*` working directory after exit. |
| `--log FILE` / `--no-log` | Set custom run log path or disable logging. |
| `--profile FILE` | Load settings from a JSON profile. |
| `--save-profile FILE` | Save resolved settings to a JSON profile (passwords excluded). |
| `--dump-helpers DIR` | Write embedded Python helper scripts to `DIR` and exit (used by unit tests). |
| `-h`, `--help` | Show CLI usage help. |
| `--version` | Show script version (`2.1.0`). |

## Testing & CI

```bash
bash -n frida_apk_injector.sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
bash tests/smoke_test.sh
```

GitHub Actions (`.github/workflows/ci.yml`) runs `bash -n`, `shellcheck -S error`, the Python helper unit tests, and the CLI smoke test on pushes and pull requests.

## Rust Port

A standalone Rust port is located at `/home/osama/RustroverProjects/FridaGadgetInjector` (ready to open in RustRover IDE).

### Environment Variables

| Variable | Purpose |
| --- | --- |
| `FRIDA_INJECTOR_CACHE` | Override cache directory for `apktool` and Gadget downloads (default: `~/.cache/frida-injector`). |
| `GITHUB_TOKEN` | Bearer token for GitHub API/release requests to avoid API rate limits. |
| `ANDROID_HOME` / `ANDROID_SDK_ROOT` | Searched for Android `build-tools` (`zipalign`, `apksigner`) if not in `PATH`. |
| *(custom)* | Referenced via `--ks-pass env:VAR` and `--key-pass env:VAR`. |

## End-to-End Pipeline

For each input APK or split bundle, the script performs:

1. **Tool & preflight checks:** Validates dependencies, resolves/downloads `apktool`, checks free disk space, resolves/downloads Frida Gadget(s), and preflights signing credentials before building.
2. **Bundle extraction & inspection:** Extracts split bundles if needed, detects target ABIs (defaulting to `arm64-v8a`), captures the original signer certificate SHA-256 and DER bytes, and detects existing Gadget artifacts for clean re-injection.
3. **Payload preparation:** Generates and validates the Gadget config JSON; in script mode, injects per-APK original cert data for `sig` bypass, wraps multiple scripts in IIFEs, and runs `node --check` if available.
4. **Decompile & patch:** Decompiles with `apktool`, removes any prior wrapper/provider injection, sets `extractNativeLibs="true"` and opt-in pentest flags, and applies the chosen Java target(s) (`launcher`, `application`, `provider`).
5. **Inject & configure native libs:** Copies `<lib-name>`, `<lib-base>.config.so`, and (in script mode) `<lib-base>.script.so` into `lib/<abi>/`, applies `patchelf --add-needed` in `elf` mode, and updates `apktool.yml` `doNotCompress` according to `--compress`.
6. **Rebuild, verify, align & sign:** Rebuilds with `apktool`, runs post-build integrity/content/DEX/ELF assertions, zipaligns (`-p -f 4`), signs with `apksigner` (v4 disabled), verifies signature and alignment, repacks and re-signs split APKs for bundles, and prints the summary (size, SHA-256, signer diff, and install/attach commands).
7. **Device handoff (optional):** Uninstalls on signature mismatch, installs, launches, forwards ports, and offers to attach via `frida`.
