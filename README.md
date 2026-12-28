# Frida Gadget Injector

Interactive and CLI-scriptable tool (**v2.1.0**) that injects [Frida Gadget](https://frida.re/docs/gadget/) into Android APKs, split APK bundles (`.apk`, `.xapk`, `.apks`, `.apkm`, `.zip`), and Android App Bundles (`.aab` via `bundletool`), rebuilds, zipaligns (auto 16 KB page alignment on build-tools 35+), signs, verifies, and optionally pulls from / deploys to a connected device over `adb`.

This repository provides **two implementations with full CLI & feature parity**:

| Implementation | Entrypoint | Best for |
| --- | --- | --- |
| **Rust CLI** | `frida-gadget-injector` ([`Cargo.toml`](Cargo.toml), [`src/`](src/)) | Cross-platform (Linux, macOS, Windows), single native binary, no `bash`/`python3`/`curl`/`unzip`/`readelf` needed, pure-Rust binary AXML / ELF / APK Signature v2-v3.1 parsing. |
| **Bash Script** | [`frida_apk_injector.sh`](frida_apk_injector.sh) | Zero-build single-file script on Linux/macOS that you can run or customize directly without a Rust toolchain. |

---

## Requirements

### Rust CLI (`frida-gadget-injector`)
- **Required for full Java/smali rebuild & signing:** `java`, `keytool`, `zipalign`, `apksigner` (Android SDK `build-tools`, located via `PATH`, `$ANDROID_HOME`, `$ANDROID_SDK_ROOT`, `~/Android/Sdk`, `/opt/android-sdk`, or `/usr/lib/android-sdk`).
- **Built-in (pure Rust — not required externally):** `bash`, `python3`, `curl`, `unzip`, `readelf`, `sha256sum`.
- **Optional:** `xz` (for decompressing downloaded `.so.xz` Frida Gadgets), `patchelf` or Python `lief` (`--target elf`), `bundletool` (`.aab`), `node` (`node --check`), `adb` (`--from-device` / `--adb`), `frida` / `frida-portal`.

### Bash Script (`frida_apk_injector.sh`)
- **Required:** `bash` 4+, `java`, `python3`, `curl`, `unzip`, `xz`, `keytool`, `sha256sum`, and Android SDK `build-tools` (`zipalign`, `apksigner`).
- **Optional:** `patchelf` or Python `lief` (`--target elf`), `bundletool` (`.aab`), `node` (`node --check`), `adb` (`--from-device` / `--adb`), `frida` / `frida-portal`, `readelf` / `file` (fallback only; built-in pure-Python ELF parser handles ABI, `DT_NEEDED`, and `PT_LOAD` `p_align` checks).

> **Automatic downloads, integrity verification & caching:** If not already present in the current directory or cache (`~/.cache/frida-injector`, override with `FRIDA_INJECTOR_CACHE`), both tools automatically download `apktool_*.jar` from Bitbucket (`iBotPeaches/apktool/downloads`) and the requested Frida Gadget `.so.xz` binaries from GitHub (`frida/frida/releases`) for each target ABI. Downloads verify GitHub release SHA-256 `digest`s when supplied, JAR/`xz` integrity, and optional `--apktool-sha256` / `--gadget-sha256` pins. Pass `--offline` to require local/cached artifacts only, and `--apktool-version VER` to pin `apktool`. A distro-installed `apktool` in `PATH` is intentionally skipped because it is often outdated.

---

## Quick Start

### Option 1: Rust CLI

Build from source (requires Rust 1.80+):

```bash
cargo build --release
./target/release/frida-gadget-injector
```

Or install directly onto your `PATH`:

```bash
cargo install --path .
frida-gadget-injector
```

### Option 2: Standalone Bash Script

Run directly without building:

```bash
chmod +x frida_apk_injector.sh
./frida_apk_injector.sh
```

In both versions, running without arguments launches an **interactive wizard** covering APK selection, Gadget source, mode/scripts, an optional **Advanced options** menu (press `Enter` or `c` to keep defaults), build-plan confirmation, and keystore selection/generation.

### CLI Examples

*(Examples below use `frida-gadget-injector`; replace with `./frida_apk_injector.sh` to run the Bash version with identical flags.)*

```bash
# Non-interactive script injection with keystore password from an env var
KS_PASS='secret' frida-gadget-injector app.apk -y \
  --mode script --scripts bypass.js \
  --ks my.keystore --ks-pass env:KS_PASS

# Stealth defaults + ContentProvider injection + arm64-v8a only + compressed gadget
frida-gadget-injector app.apk \
  --stealth --target provider \
  --abis arm64-v8a --compress gadget

# Fast no-apktool ELF DT_NEEDED injection on a split bundle (direct ZIP + binary AXML patch)
frida-gadget-injector app.xapk \
  --target elf --fast-elf --elf-target libflutter.so

# Pull base + splits from device, configure live-reload script-directory mode, reinstall
frida-gadget-injector --from-device com.example.app -y \
  --script-dir /data/local/tmp/frida-scripts --on-change reload --adb

# Offline mode using cached/local artifacts and explicit 16 KB page alignment
frida-gadget-injector app.apk -y --offline --page-align 16 --apktool-version 2.11.1

# Batch inject multiple APKs in listen mode with a random high port
frida-gadget-injector --apk a.apk --apk b.apk -y \
  --mode listen --port auto \
  --ks debug.keystore --ks-pass android

# Built-in SSL unpinning + original-signature bypass + adb handoff
frida-gadget-injector app.apk -y \
  --mode script --builtin ssl,sig --adb
```

Output is saved by default as `<name>-frida-listen.<ext>` or `<name>-frida-script.<ext>` in the current directory (configurable via `--out`).

---

## Modes & Gadget Configuration

### 1. Listen / Normal Mode (`--mode listen`, default)

Supports three Frida Gadget interaction types:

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
- **Script-directory / live-reload (`--interaction script-dir` / `--script-dir PATH`):** Configures Gadget with `"type": "script-directory"` and optional `--on-change reload|ignore` so you can `adb push` updated scripts to the device without rebuilding or re-signing the APK.

### 2. Script Mode (`--mode script`)

Embeds one or more JavaScript payloads as `<lib-base>.script.so` and configures Gadget with `"interaction": { "type": "script", "path": "<lib-base>.script.so" }` (plus optional `--on-change reload|ignore`) so they execute automatically on launch.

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
| `generic` | Loads `generic_root_frida_bypass.js` from the current directory or next to the binary/script (if present). |
| `ssl` | Hooks Android Conscrypt `TrustManagerImpl`, `sun.security.ssl.X509TrustManagerImpl`, OkHttp3 `CertificatePinner`, and `SSLContext.init()` (injecting a trust-all `X509TrustManager`), plus best-effort native BoringSSL hooks (`SSL_get_verify_result`, `X509_verify_cert`) for apps such as Flutter/Dart. |
| `sig` | Extracts each target APK's **original** signing certificate (APK Signature Scheme v2/v3/v3.1) and embeds it per APK, hooking `SigningInfo`, `PackageManager.getPackageInfo`, and `PackageManager.getPackageArchiveInfo` to return the original certificate after re-signing. |

### Stealth / Custom Naming (`--stealth`, `--lib-name`, `--class-name`, `--provider-name`, `--authority`, `--nsc-name`)

By default the Gadget is named `libfrida-gadget.so` and generated classes/resources use `FridaApplication`, `FridaProvider`, `<pkg>.fridainject`, and `frida_network_security_config`. Passing `--stealth` switches all defaults to harmless names (`libcore-runtime.so`, `CoreAppDelegate`, `CoreInitProvider`, `<pkg>.coreinit`, `network_sec_cfg`) unless overridden individually:
- `--lib-name libcore-helper.so` (or `core-helper`, normalized to `lib[A-Za-z0-9_-]+.so`): renames Gadget, `.config.so`, `.script.so`, `System.loadLibrary(...)`, and `DT_NEEDED`.
- `--class-name NAME`: wrapper `Application` class name.
- `--provider-name NAME` / `--authority NAME`: `ContentProvider` class name and authority.
- `--nsc-name NAME`: `res/xml/<name>.xml` resource name when creating a new network security config (existing app NSC files are merged in place to preserve domain rules).

### Resilience & Fast-Path Options
- **`apktool` XML & multidex hardening:** `AndroidManifest.xml` is parsed with namespace-aware XML parsers (`quick-xml` in Rust, `xml.etree.ElementTree` in Bash). Generated classes are written to a new `smali_classesN/` directory by default to avoid 65K DEX method-limit overflow (`--same-dex` reverts to `smali/`). Wrapping a `final` `Application` subclass automatically strips the `final` modifier.
- **`--fast-elf` (no-`apktool` path):** For `--target elf` without manifest flag edits, patches `android:extractNativeLibs="true"` directly in binary AXML, rewrites the APK/split ZIP directly, patches `DT_NEEDED`, and verifies `PT_LOAD` alignment — skipping `apktool` entirely (falls back to `apktool` if needed).
- **`--no-res` / `--use-aapt2`:** Passes `-r` to `apktool d` (supported for `--target elf` and `--target launcher` via binary AXML patching) or `--use-aapt2` to `apktool b`.

---

## Injection Targets (`--target`)

| Target | Behavior |
| --- | --- |
| `launcher` *(default)* | Locates the `MAIN`/`LAUNCHER` `<activity>` or `<activity-alias>` in `AndroidManifest.xml` and injects a `try/catch (Throwable)`-wrapped `System.loadLibrary(...)` into its `<clinit>` (patching an existing `<clinit>` and ensuring ≥ 2 locals/registers, or adding a new `<clinit>`). |
| `application` | Generates `<pkg>.FridaApplication` (or `--class-name`) extending the app's original `Application` class (or `android.app.Application`), loads the Gadget in `attachBaseContext()` before calling `super`, and updates `<application android:name="...">`. |
| `provider` | Generates `<pkg>.FridaProvider` (or `--provider-name`) extending `ContentProvider`, loads the Gadget in its constructor (running before `Application.onCreate()`), and registers a non-exported `<provider>` with authority `<pkg>.fridainject` (or `--authority`). |
| `both` | Combines `application` + `provider`. |
| `auto` | Uses `launcher` if a `MAIN`/`LAUNCHER` activity is found, otherwise falls back to `application`. |
| `elf` | Uses `patchelf --add-needed` (or Python `lief`) to add the Gadget to a native library's ELF `DT_NEEDED` list — no `loadLibrary` string is added to `classes*.dex`. Targets `--elf-target LIB`, or automatically picks `libflutter.so` if present, else the first non-gadget `.so`. Cannot be combined with Java targets. |

Comma-separated Java targets are supported (for example `--target launcher,provider`).

### Idempotent Re-injection

Re-running the injector on an already-patched APK cleans up previous injections automatically:
- Removes any previous wrapper `Application` smali (both configured and legacy `FridaApplication`) and restores the original `android:name` superclass.
- Removes any previous injected `ContentProvider` manifest entry and smali (both configured and legacy `FridaProvider`).
- Removes previous `libfrida-gadget*` and `<lib-name>*` files across all `lib/<abi>/` folders.
- Skips duplicating existing `<clinit>` `loadLibrary` calls or ELF `DT_NEEDED` entries (and removes stale `libfrida-gadget.so` `DT_NEEDED` entries when renaming).

---

## Split Bundles, ABIs, Compression & 16 KB Alignment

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

---

## Manifest Patching, Signing & Device Handoff

### Manifest Patching & Pentest Flags
- **Always applied:** Sets `android:extractNativeLibs="true"` on `<application>` so Android extracts native libraries at install time.
- **Opt-in pentest flags** (CLI flags or Advanced menu option `4`):
  - `--debuggable` — sets `android:debuggable="true"`.
  - `--cleartext` — sets `android:usesCleartextTraffic="true"`.
  - `--user-ca` — merges `<certificates src="user" />` (and `system`, `cleartextTrafficPermitted="true"`) into any existing `networkSecurityConfig` XML (preserving `<domain-config>` rules), or creates `res/xml/<nsc-name>.xml`.

### Signing, Preflight & Verification
- Supports existing `.keystore`, `.jks`, and `.p12` files or generates a new 2048-bit RSA keystore (valid 10,000 days). Non-interactive (`-y`) runs without `--ks` auto-create or reuse `./frida-debug.keystore`.
- Prefer `--ks-pass env:VAR` and `--key-pass env:VAR` so passwords never appear in `ps`; internally, credentials are passed to `keytool` and `apksigner` via `env:`.
- Preflights keystore credentials and alias before decompiling/rebuilding.
- Verifies archive integrity, injected `.so`/`.config.so`/`.script.so` entries, Gadget JSON schema, `loadLibrary` in `classes*.dex` (or `DT_NEEDED` in ELF), `zipalign -c`, `apksigner verify --verbose --print-certs`, and original vs. new signer certificate SHA-256.

### Device Handoff (`--adb`)
Enable via `--adb` (or Advanced menu option `5`; pick a device with `--serial SERIAL`):
1. Checks connected `adb` devices in `device` state.
2. Offers/runs `adb uninstall <package>` when the signer certificate SHA-256 changed.
3. Installs via `adb install -r` (single APK) or `adb install-multiple -r` (split bundle).
4. Launches the app (`am start` or `monkey` fallback) and prints / runs `adb forward` + `frida` or `adb logcat` next steps.

---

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
| `--profile FILE` | Load settings from a JSON profile (passwords are never saved). |
| `--save-profile FILE` | Save resolved settings to a JSON profile. |
| `--dump-helpers DIR` | *(Bash script only)* Write embedded Python helper scripts to `DIR` and exit (used by unit tests). |
| `-h`, `--help` | Show CLI usage help. |
| `-V`, `--version` | Show version (`2.1.0`). |

### Environment Variables

| Variable | Purpose |
| --- | --- |
| `FRIDA_INJECTOR_CACHE` | Override cache directory for `apktool` and Gadget downloads (default: `~/.cache/frida-injector`). |
| `GITHUB_TOKEN` | Bearer token for GitHub API/release requests to avoid API rate limits. |
| `ANDROID_HOME` / `ANDROID_SDK_ROOT` | Searched for Android `build-tools` (`zipalign`, `apksigner`) if not in `PATH`. |
| *(custom)* | Referenced via `--ks-pass env:VAR` and `--key-pass env:VAR`. |

---

## Testing & CI

### Rust Tests
```bash
cargo test --locked
cargo build --release --locked
```

### Bash Script Tests
```bash
bash -n frida_apk_injector.sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
bash tests/smoke_test.sh
```

GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs both `test-rust` (Ubuntu, macOS, Windows) and `test-shell` (`bash -n`, `shellcheck -S error`, Python helper unit tests, and CLI smoke tests) on pushes and pull requests.
