# Frida APK Injector

Interactive Bash script ([`frida_apk_injector.sh`](frida_apk_injector.sh)) that patches an Android APK with [Frida Gadget](https://frida.re/docs/gadget/), rebuilds, zipaligns, signs, and verifies it.

## Requirements

- `bash`, `java`, `python3`, `curl`, `unzip`, `xz`, `keytool`
- `readelf` or `file` (for ABI detection)
- Android SDK build-tools: `zipalign` and `apksigner` (in `PATH` or `$ANDROID_HOME/build-tools/*`)

> `apktool_*.jar` (from Bitbucket) and the latest Frida Gadget `.so` files (from GitHub) are automatically downloaded into the current directory if not already present.

## Usage

Run the script from the directory containing your target `.apk` (and optional `.js` scripts / keystores):

```bash
chmod +x frida_apk_injector.sh
./frida_apk_injector.sh
```

Output is saved as `<name>-frida-listen.apk` or `<name>-frida-script.apk`.

## Modes

1. **Normal (`listen`)** — Gadget listens on `127.0.0.1:<port>` (default `27043`) with `on_load: "wait"`. The app pauses on startup until you attach:
   ```bash
   adb forward tcp:27043 tcp:27043
   frida -H 127.0.0.1:27043 -n Gadget -l script.js
   ```
2. **Script (`script`)** — Embeds one or more `.js` scripts (wrapped in IIFEs in your chosen load order when multiple are selected) so Gadget executes them automatically on launch. Watch logs with:
   ```bash
   adb logcat | grep -i frida
   ```

## What It Does

1. Selects an APK and detects its native ABIs (defaults to `arm64-v8a` if none).
2. Resolves local `apktool*.jar` and Frida Gadget `.so`, or downloads the latest versions.
3. Decompiles the APK with `apktool`.
4. Sets `android:extractNativeLibs="true"` in `AndroidManifest.xml`.
5. Injects `System.loadLibrary("frida-gadget")` (wrapped in `try/catch`) into the launcher activity's `<clinit>`.
6. Copies `libfrida-gadget.so`, `libfrida-gadget.config.so` (and `libfrida-gadget.script.so` in script mode) into `lib/<abi>/`.
7. Rebuilds, `zipalign`s, signs with an existing or newly generated debug/release keystore via `apksigner`, and verifies the final APK.

## Debugging

Set `KEEP_WORK=1` to preserve the temporary `.frida-inject.*` working directory after exit:

```bash
KEEP_WORK=1 ./frida_apk_injector.sh
```
