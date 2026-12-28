use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const BUILTIN_SSL_JS: &str = r#"/* Built-in SSL unpinning payload (Java TrustManagers/OkHttp + best-effort native BoringSSL hooks). */
(function () {
  'use strict';
  function log(m) { try { console.log('[ssl-unpin] ' + m); } catch (e) {} }
  if (typeof Java === 'undefined') { log('Java bridge not available'); return; }
  Java.perform(function () {
    try {
      var TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
      ['checkTrustedRecursive', 'checkTrusted'].forEach(function (m) {
        try { TMI[m].overloads.forEach(function (ov) { ov.implementation = function () { log('TrustManagerImpl.' + m + '() bypassed'); return Java.use('java.util.ArrayList').$new(); }; }); } catch (e) {}
      });
      ['checkServerTrusted', 'verifyChain'].forEach(function (m) {
        try { TMI[m].overloads.forEach(function (ov) { ov.implementation = function () { log('TrustManagerImpl.' + m + '() bypassed'); }; }); } catch (e) {}
      });
    } catch (e) {}
    try {
      var SunTMI = Java.use('sun.security.ssl.X509TrustManagerImpl');
      SunTMI.checkServerTrusted.overloads.forEach(function (ov) { ov.implementation = function () { log('X509TrustManagerImpl.checkServerTrusted() bypassed'); }; });
    } catch (e) {}
    try {
      var Pinner = Java.use('okhttp3.CertificatePinner');
      Pinner.check.overloads.forEach(function (ov) { ov.implementation = function () { log('OkHttp CertificatePinner.check() bypassed'); }; });
    } catch (e) {}
    try {
      var X509TM = Java.use('javax.net.ssl.X509TrustManager');
      var TrustAll = Java.registerClass({
        name: 'com.fgi.TrustAllManager',
        implements: [X509TM],
        methods: { checkClientTrusted: function () {}, checkServerTrusted: function () {}, getAcceptedIssuers: function () { return []; } }
      });
      var SSLContext = Java.use('javax.net.ssl.SSLContext');
      SSLContext.init.overloads.forEach(function (ov) {
        if (ov.argumentTypes.length !== 3) { return; }
        try { ov.implementation = function (km, tm, sr) { return ov.call(this, km, Java.array('javax.net.ssl.TrustManager', [TrustAll.$new()]), sr); }; } catch (e) {}
      });
    } catch (e) {}
    try {
      ['SSL_get_verify_result', 'X509_verify_cert'].forEach(function (sym) {
        Process.enumerateModules().forEach(function (m) {
          var addr = null;
          try { addr = Module.findExportByName(m.name, sym); } catch (e) {}
          if (!addr) { try { addr = m.findExportByName(sym); } catch (e) {} }
          if (!addr) { return; }
          try {
            Interceptor.replace(addr, new NativeCallback(function () { return sym === 'SSL_get_verify_result' ? 0 : 1; }, sym === 'SSL_get_verify_result' ? 'long' : 'int', ['pointer']));
            log('native ' + sym + ' hooked in ' + m.name);
          } catch (e) {}
        });
      });
    } catch (e) {}
  });
})();
"#;

pub const BUILTIN_SIG_JS: &str = r#"/* Built-in signature-check bypass: reports the APK's ORIGINAL signer certificate. */
(function () {
  'use strict';
  function log(m) { try { console.log('[sig-bypass] ' + m); } catch (e) {} }
  var ORIG_B64 = '__ORIG_CERT_B64__';
  if (!ORIG_B64 || ORIG_B64.indexOf('__ORIG') === 0) { return; }
  if (typeof Java === 'undefined') { return; }
  Java.perform(function () {
    var origSig;
    try {
      var Base64 = Java.use('android.util.Base64');
      var Signature = Java.use('android.content.pm.Signature');
      origSig = Signature.$new(Base64.decode(ORIG_B64, 0));
    } catch (e) { log('cert decode failed: ' + e); return; }
    function sigArray() { return Java.array('android.content.pm.Signature', [origSig]); }
    try {
      var SI = Java.use('android.content.pm.SigningInfo');
      SI.getApkContentsSigners.implementation = function () { return sigArray(); };
      SI.getSigningCertificateHistory.implementation = function () { return sigArray(); };
      SI.hasMultipleSigners.implementation = function () { return false; };
      SI.hasPastSigningCertificates.implementation = function () { return false; };
    } catch (e) {}
    try {
      var PM = Java.use('android.content.pm.PackageManager');
      PM.getPackageInfo.overloads.forEach(function (ov) {
        if (ov.argumentTypes.length >= 1 && ov.argumentTypes[0].className === 'java.lang.String') {
          try {
            ov.implementation = function () {
              var res = ov.apply(this, arguments);
              try { res.signatures.value = sigArray(); } catch (e1) {}
              try {
                if (res.signingInfo && res.signingInfo.value) {
                  var d = res.signingInfo.value.getSigningDetails ? res.signingInfo.value.getSigningDetails() : null;
                  if (d) {
                    try { d.signatures.value = sigArray(); } catch (e2) {}
                    try { d.pastSigningCertificates.value = sigArray(); } catch (e3) {}
                  }
                }
              } catch (e4) {}
              return res;
            };
          } catch (e) {}
        }
      });
    } catch (e) {}
    try {
      var PM2 = Java.use('android.content.pm.PackageManager');
      PM2.getPackageArchiveInfo.overloads.forEach(function (ov) {
        try { ov.implementation = function () { var res = ov.apply(this, arguments); try { res.signatures.value = sigArray(); } catch (e) {} return res; }; } catch (e) {}
      });
    } catch (e) {}
  });
})();
"#;

pub fn sha256_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("Failed to read {}", path.display()))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

pub fn dedupe_scripts(paths: Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in paths {
        let h = sha256_file(&p)?;
        if seen.insert(h) {
            out.push(p);
        }
    }
    Ok(out)
}

pub fn resolve_builtin(token: &str, builtin_dir: &Path, exe_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(builtin_dir)?;
    match token.to_ascii_lowercase().as_str() {
        "generic" | "1" => {
            let cwd = std::env::current_dir()?;
            for cand in [
                cwd.join("generic_root_frida_bypass.js"),
                exe_dir.join("generic_root_frida_bypass.js"),
            ] {
                if cand.is_file() {
                    return Ok(cand);
                }
            }
            bail!("Built-in 'generic' requires generic_root_frida_bypass.js in cwd or next to executable");
        }
        "ssl" | "2" => {
            let p = builtin_dir.join("ssl_unpinning.js");
            fs::write(&p, BUILTIN_SSL_JS)?;
            Ok(p)
        }
        "sig" | "3" => {
            let p = builtin_dir.join("sig_bypass.js");
            fs::write(&p, BUILTIN_SIG_JS)?;
            Ok(p)
        }
        other => bail!("Unknown built-in script: {other} (valid: generic, ssl, sig)"),
    }
}

pub fn build_combined_payload(
    scripts: &[PathBuf],
    sig_builtin_path: &Path,
    orig_cert_b64: &str,
    apk_work: &Path,
) -> Result<PathBuf> {
    let mut materialized = Vec::with_capacity(scripts.len());
    for s in scripts {
        if s == sig_builtin_path {
            let out = apk_work.join("builtin_sig_bypass.js");
            let t = fs::read_to_string(s)?.replace("__ORIG_CERT_B64__", orig_cert_b64);
            fs::write(&out, t)?;
            materialized.push(out);
        } else {
            materialized.push(s.clone());
        }
    }

    if materialized.len() == 1 {
        return Ok(materialized[0].clone());
    }

    let out = apk_work.join("combined.js");
    let mut parts = Vec::with_capacity(materialized.len());
    for (idx, p) in materialized.iter().enumerate() {
        let data = fs::read(p)?;
        let stripped = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&data);
        let mut text = String::from_utf8_lossy(stripped).into_owned();
        if !text.ends_with('\n') {
            text.push('\n');
        }
        let name = p.file_name().unwrap_or_default().to_string_lossy();
        parts.push(format!(
            "/* ===== [{}/{}] {} ===== */\n;(function () {{\n{}}}).call(this);\n",
            idx + 1,
            materialized.len(),
            name,
            text
        ));
    }
    fs::write(&out, parts.join("\n"))?;
    Ok(out)
}

pub fn check_js_syntax(node: Option<&Path>, script: &Path) -> Result<()> {
    let Some(node_bin) = node else {
        eprintln!("[!] node not found - skipping JavaScript syntax check");
        return Ok(());
    };
    let out = Command::new(node_bin).args(["--check"]).arg(script).output()?;
    if !out.status.success() {
        eprintln!("{}", String::from_utf8_lossy(&out.stderr));
        bail!("JavaScript syntax check failed (node --check)");
    }
    Ok(())
}
