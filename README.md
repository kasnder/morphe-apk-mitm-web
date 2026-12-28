# Browser APK patcher

This is a static JavaScript app. It reads an APK in the browser, adds a network
security configuration that trusts user and system CAs, optionally embeds a
PEM or DER CA, updates the binary manifest, patches the seven recognized Java
certificate-check method signatures when their DEX bodies have enough space,
and downloads a newly signed APK. It can also patch and re-sign every split
in a flat SAI-style .apks bundle, producing a patched .apks bundle. Files and
signing keys stay in the browser; there is no patching server.

Use it only with apps you own or have permission to modify and inspect. Research
use alone does not grant permission. The site asks you to confirm this before
patching.

~~~sh
npm ci
npm run dev
~~~

Run npm test for binary fixture tests, and npm run build to create deployable
static files in docs/. The public site is served from docs/ on GitHub Pages.
Use HTTPS or localhost so browser WebCrypto is available for signing.
After changing source, run npm test and npm run build, then commit the updated
docs/ files. GitHub Pages publishes the main branch's docs/ directory.

## Scope

- Android 7 and newer: the signer produces APK Signature Scheme v2 and v3
  signatures. Its JAR v1 signature does not verify, so installation on older
  Android versions is not supported.
- The APK is signed with a new key. The browser offers a separate download of
  that key and certificate. You can upload both files under **Use a saved
  signing identity** on a later build. Keep the private key secret; an APK
  signed by the original developer cannot be updated in place without that
  developer's signing key.
- Flat SAI-style .apks bundles are supported. Bundletool archives with toc.pb
  are rejected. The browser returns a split bundle, not a merged single APK.
- The DEX patch covers the exact public X509TrustManager, HostnameVerifier,
  and OkHttp method signatures adapted from apk-mitm. Methods with
  exception handlers or insufficient space for the replacement are reported
  and left intact.
  Native TLS implementations and other app-specific checks are outside that
  method inventory.
- ZIP64 APKs, nonstandard app resource package IDs, and encrypted ZIP entries
  are rejected. The upload limit is 512 MB. Large APKs may need substantial
  browser memory.
- AAPT2 and apksigner verified the generated research fixtures. This does
  not establish compatibility with every app or device.

The compiled network security XML templates in src/patches/apk-mitm/assets/
were built using Android SDK AAPT2 35.0.1. The
browser signer uses apk_sign_ts (ISC license) and node-forge (BSD 3-Clause).

## Reusable browser modules

- `src/core/` owns APK inspection, ZIP and resource editing, split bundle
  orchestration, signing and signing identities. It has no dependency on the
  traffic inspection patch or the UI.
- `src/patches/apk-mitm/` owns the network security configuration, CA option,
  manifest edits and recognised DEX certificate checks. It implements the
  core's patch contract and exposes the report used by this site.
- `src/main.js` owns the browser controls, permission confirmation, progress
  display and downloads.

The core accepts a patch object with `patchBase(editor, options)` and an optional
`patchSplit(editor, options)`. Each method can read, replace and add APK entries
through the editor and return a report. `patchUnsignedApk` returns the unsigned
APK, manifest metadata and report. `patchAndSignBundle` signs every APK in a
flat split bundle and returns one report per split. Callers can supply another
patch without importing the traffic inspection module. From this package, import
`morphe-apk-mitm-web/core` for the engine or
`morphe-apk-mitm-web/patches/apk-mitm` for this patch.

For example, another browser patch can implement the same contract:

```js
import { patchUnsignedApk } from 'morphe-apk-mitm-web/core';

const patch = {
  patchBase(editor) {
    editor.replace('assets/example.txt', new TextEncoder().encode('example'));
    return { filesAdded: 1 };
  },
};
const { unsignedApk, metadata, report } = await patchUnsignedApk(apkBytes, patch);
```

`unsignedApk` still needs signing. The core exposes `signPatchedApk` and
`generateSigningIdentity` for that step.
