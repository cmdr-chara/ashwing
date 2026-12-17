# Android baseline

Current local baseline: `phoenix-mobile` can open an APK as a ZIP central directory, inventory DEX and native entries, scan uncompressed or deflated entry contents for the first clean-room anchors, and report offsets without writing the package.

## Input model

Discord Android is normally distributed as split APKs. A complete input set can contain:

- base APK with manifest, DEX files and shared resources;
- configuration splits for locale/density/feature splits;
- ABI splits carrying `lib/<abi>/liblibdiscord_wasm_host.so`.

`resources.arsc` matters when merging or rewriting split packages. The baseline does not merge splits yet.

## Implemented seams

| Seam | Current status |
| --- | --- |
| ZIP central directory | Implemented for non-ZIP64, single-disk archives |
| Stored/deflated entries | Implemented for inspection reads |
| DEX inventory | Implemented |
| APK Signature Block inventory | Implemented; reports value IDs without validating signatures |
| Split APK set inventory | Implemented for multiple APK inputs; no `resources.arsc` merging |
| Unsigned patched APK writing | Implemented for a single validated DEX boolean candidate per DEX and host-library `DT_NEEDED`; ambiguous candidates are skipped; output must be resigned |
| Native library inventory | Implemented |
| DEX anchor `Phoenix didn't stay up for 3 launches` | String-table resolution, boolean candidate discovery, true-return bytecode rewriting and checksum/signature update implemented for validated code items |
| Native experiment anchor `2026-11-phoenix-app-access` | Offset scan and adjacent AArch64 ADRP+ADD xref discovery implemented; evaluator resolution and instruction patching not implemented |
| `liblog.so` string scan | Offset scan implemented |
| ELF `DT_NEEDED` validation | Implemented for little-endian ELF32/ELF64; reports dynamic-entry and string offsets |

## Required next steps

1. Validate DEX candidate resolution against a real APK and reject ambiguous multi-method results.
2. Validate the true-return bytecode and checksum update against a real APK before enabling package output.
3. Validate unsigned output structure, native-library alignment and install behavior against a real split APK set.
4. Add split-set merging rules, including `resources.arsc` handling.
5. Add Android APK signing output using a user-supplied key; never commit keys.
6. Keep inspection streaming where possible. The current per-entry scan loads one entry at a time, not the whole archive.

## Destructive patching policy

Do not patch a real APK until each scanner can validate the exact structure it is changing. A raw string hit is evidence, not proof that the patch site is correct.

`patch` writes an unsigned copy: the original APK signing block is not copied, stored shared libraries are padded for page alignment, and `resources.arsc` remains stored. Validate the output before installing it.

## Real-package validation (Discord 357.17, arm64)

Validated against the public Discord 357.17 Stable XAPK (SHA-256 `86297557c210259348aafaaa6dfddba984dbbc25416735335ae90a02b7e117d8` for the arm64 set):

- The real DEX string is the longer `Phoenix didn't stay up for 3 launches; launching React Native`, so anchor matching is substring-based.
- The anchor resolves to `Lcom/discord/phoenix_launch/PhoenixLaunch;->g(Landroid/content/ContextWrapper;)Z`. The method returns true while `unhealthy_phoenix_launches < 3`; after three launches it logs the anchor and switches to the legacy path. Patching it to a constant true keeps the Phoenix path and is the same resilience choice documented for other Phoenix mods, implemented here clean-room.
- The base APK patch rewrites exactly one DEX method prologue to `12 10 0f 00` (`const/4 v0, #+1; return v0`) and updates DEX SHA-1/adler32. Verified: patched bytes at the validated code item, checksums valid.
- The ABI split `config.arm64_v8a.apk` carries `lib/arm64-v8a/liblibdiscord_wasm_host.so`; three ARM64 xrefs to `2026-11-phoenix-app-access` resolve to one evaluator function (file offset `0x29a6aec` in this build) called exactly once after the experiment xref. The patcher writes `mov w0, #1; ret` (`20 00 80 52 c0 03 5f d6`) there. Verified on the real host library.
- `DT_NEEDED liblog.so` is rewritten to the equal-length `libplm.so`; the host imports only `__android_log_write` from it. A clean-room no-libc `libplm.so` stub is appended to the patched ABI split as a stored, 4096-aligned entry.
- Signed output: all five split APKs (base, `config.arm64_v8a`, `config.en`, `config.fr`, `config.xxhdpi`) must be resigned with one key. Validation used a local debug key (`keytool`, password `android`); keys are never committed. `aapt2 dump badging` parses the signed outputs correctly.

## Emulator validation (API 30 x86_64 + ndk translation, software TCG)

Tested on an Android 11 (API 30) x86_64 emulator image with arm64 translation, running under pure software emulation (this VM has no nested virtualization, so no KVM/WHPX acceleration is possible):

- The five resigned split APKs install successfully together (`adb install-multiple` → Success). This validates ZIP structure, split consistency, stored-entry page alignment parsing and the v2 signatures.
- The app process starts and `ndk_translation` initializes for it; no crash or linker error is produced by the patched binaries. Under TCG the 10-second AMS process-start timeout kills the app before `attachApplication` completes (every iteration), so a full GUI boot is not observable on hardware without virtualization. This is an emulation speed limit, not a defect observed in the patch.
- Direct load test of the patched native chain, running the real Android arm64 linker of the emulator image (`/system/bin/arm64/linker64`) on an arm64 harness executable:
  - `dlopen` of the patched `liblibdiscord_wasm_host.so` with `RTLD_NOW` succeeds: all relocations resolve, all constructors run.
  - With `libplm.so` already mapped, the patched `DT_NEEDED libplm.so` resolves against it by soname.
  - The `libplm.so` constructor executes in-process: it writes its marker file through raw syscalls, proving the injection point runs mod code inside the host process.
  - `dlopen` of `libplm.so` directly out of the installed signed split APK zip pseudo-path (`split_config.arm64_v8a.apk!/lib/arm64-v8a/libplm.so`) succeeds, proving the stored-entry layout and page alignment are valid for direct-from-APK loading — the exact mechanism the app namespace uses in production.
- Remaining unproven piece: the end-to-end app boot into Phoenix UI (needs hardware acceleration) and the runtime effect of the forced access evaluator (statically patched to `mov w0, #1; ret`, which cannot crash; its semantic effect is experiment-enabled).
