# Discord Phoenix/Rust patch research

This note records public implementation facts useful for a clean-room Phoenix patcher. It is not a copy of upstream code. Sunbird is EUPL-1.2 and Reseam/phoenix is AGPL-3.0-or-later with additional terms; do not copy their code into this MIT workspace.

## Confirmed public facts

### Sunbird

- Sunbird targets Discord Phoenix on Android, iOS, Windows, Linux and macOS.
- Android Discord builds are split APKs. Relevant inputs include the base APK, configuration splits and ABI splits.
- The Android native Phoenix host library is named `liblibdiscord_wasm_host.so`.
- Sunbird's Android DEX patch uses the anchor string `Phoenix didn't stay up for 3 launches`, verifies a boolean return signature `)Z`, replaces the target method body with a true return, and fixes DEX checksums afterward.
- Sunbird extracts host-to-native method mapping IDs using the anchor string `Networking.request `.
- The Android native access evaluator is located through the experiment string `2026-11-phoenix-app-access` and patched to a true result in an architecture-specific form.
- Android native library injection can reuse the existing `DT_NEEDED` string `liblog.so` because `libplm.so` has the same length. The injected loader preserves logging by chaining to the real `liblog.so`.
- Split APK merging has to account for `resources.arsc`; output signing uses modern Android signature schemes and key rotation proofs.
- iOS patching expects a fat Phoenix framework binary, `Payload/Discord.app/main.jsbundle`, and the `Discord` executable inside the IPA.
- The iOS access-gate patch is the ARM64 instruction pair `mov w0, #1; ret` (`0x20008052, 0xc0035fd6` in little-endian word order).
- iOS injection appends a weak `LC_LOAD_WEAK_DYLIB` command for `@executable_path/Frameworks/libphoenix.dylib` when there is enough Mach-O header padding. Weak loading lets Discord start even when the library is absent.
- Large IPAs need streaming ZIP processing; they can exceed 230 MB and should not be loaded as one memory buffer in browser-based patchers.
- Sunbird has a typed plugin API covering gateway/events, REST, native UI, storage, commands, themes and plugin lifecycle. Treat this as architectural evidence, not source material.

### phoenix-unlock / sunbird-tools history

- `mantikafasi/phoenix-unlock` now redirects to or identifies as `sunbird-tools/sunbird`.
- Its public README described browser APK patching, optional Frida gadget use, gateway hooks by swapping handler pointers in Phoenix's event registry, and UI control through Phoenix's Rust-to-Java UI operation bridge.

### Cinder

- `mufarodev/cinder` is an Android port concept using a native Rust runtime, a C-ABI plugin API, a copy-based APK installer, a Java/Kotlin bridge companion, a Mana UI SDK and a smali patcher.
- It also demonstrated an in-browser APK patcher at `https://cinder-mobile.mufaro.workers.dev`.

### Reseam/phoenix

- Reseam/phoenix is AGPL-3.0-or-later with additional terms. Do not copy its code.
- Its public documentation states that recent Discord Android versions use Phoenix native Rust to drive Java views through batches of view operations.
- Host calls and events cross a binary bridge; Hermes JavaScript patches do not reach Phoenix-native UI.
- Its Kotlin runtime can inspect and edit views, add views, handle events, answer or rewrite host calls, and inspect or rewrite gateway/REST traffic.
- It uses a build-specific `runtime/host-schema.json`; an extractor reads the schema from Discord APKs.

## Implications for this repository

1. Android and iOS need format-specific patch pipelines. The desktop PE/ELF scanner cannot be reused directly.
2. Android has three independent seams: DEX access gate, native access evaluator, and native library injection. They should be separate scanner/patcher modules with explicit verification.
3. iOS has a smaller native seam: find the ARM64 access gate, patch it to return true, and add a weak dylib load command without destroying code signature compatibility requirements for the chosen sideload path.
4. A mobile plugin runtime should target the Phoenix host bridge rather than Hermes. JavaScript-only patching is insufficient for modern native UI.
5. Build-specific schemas or scanner-derived seams are required. Hard-coded offsets will not survive Discord updates.
6. Any clean-room implementation should reproduce behavior from binary evidence and public interface descriptions, not copy Sunbird, Reseam, Vencord or Equicord code.

## Hypotheses to validate locally

- The Android `DT_NEEDED` replacement is probably the lowest-risk injection point because it avoids adding or moving ELF dynamic entries.
- The iOS weak-load padding approach is probably viable only when the first load command can grow inside existing header padding; otherwise the installer needs a different injection path.
- The Phoenix UI operation bridge is probably the right long-term plugin UI seam on Android, but it requires schema extraction before a stable typed API can be designed.
- Mobile plugin packaging should stay independent from desktop plugins until the host bridge ABI is validated.
