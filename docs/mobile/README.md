# Mobile baseline

This directory contains the initial Android and iOS research for Phoenix Patcher.

- `discord-rust-patch-research.md` — public patch research, license boundaries and clean-room implications.
- `free-session-prompts.md` — ready-to-copy prompts for separate Free Android and iOS sessions.
- `android.md` — current Android baseline, implemented seams and next steps.
- `ios.md` — current iOS baseline, implemented seams and next steps.

The executable baseline lives in `crates/mobile` (`phoenix-mobile`). It currently performs non-destructive inspection only:

- APK/IPA ZIP central-directory parsing;
- stored/deflated entry extraction for targeted scans;
- Android DEX/native-library inventory;
- Android anchor scans for the DEX gate, native experiment string and `liblog.so` name;
- iOS IPA inventory;
- thin/fat Mach-O slice inspection;
- Mach-O load-command enumeration;
- ARM64 return-true byte-sequence scanning.

It does not patch real packages yet.

Run the inspection CLI with:

```sh
cargo run -p phoenix-mobile -- inspect path/to/package.apk
cargo run -p phoenix-mobile -- inspect path/to/package.ipa
```
