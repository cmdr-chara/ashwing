# iOS baseline

Current local baseline: `phoenix-mobile` can open an IPA as a ZIP central directory, inventory the Discord app executable, `main.jsbundle`, `embedded.mobileprovision`, frameworks and `PhoenixFatClient.framework/PhoenixFatClient`, then inspect thin or fat Mach-O executable slices.

## Input model

A Discord IPA normally contains:

- `Payload/Discord.app/Discord` — the native executable;
- `Payload/Discord.app/main.jsbundle` — the Hermes/JavaScript bundle;
- `Payload/Discord.app/Frameworks/PhoenixFatClient.framework/PhoenixFatClient` — the Phoenix native framework;
- optional provisioning, resource, plug-in and framework entries.

The IPA can be large. The baseline reads the central directory first and only decompresses the specific executable being inspected.

## Implemented seams

| Seam | Current status |
| --- | --- |
| ZIP central directory | Implemented for non-ZIP64, single-disk archives |
| Stored/deflated entries | Implemented for inspection reads |
| IPA file inventory | Implemented |
| Thin Mach-O 32/64-bit recognition | Implemented |
| Common big-endian fat Mach-O recognition | Implemented |
| Load-command enumeration | Implemented |
| `LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_RPATH` name extraction | Implemented |
| `LC_CODE_SIGNATURE` location/size parsing | Implemented |
| Embedded signature superblob/entitlement extraction | Implemented without hash or trust validation |
| ARM64 `mov w0, #1; ret` scan | Offset scan implemented |
| Header padding estimation | Implemented from the first nonzero section file offset, with segment fallback |
| Weak-load command sizing/generation/insertion | Implemented for `@executable_path/Frameworks/libphoenix.dylib` when validated header padding exists |
| Unsigned patched IPA writing | Implemented for ARM64 slices; output must be re-signed |

## Required next steps

1. Validate fat binary support against real little-endian and big-endian fat headers, including 64-bit fat headers.
2. Resolve the ARM64 return-true hit to the containing function/access evaluator instead of treating every byte hit as a patch site.
3. Validate entitlements and code-directory requirements against real signed executables before deciding how output must be resigned.
4. Add a signed-output pipeline compatible with the selected sideloading tool. AltStore/Sideloadly-style flows have different constraints than enterprise or developer signing.
5. Keep large-input validation focused on memory use; patching streams one ZIP entry at a time, but input decompression still allocates one uncompressed entry.

## Destructive patching policy

Do not patch a real IPA until the exact Mach-O slice, command layout, padding and resigning path are validated. The ARM64 byte sequence alone is not proof of the correct gate.
