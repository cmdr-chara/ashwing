# Free-session prompts for mobile ports

These prompts are ready to paste into two separate Free Devin sessions. They intentionally keep Android and iOS independent because the formats, injection seams and validation devices differ.

## Android Free session prompt

```text
Lavora sul port Android di phoenix-patcher in modo clean-room.

Repository: https://github.com/cmdr-chara/phoenix-patcher
Branch di partenza: determination
Branch di lavoro: usa feat/android-phoenix-baseline oppure cmdr-chara/android-phoenix-baseline; non usare prefissi devin/.

Contesto:
- Phoenix Patcher è un loader/patcher clean-room per Discord Phoenix. Il lavoro desktop Windows/Linux/macOS è già in determination.
- Non copiare codice da Sunbird, Reseam/phoenix, Vencord, Equicord o altri progetti GPL/EUPL/AGPL. Puoi usare solo fatti pubblici, documentazione e reverse engineering indipendente.
- La ricerca iniziale è in docs/mobile/discord-rust-patch-research.md.
- La baseline mobile locale è in crates/mobile; estendila invece di creare un progetto separato.
- Commits/PRs devono avere solo author `Commander Chara <249489759+cmdr-chara@users.noreply.github.com>`, senza trailer AI o footer “Written by Devin”.
- Non modificare github.com/cmdr-chara né proporre cambiamenti deanonymizing.
- Non avviare sessioni figlie, workflow o subagent.
- Mantieni i costi bassi: lavora in modo incrementale, pusha solo traguardi verificati e non fare CI babysitting.

Obiettivo iniziale:
1. Costruire una catena di inspection/patching Android documentata e testabile:
   - leggere APK/split APK come ZIP;
   - identificare base/config/ABI split, `classes*.dex` e `lib/<abi>/liblibdiscord_wasm_host.so`;
   - estrarre informazioni utili senza caricare tutto in memoria quando possibile;
   - preparare una rappresentazione pulita di patch e verifica post-patch.
2. Implementare scanner indipendenti per:
   - anchor DEX `Phoenix didn't stay up for 3 launches` con verifica della signature booleana `)Z`;
   - anchor native/experiment `2026-11-phoenix-app-access` nella libreria ARM64;
   - la stringa `liblog.so` nel dynamic segment ELF come possibile punto `DT_NEEDED` per `libplm.so` (stessa lunghezza).
3. Non applicare patch destructive reali finché ogni scanner ha test su fixture minime o dati campione generati localmente.
4. Aggiungere documentazione tecnica in docs/mobile/android.md: formato input, output, limiti, firma APK, risorse.arsc, cosa manca.
5. Se disponibile un APK reale, esegui solo inspection non destructiva e riporta valori/offset; non pubblicare o committare il binario.

Verifica minima:
- `cargo test -p phoenix-mobile` verde;
- `cargo check --workspace` verde;
- fixture deterministiche nel crate o generate nei test;
- nessun segreto o binario proprietario committato.

Quando finisci il primo traguardo, apri una PR piccola verso determination con titolo nello stile del repository.
```

## iOS Free session prompt

```text
Lavora sul port iOS di phoenix-patcher in modo clean-room.

Repository: https://github.com/cmdr-chara/phoenix-patcher
Branch di partenza: determination
Branch di lavoro: usa feat/ios-phoenix-baseline oppure cmdr-chara/ios-phoenix-baseline; non usare prefissi devin/.

Contesto:
- Phoenix Patcher è un loader/patcher clean-room per Discord Phoenix. Il lavoro desktop Windows/Linux/macOS è già in determination.
- Non copiare codice da Sunbird, Reseam/phoenix, Vencord, Equicord o altri progetti GPL/EUPL/AGPL. Puoi usare solo fatti pubblici, documentazione e reverse engineering indipendente.
- La ricerca iniziale è in docs/mobile/discord-rust-patch-research.md.
- La baseline mobile locale è in crates/mobile; estendila invece di creare un progetto separato.
- Commits/PRs devono avere solo author `Commander Chara <249489759+cmdr-chara@users.noreply.github.com>`, senza trailer AI o footer “Written by Devin”.
- Non modificare github.com/cmdr-chara né proporre cambiamenti deanonymizing.
- Non avviare sessioni figlie, workflow o subagent.
- Mantieni i costi bassi: lavora in modo incrementale, pusha solo traguardi verificati e non fare CI babysitting.

Obiettivo iniziale:
1. Costruire una catena di inspection/patching iOS documentata e testabile:
   - leggere IPA come ZIP in modo streaming;
   - identificare `Payload/Discord.app/Discord`, `Payload/Discord.app/main.jsbundle` e `PhoenixFatClient.framework/PhoenixFatClient`;
   - riconoscere Mach-O 32/64 bit, thin/fat, endianness e slice ARM64;
   - enumerare load commands rilevanti e spazio padding disponibile.
2. Implementare scanner indipendenti per:
   - la sequenza ARM64 `mov w0, #1; ret` / criteri equivalenti del gate di accesso;
   - load commands `LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_RPATH` e spazio per aggiungere `@executable_path/Frameworks/libphoenix.dylib`;
   - vincoli di dimensione/allineamento prima di qualsiasi patch.
3. Non applicare patch destructive reali finché ogni scanner ha test su fixture Mach-O minime generate localmente.
4. Aggiungere documentazione tecnica in docs/mobile/ios.md: formato input, output, sideloading, firma, limiti e cosa manca.
5. Se disponibile un IPA reale, esegui solo inspection non destructiva e riporta valori/offset; non pubblicare o committare il binario.

Verifica minima:
- `cargo test -p phoenix-mobile` verde;
- `cargo check --workspace` verde;
- fixture deterministiche nel crate o generate nei test;
- nessun segreto o binario proprietario committato.

Quando finisci il primo traguardo, apri una PR piccola verso determination con titolo nello stile del repository.
```
