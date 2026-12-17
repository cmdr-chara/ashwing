# Architettura di Discord Phoenix e design di un patcher stile Vencord/Equicord

## 1. Architettura osservata su Linux x64

Verifica effettuata su `~/discord-phoenix` (host `2.0.101081`, build `f132411`, client build `687742`):

- **Binario principale**: `bin/discord-phoenix` (~414 MB, ELF64 PIE x86_64, stripped, `RUNPATH=$ORIGIN/../lib/discord-phoenix`).
- **Nessun Electron / `app.asar` / Webpack**: la UI principale è compilata in Rust nativo con **GPUI** (`gpui_linux::linux::x11`, `mana_gpui`, Rive su GPU).
- **Core e persistenza**: `libdiscord` (Rust), `tokio`, `reqwest`, `tungstenite`, `rusqlite`, `zbus`. Dati locali in `~/.local/share/discord-phoenix/` (`accounts.json`, `session.json`, `device_prefs.json`, `store/` SQLite, `app.port`), log JSON in `~/.local/state/discord-phoenix/logs/discord-desktop.log`.
- **Media/Voice**: `PhoenixMediaEngine` (`lib/discord-phoenix/libdiscord_media_core.so`, `discord_media`, `video-codec-probe`, modelli Krisp `.kef`).
- **CEF**: presente solo come modulo ausiliario (`lib/discord-phoenix/modules/discord_cef-0/discord_cef`) per superfici web puntuali (es. hCaptcha, iframe/Activity), non per la UI principale.
- **Wrapper di lancio**: `~/discord-phoenix/DiscordDevelopment` è uno script `/bin/sh` (`exec "$(dirname "$0")/bin/discord-phoenix" "$@"`) facilmente estendibile.

## 2. Perché il modello Vencord/Equicord non si applica 1:1

| Aspetto | Discord Electron (Vencord / Equicord) | Discord Phoenix |
| --- | --- | --- |
| Runtime UI | Chromium + React + bundle JS/Webpack | Rust + GPUI compilato in codice macchina |
| Modifica UI | Regex patch sui moduli JS + CSS injection | Nessun DOM/CSS/JS; trait e struct Rust monomorfizzati, binario stripped |
| Stabilità ABI | Moduli JS leggibili e cercabili per stringa | Layout struct e indirizzi cambiano ad ogni build |
| Entry point | `app.asar` / preload JS | Eseguibile ELF/PE/Mach-O + librerie dinamiche (`LD_PRELOAD` / `DT_NEEDED`) |

## 3. Come progettare un patcher / plugin loader per Phoenix

Un mod loader sostenibile separa **meccanismo di iniezione**, **seam stabili** e **API plugin**.

### Livello A: Patch statiche su binario (modello `DiscordPhoenixPatcher`)
- Usa anchor stabili in `.rodata` (stringhe di esperimenti o label UI) + relocazioni ELF (`R_X86_64_RELATIVE`) + `.eh_frame` per risalire alle funzioni senza offset hardcoded.
- Ideale per: flag booleani, sblocco pannelli interni (`DESKTOP_EXPERIMENTS`, `Developer Options`, `Build Overrides`), override endpoint o disabilitazione controlli specifici.
- Non adatto da solo a plugin arbitrari o nuova UI.

### Livello B: Proxy locale API + Gateway (alta stabilità, zero fragilità ABI)
- Phoenix comunica su HTTPS (`discord.com`) e WebSocket (`gateway.discord.gg`) e gestisce le impostazioni proxy (`net::proxy`).
- Un daemon locale (avviato dal wrapper) può intercettare e trasformare eventi Gateway e chiamate REST per implementare gran parte dei plugin stile Vencord (message logger, blocco typing, fake status/mute, filtri payload, automazioni, badge custom nei dati) senza rompersi agli aggiornamenti del binario.

### Livello C: Mod loader nativo via `LD_PRELOAD` / `DT_NEEDED`
- Una libreria nativa (`libphoenix_mod.so` su Linux, `.dylib` su macOS, proxy DLL su Windows) iniettata dal wrapper o aggiunta con `patchelf --add-needed`.
- Responsabilità del loader:
  1. Caricare configurazione e plugin da `~/.config/phoenix-mod/plugins/`.
  2. Mantenere un set ridotto di **seam** risolti dinamicamente tramite pattern/anchor (`.rodata` + `.eh_frame`, stessa tecnica di `DiscordPhoenixPatcher`), invece di esporre offset grezzi ai plugin:
     - **Seam Temi**: intercettazione configurazione/palette di `discord_desktop_platform::appearance`.
     - **Seam Rete / Gateway**: hook su `reqwest`/`tungstenite` o bridge verso il proxy locale.
     - **Seam Media**: wrapper/hook su `libdiscord_media_core.so` (simboli esportati più stabili del binario principale).
     - **Seam UI Impostazioni**: pannello configurazione plugin ospitato in finestra separata (o tramite la vista CEF già integrata) per evitare di dover ricostruire l'ABI interna di `mana_gpui` a ogni release.
  3. Esporre un runtime **JS/TS** (QuickJS / Boa / Deno) o **WASM** per i plugin, così chi scrive plugin usa un'API stabile simile a Vencord (`onGatewayEvent`, `onHttpRequest`, `registerSetting`, `registerTheme`).

## 4. Roadmap consigliata per un MVP

1. **Patcher CLI + Installer**: estendere il flusso di `DiscordPhoenixPatcher` (download ufficiale verificato + patch statiche) aggiungendo l'installazione del wrapper e del loader.
2. **Core Daemon / Proxy Gateway + REST**: ottenere subito supporto plugin JS/TS per eventi e messaggi, resistente agli aggiornamenti.
3. **Loader nativo (`LD_PRELOAD` / `DT_NEEDED`)**: aggiungere hook selettivi per temi, media (`libdiscord_media_core.so`) e integrazione impostazioni.
4. **Test di regressione automatici per build**: script che, ad ogni nuovo `full.distro`, verifica che tutti gli anchor `.rodata`/`.eh_frame` risolvano in modo univoco prima di pubblicare il supporto alla versione.
