# Discord Phoenix (Linux x64)

Setup pulito di Discord Phoenix su VM Linux x64 tramite [Vendicated/DiscordPhoenixPatcher](https://github.com/Vendicated/DiscordPhoenixPatcher), senza Sunbird e senza plugin.

## Ambiente e sorgente

- OS: Ubuntu 22.04 x86_64
- Node.js: `v24.13.1` (`/usr/local/bin/node`, già presente sulla VM; `scripts/setup-phoenix.sh` installa Node.js 24 localmente in `~/.local/node24` solo se mancante)
- Patcher clone: `/home/ubuntu/repos/DiscordPhoenixPatcher` (shallow, commit `834cb68f0fd95a581ef660f4f493f68240009ba9`, fix per 2.0.101497 in attesa di merge upstream)
- Output installazione: `~/discord-phoenix`

## Verifica download ufficiale

`src/desktop/download.ts` impone:

1. Manifest da `https://updates.discord.com/distributions/phoenix/manifests/latest?platform=linux&arch=x64&channel=development`.
2. Origine pacchetto esattamente `https://development.dl2.discordapp.net` con path `/distro/phoenix/development/linux/x64/<version>/full.distro` (`redirect: "manual"`, HTTP 200).
3. Controllo `Content-Length` contro `package_size` del manifest e verifica SHA-256 in streaming contro `package_sha256` prima del patching.

Valori verificati durante il setup:

| Campo | Valore |
| --- | --- |
| Versione host | `2.0.101497` |
| URL pacchetto | `https://development.dl2.discordapp.net/distro/phoenix/development/linux/x64/2.0.101497/full.distro` |
| Dimensione `full.distro` | `357026360` byte (340.50 MiB) |
| SHA-256 `full.distro` | `121dc68dd1ce3b1106cf640c0fa1a60000a1eda8c76a69e55b255a59454deec4` |
| Dimensione estratta `~/discord-phoenix` | `979797910` byte |
| Binario patchato | `~/discord-phoenix/bin/discord-phoenix` (`437630432` byte) |
| SHA-256 binario patchato | `3a1135d25cfca0085be17f36e5f84dc789314d41731ee5d1970e8eb6febd5525` |

## Comandi

### Setup o aggiornamento completo

```bash
bash /home/ubuntu/repos/discord-phoenix-setup/scripts/setup-phoenix.sh --force
```

### Esecuzione manuale del patcher

```bash
cd /home/ubuntu/repos/DiscordPhoenixPatcher
node scripts/patchDesktop.ts --platform linux --architecture x64 --output ~/discord-phoenix
```

Aggiungere `--force` per sovrascrivere una directory esistente, oppure `--no-experiments` per non abilitare il tab Experiments nelle impostazioni.

### Avvio e arresto

```bash
# Abilita D-Bus session + GNOME Keyring (login persistente via Secret Service)
bash /home/ubuntu/repos/discord-phoenix-setup/scripts/ensure-keyring.sh

# Avvio su display X11 :0 con keyring attivo
DISPLAY=:0 XDG_RUNTIME_DIR="/run/user/$(id -u)" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$(id -u)/bus" ~/discord-phoenix/DiscordDevelopment

# Avvio in background con log
DISPLAY=:0 XDG_RUNTIME_DIR="/run/user/$(id -u)" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$(id -u)/bus" nohup ~/discord-phoenix/DiscordDevelopment > /tmp/discord-phoenix.log 2>&1 &

# Arresto
pkill -f 'discord-phoenix/bin/discord-phoenix'
```
