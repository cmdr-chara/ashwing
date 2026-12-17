#!/usr/bin/env bash
set -euo pipefail

UID_NUM="$(id -u)"
USER_NAME="$(id -un)"
RUNTIME_DIR="/run/user/${UID_NUM}"
BUS_SOCKET="${RUNTIME_DIR}/bus"

if [ ! -d "$RUNTIME_DIR" ]; then
    sudo install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" "$RUNTIME_DIR"
fi

if [ ! -S "$BUS_SOCKET" ]; then
    nohup dbus-daemon --session --address="unix:path=${BUS_SOCKET}" --nofork --nopidfile --syslog-only > /dev/null 2>&1 < /dev/null &
    sleep 1
fi

export XDG_RUNTIME_DIR="$RUNTIME_DIR"
export DBUS_SESSION_BUS_ADDRESS="unix:path=${BUS_SOCKET}"

mkdir -p "$HOME/.local/share/keyrings"
if [ ! -f "$HOME/.local/share/keyrings/default" ]; then
    cat > "$HOME/.local/share/keyrings/Default_keyring.keyring" <<'EOF'
[keyring]
display-name=Default keyring
ctime=0
mtime=0
lock-on-idle=false
lock-after=false
EOF
    printf 'Default_keyring' > "$HOME/.local/share/keyrings/default"
    chmod 600 "$HOME/.local/share/keyrings/Default_keyring.keyring" "$HOME/.local/share/keyrings/default"
fi

if ! pgrep -u "$USER_NAME" -x gnome-keyring-daemon >/dev/null 2>&1; then
    printf '\n' | gnome-keyring-daemon --daemonize --replace --unlock --components=secrets >/dev/null
fi

echo "DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS}"
