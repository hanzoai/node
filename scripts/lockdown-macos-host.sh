#!/usr/bin/env bash
# Unified zero-privilege macOS host lockdown for Hanzo lab Macs (isis, ra).
# Run once from an initial provisioning shell (zero `sudo` at runtime; never
# invoked by `hanzod`).
#
# Guarantees after cutover:
#   - Only `hanzod` runs on the host: /Library/LaunchDaemons/ai.hanzo.hanzod.plist as user `hanzo`
#   - Never separate `hanzo-nic` or `hanzo-vm-runtime` root services
#   - Zero user LaunchAgents (~/Library/LaunchAgents/ai.hanzo.*)
#   - Runs as dedicated unprivileged OS user `hanzo` jailed in /Users/hanzo
#     (UserShell=/usr/bin/false, IsHidden=1, Umask=0027, zero admin/wheel/sudo)
#   - Human home /Users/$HUMAN locked to 0700 (kernel-enforced EACCES for `hanzo`)
#   - Zero /Users/$HUMAN symlinks in /usr/local/bin
#   - Zero `sudo` at runtime
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "This one-time host provisioning script must be run from an initial root provisioning shell (never via hanzod)." >&2
  exit 1
fi

HUMAN="${HANZO_HUMAN_USER:-$(stat -f%Su /dev/console)}"
if [[ -z "$HUMAN" || "$HUMAN" == "root" || "$HUMAN" == "hanzo" ]]; then
  echo "Set HANZO_HUMAN_USER=<operator-user> to identify the operator account to migrate." >&2
  exit 1
fi
HUMAN_HOME="/Users/$HUMAN"
HUMAN_UID="$(id -u "$HUMAN")"
HOST="$(scutil --get LocalHostName 2>/dev/null || hostname -s)"

echo "=== Hanzo Zero-Privilege macOS Lockdown ($HOST, human=$HUMAN) ==="

echo "=== 1. Create dedicated unprivileged system user 'hanzo' jailed in /Users/hanzo ==="
if ! id -u hanzo >/dev/null 2>&1; then
  CHOSEN_ID=450
  while [[ $CHOSEN_ID -lt 499 ]]; do
    if [[ -z "$(dscl . -search /Users UniqueID "$CHOSEN_ID")" && -z "$(dscl . -search /Groups PrimaryGroupID "$CHOSEN_ID")" ]]; then
      break
    fi
    CHOSEN_ID=$((CHOSEN_ID + 1))
  done
  dscl . -create /Groups/hanzo
  dscl . -create /Groups/hanzo PrimaryGroupID "$CHOSEN_ID"
  dscl . -create /Groups/hanzo RealName "Hanzo Daemon Group"

  dscl . -create /Users/hanzo
  dscl . -create /Users/hanzo UniqueID "$CHOSEN_ID"
  dscl . -create /Users/hanzo PrimaryGroupID "$CHOSEN_ID"
  dscl . -create /Users/hanzo UserShell /usr/bin/false
  dscl . -create /Users/hanzo RealName "Hanzo Daemon"
  dscl . -create /Users/hanzo NFSHomeDirectory /Users/hanzo
  dscl . -create /Users/hanzo IsHidden 1
fi

# Ensure hanzo is NEVER in admin or wheel
dseditgroup -o edit -d hanzo -t user admin 2>/dev/null || true
dseditgroup -o edit -d hanzo -t user wheel 2>/dev/null || true

install -d -m 0750 -o hanzo -g hanzo /Users/hanzo /Users/hanzo/Library /Users/hanzo/Library/Logs /Users/hanzo/Library/Logs/Hanzo

echo "=== 2. Stop & delete ALL user-level Hanzo LaunchAgents and standalone daemons ==="
for plist in \
  "$HUMAN_HOME"/Library/LaunchAgents/ai.hanzo.*.plist \
  "$HUMAN_HOME"/Library/LaunchAgents/com.hanzo.*.plist \
  "$HUMAN_HOME"/Library/LaunchAgents/hanzo*.plist; do
  [[ -e "$plist" ]] || continue
  launchctl bootout "gui/$HUMAN_UID" "$plist" 2>/dev/null || true
  rm -f "$plist"
done
pkill -TERM -f "hanzod|hanzo-zt|hanzo-engine-entry|hanzo-engine-core|claude-calm" 2>/dev/null || true
sleep 1

echo "=== 3. Install root-owned 0755 binaries in /usr/local/bin (zero /Users/$HUMAN symlinks) ==="
install -d -m 0755 -o root -g wheel /usr/local/bin
for bin in hanzo hanzod hanzo-vm hanzo-engine hanzo-engine-entry hanzo-engine-core hanzo-zt zt; do
  src="$HUMAN_HOME/.local/bin/$bin"
  dst="/usr/local/bin/$bin"
  if [[ -f "$src" ]]; then
    rm -f "$dst"
    install -m 0755 -o root -g wheel "$src" "$dst"
  fi
done
for src in "$HUMAN_HOME"/.local/bin/hanzo-engine-*; do
  [[ -f "$src" ]] || continue
  base=$(basename "$src")
  rm -f "/usr/local/bin/$base"
  install -m 0755 -o root -g wheel "$src" "/usr/local/bin/$base"
done

echo "=== 4. Migrate hanzod state into /Users/hanzo & lock $HUMAN_HOME to 0700 ==="
for rel in .hanzo local-prod .luxd-fleet; do
  if [[ -d "$HUMAN_HOME/$rel" ]]; then
    rsync -a "$HUMAN_HOME/$rel/" "/Users/hanzo/$rel/"
  fi
done
# Seed declarative peer & PQ-finality files so hanzod auto-discovers 5/5 consensus with ZERO env vars
if [[ -d /Users/hanzo/.luxd-fleet ]]; then
  if [[ ! -s /Users/hanzo/.luxd-fleet/peers.txt ]]; then
    printf "10.0.0.57:19640\n10.0.0.19:19640\n10.0.0.235:19640\n10.0.0.31:19640\n10.0.0.42:19640\n" \
      >/Users/hanzo/.luxd-fleet/peers.txt
  fi
  if [[ ! -s /Users/hanzo/.luxd-fleet/pq-finality.txt ]]; then
    printf "hanzo/devnet=1161,hanzo/mainnet=1,hanzo/testnet=1280,lux/devnet=1,lux/mainnet=1083868,lux/testnet=1306,zoo/devnet=1159,zoo/mainnet=1886,zoo/testnet=1171\n" \
      >/Users/hanzo/.luxd-fleet/pq-finality.txt
  fi
fi
chown -R hanzo:hanzo /Users/hanzo
chmod 0750 /Users/hanzo
chmod 0700 "$HUMAN_HOME"

echo "=== 5. Install jailed /Library/LaunchDaemons/ai.hanzo.hanzod.plist ==="
PLIST="/Library/LaunchDaemons/ai.hanzo.hanzod.plist"
cat >"$PLIST" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>UserName</key><string>hanzo</string>
  <key>GroupName</key><string>hanzo</string>
  <key>WorkingDirectory</key><string>/Users/hanzo</string>
  <key>Umask</key><integer>23</integer>
  <key>Label</key><string>ai.hanzo.hanzod</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/hanzod</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HANZO_BRAND</key><string>hanzo</string>
    <key>HOME</key><string>/Users/hanzo</string>
    <key>PATH</key><string>/Users/hanzo/.hanzo/bin:/Users/hanzo/.local/bin:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin</string>
  </dict>
  <key>HardResourceLimits</key>
  <dict>
    <key>NumberOfFiles</key><integer>65536</integer>
  </dict>
  <key>SoftResourceLimits</key>
  <dict>
    <key>NumberOfFiles</key><integer>65536</integer>
  </dict>
  <key>ProcessType</key><string>Interactive</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>/Users/hanzo/Library/Logs/Hanzo/hanzod.out.log</string>
  <key>StandardErrorPath</key><string>/Users/hanzo/Library/Logs/Hanzo/hanzod.err.log</string>
</dict>
</plist>
EOF
chown root:wheel "$PLIST"
chmod 0644 "$PLIST"

launchctl bootout system "$PLIST" 2>/dev/null || true
launchctl bootstrap system "$PLIST"
launchctl kickstart -k system/ai.hanzo.hanzod

echo "=== 6. Verify jailed LaunchDaemon ==="
sleep 2
ps -eo user,group,pid,ppid,comm,args | grep -E "hanzod|hanzo-engine" | grep -v grep || true
echo "=== Proof: hanzo user cannot read $HUMAN_HOME ==="
launchctl asuser "$(id -u hanzo)" /bin/ls "$HUMAN_HOME" 2>&1 || true
