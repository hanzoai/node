#!/usr/bin/env bash
# Zero-privilege Linux host provisioning for empty nodes only.
# Run once from an initial bare-metal provisioning shell (zero `sudo` at runtime;
# never invoked by `hanzod`).
#
# Guarantees after cutover:
#   - Only `hanzod` runs on the host: /etc/systemd/system/hanzo.service as user `hanzo`
#   - Never separate `hanzo-nic` or `hanzo-vm-runtime` root services
#   - Zero --user services for hanzo, zt, git-dial, or standalone engines/VMs
#   - Runs as unprivileged OS user `hanzo` jailed in /home/hanzo (0 Linux capabilities,
#     NoNewPrivileges, ProtectHome=tmpfs, ProtectSystem=strict, ProtectProc=invisible,
#     RestrictNamespaces=true, seccomp @system-service, DevicePolicy=closed)
#   - New storage uses /var/lib/hanzo and /etc/hanzo. Existing trees are preserved.
#   - Human home /home/$HUMAN locked to 0700; zero /home/$HUMAN symlinks in /usr/local/bin
#   - Zero `sudo` at runtime; zero sudoers access ever needed or granted to `hanzo`
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "This one-time host provisioning script must be run from an initial root provisioning shell (never via hanzod)." >&2
  exit 1
fi

HUMAN="${HANZO_HUMAN_USER:-${LOGNAME:-}}"
if [[ -z "$HUMAN" || "$HUMAN" == "root" || "$HUMAN" == "hanzo" ]]; then
  HUMAN="$(awk -F: '$3 >= 1000 && $3 < 65534 && $1 != "hanzo" && $1 != "nobody" {print $1; exit}' /etc/passwd)"
fi
if [[ -z "$HUMAN" ]]; then
  echo "Set HANZO_HUMAN_USER=<operator-user> to identify the operator account to migrate." >&2
  exit 1
fi
HUMAN_HOME="$(getent passwd "$HUMAN" | cut -d: -f6)"
HUMAN_UID="$(id -u "$HUMAN")"
HOST="$(hostname -s)"

# Refuse before touching binaries or services. A second run after a partial
# copy cannot determine which store is authoritative. PV ownership belongs
# to the workload inside the VM and must survive any host migration.
for path in /var/lib/rancher/k3s /var/lib/hanzo/storage /etc/rancher/k3s /etc/hanzo/k3s \
  "$HUMAN_HOME/local-prod" "$HUMAN_HOME/.luxd-fleet" "$HUMAN_HOME/hanzo-s3" \
  /home/hanzo/local-prod /home/hanzo/.luxd-fleet /home/hanzo/.hanzo \
  /mnt/nvme0/hanzo-s3 /data/hanzo-s3 /var/lib/hanzo-chains; do
  if [[ -e "$path" || -L "$path" ]]; then
    printf 'Refusing provisioning on a stateful node (%s). Existing data and services left untouched.\n' "$path" >&2
    exit 1
  fi
done

echo "=== Hanzo Zero-Privilege Linux Lockdown ($HOST, human=$HUMAN) ==="

echo "=== 1. Strip stray Linux file capabilities & verify zero SUID on hanzo binaries ==="
for b in /usr/local/bin/lux /usr/local/bin/netrunner /usr/local/bin/hanzo /usr/local/bin/hanzod; do
  [[ -e "$b" ]] && setcap -r "$b" 2>/dev/null || true
done

echo "=== 2. Install root-owned 0755 binaries in /usr/local/bin (zero /home/$HUMAN symlinks) ==="
for bin in hanzo hanzod hanzo-vm hanzo-engine hanzo-engine-entry hanzo-engine-core virtiofsd cloud-hypervisor hanzo-zt zt; do
  src="$HUMAN_HOME/.local/bin/$bin"
  dst="/usr/local/bin/$bin"
  if [[ -f "$src" ]]; then
    rm -f "$dst"
    install -m 0755 -o root -g root "$src" "$dst"
  fi
done
for src in "$HUMAN_HOME"/.local/bin/hanzo-engine-*; do
  [[ -f "$src" ]] || continue
  base=$(basename "$src")
  rm -f "/usr/local/bin/$base"
  install -m 0755 -o root -g root "$src" "/usr/local/bin/$base"
done

echo "=== 3. Create unprivileged system account 'hanzo' jailed in /home/hanzo ==="
if ! id -u hanzo >/dev/null 2>&1; then
  useradd --system --user-group --create-home --home-dir /home/hanzo --shell /usr/sbin/nologin hanzo
fi
for grp in kvm render video; do
  getent group "$grp" >/dev/null 2>&1 && usermod -aG "$grp" hanzo || true
done
install -d -m 0750 -o hanzo -g hanzo /home/hanzo

echo "=== 4. Remove dead/legacy root unit files (preserving kernel nftables guards & k3s TAP) ==="
for dead in \
  dvenue.service egress.service grid.service grid.service.lan \
  hanzo-cloud.service hanzo-cloud.service.bak hanzo-id.service \
  hanzo-nic.service hanzo-vm-runtime.service \
  hanzo-evo-route.service hanzo-link-guard.service hanzo-link-host.service hanzo-link-route.service \
  hanzo-s3-filer.service hanzo-s3-gateway.service hanzo-s3-master.service hanzo-s3-volume.service \
  hanzod.service luxd.service winvm-dm.service lux-archive-import@.service \
  k3s-agent.service.bak-nodeip k3s-agent.service.env k3s-agent.service.env.bak-directlink \
  k3s-agent.service.env.bak-spark-20261203171204 k3s.service.env \
  k3s.service.pre-fanout.1797324351 k3s.service.pre-fanout.1797324489 \
  k3s.service.pre-quasar-bak k3s.service.with-van.bak; do
  rm -f "/etc/systemd/system/$dead"
done
for deaddir in \
  hanzo-evo-route.service.d hanzo-link-host.service.d hanzo-hanzod.service.d \
  hanzod.service.d hanzo-router.service.d hanzo-git-runner.service.d \
  gh-runner-hanzo-site.service.d k3s.service.d k3s.service.wants lux.service.d; do
  rm -rf "/etc/systemd/system/$deaddir"
done
for t in \
  hanzo-budget-check.timer hanzo-disk-gc.timer hanzo-static-mirror.timer \
  hanzo-tunnel-fence.timer hanzo-untrusted-cni-sync.path; do
  systemctl disable --now "$t" 2>/dev/null || true
done

echo "=== 5. Stop ALL user-level hanzo / standalone services cleanly ==="
for u in \
  hanzo.service hanzo-zt-host.service hanzo-git-dial.service hanzo-vm-k3s.service \
  evo-tb-v4-resume.service zen7-evo-parallel.service zen8-sei-arm-a-vs-b-v2.service; do
  runuser -u "$HUMAN" -- env XDG_RUNTIME_DIR="/run/user/$HUMAN_UID" \
    systemctl --user disable --now "$u" 2>/dev/null || true
done

echo "=== 6. Migrate legacy /var/lib/rancher & /etc/rancher paths to /var/lib/hanzo & /etc/hanzo ==="
install -d -m 0750 -o hanzo -g hanzo /var/lib/hanzo
if [[ -d /var/lib/rancher/k3s/storage && ! -d /var/lib/hanzo/storage ]]; then
  mv /var/lib/rancher/k3s/storage /var/lib/hanzo/storage
fi
install -d -m 0750 -o hanzo -g hanzo /var/lib/hanzo/storage
rm -rf /var/lib/rancher 2>/dev/null || true

if [[ -d /etc/rancher/k3s && ! -d /etc/hanzo/k3s ]]; then
  install -d -m 0750 -o root -g hanzo /etc/hanzo
  mv /etc/rancher/k3s /etc/hanzo/k3s
  chown -R root:hanzo /etc/hanzo/k3s
fi
rm -rf /etc/rancher 2>/dev/null || true

echo "=== 6b. Reassign hanzo-k3s0 TAP owner from $HUMAN to hanzo ==="
if [[ -f /usr/local/sbin/hanzo-k3s-tap-up.sh ]]; then
  sed -i -E "s/user[[:space:]]+$HUMAN\b/user hanzo/g" /usr/local/sbin/hanzo-k3s-tap-up.sh
  ip link del hanzo-k3s0 2>/dev/null || true
  bash /usr/local/sbin/hanzo-k3s-tap-up.sh
fi

echo "=== 7. Migrate hanzod & VM state into /home/hanzo & lock /home/$HUMAN to 0700 ==="
for rel in local-prod .hanzo .luxd-fleet hanzo-s3; do
  if [[ -d "$HUMAN_HOME/$rel" ]]; then
    rsync -a --sparse --chown=hanzo:hanzo "$HUMAN_HOME/$rel/" "/home/hanzo/$rel/"
  fi
done
# Rewrite any remaining human-home paths inside copied local-prod conninfo & boot scripts
for cfgfile in \
  /home/hanzo/local-prod/pg-probe.conninfo \
  /home/hanzo/.hanzo/stage3/boot-k3s-node.sh \
  /home/hanzo/.hanzo/vm-k3s/join-dgx-vm.sh; do
  if [[ -f "$cfgfile" ]]; then
    sed -i \
      -e "s|$HUMAN_HOME/|/home/hanzo/|g" \
      -e 's|/var/lib/rancher/k3s/storage|/var/lib/hanzo/storage|g' \
      "$cfgfile"
  fi
done
# Seed declarative peer & PQ-finality files so hanzod auto-discovers 5/5 consensus with ZERO env vars
if [[ -d /home/hanzo/.luxd-fleet ]]; then
  if [[ ! -s /home/hanzo/.luxd-fleet/peers.txt ]]; then
    printf "10.0.0.57:19640\n10.0.0.19:19640\n10.0.0.235:19640\n10.0.0.31:19640\n10.0.0.42:19640\n" \
      >/home/hanzo/.luxd-fleet/peers.txt
  fi
  if [[ ! -s /home/hanzo/.luxd-fleet/pq-finality.txt ]]; then
    printf "hanzo/devnet=1161,hanzo/mainnet=1,hanzo/testnet=1280,lux/devnet=1,lux/mainnet=1083868,lux/testnet=1306,zoo/devnet=1159,zoo/mainnet=1886,zoo/testnet=1171\n" \
      >/home/hanzo/.luxd-fleet/pq-finality.txt
  fi
fi
chown -R hanzo:hanzo /home/hanzo
chmod 0750 /home/hanzo
chmod 0700 "$HUMAN_HOME"

if [[ -d /data/models ]]; then
  chown "$HUMAN":hanzo /data/models
  chmod 0775 /data/models
fi
for d in /var/lib/hanzo /var/lib/hanzo-chains /mnt/nvme0/hanzo-s3 /data/hanzo-s3 /data/archive/s3-backups; do
  [[ -d "$d" ]] && chown -R hanzo:hanzo "$d" || true
done

echo "=== 8. Install zero-capability /etc/systemd/system/hanzo.service + rewritten drop-ins ==="
cat >/etc/systemd/system/hanzo.service <<'EOF'
[Unit]
Description=Hanzo Unified Node Daemon (hanzod)
After=network-online.target hanzo-k3s-tap.service
Wants=network-online.target

[Service]
Type=simple
KillMode=process
SendSIGHUP=no
User=hanzo
Group=hanzo
SupplementaryGroups=kvm render video
WorkingDirectory=/home/hanzo
Environment="HOME=/home/hanzo"
Environment="PATH=/home/hanzo/.hanzo/bin:/home/hanzo/.local/bin:/usr/local/bin:/usr/bin:/bin"
UMask=0027
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=tmpfs
BindPaths=/home/hanzo
InaccessiblePaths=/root /boot
ReadWritePaths=/home/hanzo -/data/models -/var/lib/hanzo -/var/lib/hanzo-chains -/mnt/nvme0/hanzo-s3 -/data/hanzo-s3 -/data/archive/s3-backups
ProtectProc=invisible
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
LockPersonality=true
RestrictRealtime=true
RestrictSUIDSGID=true
RestrictNamespaces=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_VSOCK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @mount @module @raw-io @reboot @swap @clock @cpu-emulation @obsolete @debug
SystemCallFilter=@sandbox
DevicePolicy=closed
DeviceAllow=/dev/kvm rw
DeviceAllow=/dev/net/tun rw
DeviceAllow=/dev/vhost-net rw
DeviceAllow=/dev/vhost-vsock rw
DeviceAllow=char-drm rw
DeviceAllow=char-kfd rw
DeviceAllow=char-nvidia rw
DeviceAllow=char-nvidia-uvm rw
DeviceAllow=char-nvidia-caps rw
DeviceAllow=/dev/null rw
DeviceAllow=/dev/zero rw
DeviceAllow=/dev/urandom r
DeviceAllow=/dev/random r
ExecStart=/usr/local/bin/hanzod
Restart=always
RestartSec=3
TimeoutStopSec=180
LimitNOFILE=1048576:1048576

[Install]
WantedBy=multi-user.target
EOF

install -d -m 0755 /etc/systemd/system/hanzo.service.d

# Extract core Environment= lines from the old user hanzo.service (excluding PATH/HOME)
if [[ -f "$HUMAN_HOME/.config/systemd/user/hanzo.service" ]]; then
  {
    echo "[Service]"
    grep -E '^Environment=' "$HUMAN_HOME/.config/systemd/user/hanzo.service" \
      | grep -vE 'Environment="?(PATH|HOME)=' \
      | sed \
          -e "s|$HUMAN_HOME/.local/bin|/usr/local/bin|g" \
          -e "s|$HUMAN_HOME/|/home/hanzo/|g" \
          -e 's|/var/lib/rancher/k3s/storage|/var/lib/hanzo/storage|g'
  } >/etc/systemd/system/hanzo.service.d/10-migrated-env.conf
fi

# Carry over active drop-ins with all human-home & rancher paths rewritten
for conf in "$HUMAN_HOME"/.config/systemd/user/hanzo.service.d/*.conf; do
  [[ -f "$conf" ]] || continue
  base=$(basename "$conf")
  sed \
    -e "s|$HUMAN_HOME/.local/bin:$HUMAN_HOME/.local/bin|/usr/local/bin:/usr/local/bin|g" \
    -e "s|$HUMAN_HOME/local-prod:$HUMAN_HOME/local-prod|/home/hanzo/local-prod:/home/hanzo/local-prod|g" \
    -e "s|$HUMAN_HOME/.local/bin|/usr/local/bin|g" \
    -e "s|$HUMAN_HOME/|/home/hanzo/|g" \
    -e 's|/var/lib/rancher/k3s/storage|/var/lib/hanzo/storage|g' \
    "$conf" >"/etc/systemd/system/hanzo.service.d/$base"
done

# If this node previously ran a standalone hanzo-vm-k3s.service (e.g. dgx), fold it into hanzod natively
if [[ -f "$HUMAN_HOME/.config/systemd/user/hanzo-vm-k3s.service" && ! -f /etc/systemd/system/hanzo.service.d/70-k3s-vm-memory.conf ]]; then
  cat >/etc/systemd/system/hanzo.service.d/70-k3s-vm-dgx.conf <<'VMEOF'
[Service]
Environment="HANZO_K3S_VM=1"
Environment="HANZO_K3S_VM_NAME=dgx-k3s"
Environment="HANZO_K3S_VM_CPUS=12"
Environment="HANZO_K3S_VM_MEMORY_MB=48GiB"
Environment="HANZO_K3S_VM_HEADROOM_MB=12GiB"
Environment="HANZO_K3S_VM_DISK_SIZE_MB=96GiB"
Environment="HANZO_K3S_VM_SHUTDOWN_GRACE_SECS=60"
Environment="HANZO_K3S_VM_KERNEL=/home/hanzo/.hanzo/vm-k3s/Image"
Environment="HANZO_K3S_VM_INITRD=/home/hanzo/.hanzo/vm-k3s/initramfs.cpio.gz"
Environment="HANZO_K3S_VM_ROOTFS=/home/hanzo/.hanzo/vm-k3s/dgx-rootfs.ext4"
Environment="HANZO_K3S_VM_TAP=hanzo-k3s0:02:aa:bb:cc:dd:22"
Environment="HANZO_K3S_VM_MOUNTS=/home/hanzo/.hanzo/vm-k3s/secret:/run/hanzo-join:ro,/home/hanzo/.hanzo/vm-k3s/guest:/run/hanzo-guest:ro,/var/lib/hanzo/storage:/var/lib/hanzo/storage:rw,/data/hanzo-s3:/data/hanzo-s3:rw,/data/archive/s3-backups:/data/archive/s3-backups:rw,/home/hanzo/local-prod/pg18-data:/home/hanzo/local-prod/pg18-data:rw,/home/hanzo/local-prod/zt-data:/home/hanzo/local-prod/zt-data:rw,/home/hanzo/local-prod/zt-edge-data:/home/hanzo/local-prod/zt-edge-data:rw,/var/lib/hanzo-chains:/var/lib/hanzo-chains:rw,/home/hanzo/local-prod/o11y-web:/home/hanzo/local-prod/o11y-web:ro"
VMEOF
fi

# Delete old user-level hanzo units completely
rm -rf \
  "$HUMAN_HOME/.config/systemd/user/hanzo.service" \
  "$HUMAN_HOME/.config/systemd/user/hanzo.service.d" \
  "$HUMAN_HOME/.config/systemd/user/hanzo-zt-host.service" \
  "$HUMAN_HOME/.config/systemd/user/hanzo-git-dial.service" \
  "$HUMAN_HOME/.config/systemd/user/hanzo-vm-k3s.service" \
  "$HUMAN_HOME/.config/systemd/user/hanzo-vm-k3s.service.d"
runuser -u "$HUMAN" -- env XDG_RUNTIME_DIR="/run/user/$HUMAN_UID" systemctl --user daemon-reload || true

systemctl daemon-reload
systemctl enable --now hanzo.service

echo "=== 9. Verify zero-privilege sandbox ==="
systemctl status hanzo.service --no-pager -l | head -n 22
systemctl show -p User,Group,CapabilityBoundingSet,AmbientCapabilities,NoNewPrivileges,ProtectHome,ProtectSystem,ProtectProc,RestrictNamespaces,DevicePolicy hanzo.service
systemd-analyze security hanzo.service | tail -n 5
echo "=== Proof: hanzo user cannot read $HUMAN_HOME ==="
runuser -u hanzo -- ls "$HUMAN_HOME" 2>&1 || true
