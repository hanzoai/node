#!/bin/sh
# The one command of the node VM. hanzod puts this beside config.yaml,
# registries.yaml and guard.nft in /etc/hanzo/node. A step that cannot be done
# stops the VM: a node that does not hold its data on the data disk, or is not
# guarded, must not serve.
set -eu

die() { echo "hanzo-node: $*" >&2; exit 1; }
say() { echo "hanzo-node: $*"; }

cfg=/etc/hanzo/node
disk=/dev/vdb
hanzo_data=/var/lib/hanzo/k3s
ZAP_SOCK="${HANZO_VM_ZAP_SOCK:-/run/hanzo-vm/zap.sock}"

[ -b "$disk" ] || die "data disk $disk is absent"
mkdir -p "$hanzo_data"
mount -t ext4 -o noatime "$disk" "$hanzo_data" || die "cannot mount $disk on $hanzo_data: no ext4 filesystem or a damaged one (fsck is not run here; hanzod formats a new disk on the host)"
grep -q " $hanzo_data ext4 " /proc/mounts || die "$hanzo_data is not the data disk"

mkdir -p "$hanzo_data/kubelet-state" "$hanzo_data/log" /var/lib/kubelet /var/log/pods
mount --bind "$hanzo_data/kubelet-state" /var/lib/kubelet || die "cannot bind /var/lib/kubelet"
mount --bind "$hanzo_data/log" /var/log/pods || die "cannot bind /var/log/pods"

grep -qw overlay /proc/filesystems || die "the guest kernel has no overlay filesystem"
[ -w /proc/sys/net/bridge/bridge-nf-call-iptables ] || die "the guest kernel has no bridge netfilter"
echo 1 > /proc/sys/net/ipv4/ip_forward || die "cannot enable ip_forward"
echo 1 > /proc/sys/net/bridge/bridge-nf-call-iptables || die "cannot enable bridge-nf-call-iptables"

command -v nft > /dev/null 2>&1 || die "nft is absent: this node does not serve unguarded"
nft -f "$cfg/guard.nft" || die "the guard rules did not load: this node does not serve unguarded"

mkdir -p /etc/hanzo/k3s
cp "$cfg/registries.yaml" /etc/hanzo/k3s/registries.yaml || die "cannot place registries.yaml"
echo -900 > /proc/self/oom_score_adj || say "oom_score_adj is not set"

# Supervise the hanzo-vm CRI ZAP server (/run/hanzo-vm/zap.sock) with stale-socket
# cleanup and bounded backoff (<1s initial respawn) so a crash (e.g. CriStopContainer EOF)
# recovers automatically before kubelet PLEG marks the node NotReady.
find_cri_bin() {
	for cand in \
		"${HANZO_VM_CRI_BIN:-}" \
		/opt/host-bin/hanzo-container \
		/opt/hanzo-stage3/hanzo-container \
		/usr/local/bin/hanzo-container; do
		if [ -n "$cand" ] && [ -x "$cand" ]; then
			printf '%s\n' "$cand"
			return 0
		fi
	done
	return 1
}

supervise_cri() {
	cri_bin="$1"
	cri_dir="$(dirname "$ZAP_SOCK")"
	cri_log="$cri_dir/hanzo-container.log"
	cri_pid=""
	cri_stopping=0
	backoff_step=0

	cri_stop() {
		cri_stopping=1
		if [ -n "$cri_pid" ]; then
			kill -TERM "$cri_pid" 2> /dev/null || true
			wait "$cri_pid" 2> /dev/null || true
		fi
		rm -f "$ZAP_SOCK"
		exit 0
	}
	trap cri_stop TERM INT

	while [ "$cri_stopping" -eq 0 ]; do
		mkdir -p "$cri_dir"
		rm -f "$ZAP_SOCK"
		start_s="$(date +%s 2> /dev/null || echo 0)"
		"$cri_bin" serve --socket "$ZAP_SOCK" >> "$cri_log" 2>&1 &
		cri_pid=$!
		crc=0
		wait "$cri_pid" || crc=$?
		cri_pid=""
		if [ "$cri_stopping" -ne 0 ]; then
			break
		fi
		rm -f "$ZAP_SOCK"
		end_s="$(date +%s 2> /dev/null || echo 0)"
		lived=$((end_s - start_s))
		if [ "$lived" -ge 10 ]; then
			backoff_step=0
		else
			backoff_step=$((backoff_step + 1))
		fi
		case "$backoff_step" in
			0|1) delay="0.2" ;;
			2)   delay="0.5" ;;
			3)   delay="1" ;;
			4)   delay="2" ;;
			*)   delay="5" ;;
		esac
		say "CRI server exited (code=$crc, lived=${lived}s); respawning on $ZAP_SOCK in ${delay}s"
		sleep "$delay" 2> /dev/null || sleep 1
	done
}

cri_sup=""
if cri_bin="$(find_cri_bin)"; then
	say "supervising CRI runtime ($cri_bin) on $ZAP_SOCK"
	supervise_cri "$cri_bin" &
	cri_sup=$!
	i=0
	while [ "$i" -lt 50 ]; do
		if [ -S "$ZAP_SOCK" ]; then
			break
		fi
		if ! kill -0 "$cri_sup" 2> /dev/null; then
			die "CRI supervisor exited before $ZAP_SOCK became ready"
		fi
		i=$((i + 1))
		sleep 0.2 2> /dev/null || sleep 1
	done
	[ -S "$ZAP_SOCK" ] || die "CRI socket $ZAP_SOCK did not become ready"
fi

cleanup() {
	if [ -n "$cri_sup" ]; then
		kill -TERM "$cri_sup" 2> /dev/null || true
		wait "$cri_sup" 2> /dev/null || true
		cri_sup=""
	fi
	rm -f "$ZAP_SOCK" 2> /dev/null || true
	sync
	for m in /var/log/pods /var/lib/kubelet "$hanzo_data"; do
		umount "$m" 2> /dev/null || umount -l "$m" 2> /dev/null || say "$m stays mounted"
	done
	sync
}

# Correlate kubelet's Node status with this guest boot before completing a join.
cat /proc/sys/kernel/random/boot_id > /run/hanzo-out/boot-id || die "cannot report guest boot identity"
export GOGC="${HANZO_K3S_GOGC:-20}"
export GOMEMLIMIT="${HANZO_K3S_GOMEMLIMIT:-768MiB}"
/opt/host-bin/k3s server --data-dir "$hanzo_data" --default-local-storage-path "$hanzo_data/storage" --private-registry /etc/hanzo/k3s/registries.yaml --config "$cfg/config.yaml" &
k3s=$!

stop() {
	trap '' TERM INT
	say "stopping k3s"
	kill -TERM "$k3s" 2> /dev/null || true
	wait "$k3s" 2> /dev/null || true
	cleanup
	exit 0
}
trap stop TERM INT

rc=0
wait "$k3s" || rc=$?
cleanup
exit "$rc"
