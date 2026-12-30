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

cleanup() {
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
