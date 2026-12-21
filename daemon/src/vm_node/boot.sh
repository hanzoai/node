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
rancher=/var/lib/rancher

[ -b "$disk" ] || die "data disk $disk is absent"
mkdir -p "$rancher"
mount -t ext4 -o noatime "$disk" "$rancher" || die "cannot mount $disk on $rancher: no ext4 filesystem or a damaged one (fsck is not run here; hanzod formats a new disk on the host)"
grep -q " $rancher ext4 " /proc/mounts || die "$rancher is not the data disk"

mkdir -p "$rancher/kubelet-state" "$rancher/log" /var/lib/kubelet /var/log/pods
mount --bind "$rancher/kubelet-state" /var/lib/kubelet || die "cannot bind /var/lib/kubelet"
mount --bind "$rancher/log" /var/log/pods || die "cannot bind /var/log/pods"

grep -qw overlay /proc/filesystems || die "the guest kernel has no overlay filesystem"
[ -w /proc/sys/net/bridge/bridge-nf-call-iptables ] || die "the guest kernel has no bridge netfilter"
echo 1 > /proc/sys/net/ipv4/ip_forward || die "cannot enable ip_forward"
echo 1 > /proc/sys/net/bridge/bridge-nf-call-iptables || die "cannot enable bridge-nf-call-iptables"

command -v nft > /dev/null 2>&1 || die "nft is absent: this node does not serve unguarded"
nft -f "$cfg/guard.nft" || die "the guard rules did not load: this node does not serve unguarded"

mkdir -p /etc/rancher/k3s
cp "$cfg/registries.yaml" /etc/rancher/k3s/registries.yaml || die "cannot place registries.yaml"
echo -900 > /proc/self/oom_score_adj || say "oom_score_adj is not set"

cleanup() {
	sync
	for m in /var/log/pods /var/lib/kubelet "$rancher"; do
		umount "$m" 2> /dev/null || umount -l "$m" 2> /dev/null || say "$m stays mounted"
	done
	sync
}

/opt/host-bin/k3s server --config "$cfg/config.yaml" &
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
