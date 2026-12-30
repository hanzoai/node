# Offline native K3s guest transport

The isolated Rust module `native.rs` is compiled in daemon tests only. It
uses the existing serde_yaml dependency. Neither SystemVm nor the managed
VM launcher reads this profile. Keep the current guest owner in place.

## Boundary

Use `parse` on a transport-only YAML document and two separate K3s bootstrap
environment entries, or `render` on the same eight ordered or unordered
key/value pairs before merging any configuration. Supply a separate
`Enrollment` only from an approved provisioner that has already authenticated
the VM socket reservation, service identities, private directories, intended
Quasar cluster and certificate issuers. Supply `None` if any are unavailable.
No enrolled production mapping is provided. The parser cannot validate a
certificate, inspect a mount or prove the caller's authority. Never derive
the enrollment from guest YAML or trust a guest's claim of enrollment.

The result contains six K3s config keys and separate guest and host environment
pairs. Reconstruct configuration using only the returned values. The
transport fragment belongs in the document read by `k3s server --config`
alongside independently validated guest settings. A future integration must
reject duplicate settings across all inputs, including additional config
files, command arguments and inherited environment. Keep the current
`render::k3s_config` HTTP(S) datastore, join logic and VM boot script out of
this path. Do not append the fragment to their output. The managed script
assumes a secondary disk and is incompatible with root-only rehearsal.

* K3s `pkg/datastore/quasarzap/backend.go` takes one `zap+pq://` prefix,
  ordered comma-separated authorities and optional exact `?server-name=`.
  This profile supports canonical DNS or IPv4 on port 9182. Without a common
  server name each authority needs its own matching certificate SAN.
  Explicit datastore CA, certificate and key filenames prevent discovery of
  unrelated identities. Verify the server requests client authentication.
* K3s `pkg/cluster/bootstrapzap` requires host CID 2, a reserved port and a
  private TLS directory. The matching hanzod settings use the approved
  VSOCK Unix path with the port suffix and a separate server TLS directory.
  The VM and hanzod must share a host UID. Require private UID-owned
  directories (0700), a 0600 socket, regular ca.crt, tls.crt and tls.key
  files, private 0600 keys, distinct service identities and a dedicated
  bootstrap CA limited to that guest. Check real file identities and mounts
  before use. Bootstrap server SAN is `k3s-bootstrap.hanzo.internal`.
  K3s revision 3b132b1 and node `ha/bootstrap_zap.rs` use TLS 1.3,
  ML-KEM-1024 and ML-DSA-65. The hybrid text in the K3s bootstrap guide
  is obsolete. Require an actual mutual handshake and reject hybrid peers.
* K3s `pkg/agent/hanzovm/client.go` selects the default private Unix socket.
  Require the approved pinned runtime, capabilities handshake, image and
  container operations through that socket and preserved workload policy.

## Activation hold

The Cloud Hypervisor forwarding convention alone supplies no listener.
Linux VM revision 35435a42 exposes AF_VSOCK in `vm-linux/src/vm.rs`.
Its loopback TCP exposure cannot supply the private Unix bridge. A service
must first establish a reserved port and socket pair, enforce active guest
CID and host peer ownership throughout the connection lifetime, reject stale
reuse, and pass bootstrap mTLS unchanged. Ports 1024, 1025 and 3691 already
belong to VM control, forwarding and GPU. All fixture addresses and ports
are synthetic. No production port or approved issuer is implied.

Before any separate activation, complete the independent owner interlocks
in `../cluster/external-owner.md`. Rehearse authenticated bootstrap, registry
progress in the same cluster, rejected wrong-peer connections, and real
guest continuity across daemon replacement and rollback. Do not start K3s
to inspect an unproven cluster. Bootstrap can create a lock or save data.
