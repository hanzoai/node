# Hanzo OS supplies the toolchain and VM test providers.
export CARGO_BUILD_JOBS ?= 2
export RUST_TEST_THREADS ?= 2
export CARGO_NET_GIT_FETCH_WITH_CLI := true
export GIT_CONFIG_GLOBAL := $(CURDIR)/.hanzo/gitconfig
export GIT_CONFIG_NOSYSTEM := 1
export GIT_TERMINAL_PROMPT := 0

export RUSTC_WRAPPER :=
export CARGO_BUILD_RUSTC_WRAPPER :=

provider = $(or $(firstword $(wildcard $(addsuffix /$(1),/usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin))),$(error missing VM provider $(1)))
verify = cargo test --locked --profile ci

.PHONY: check tools release-linux release-darwin release-windows
check: tools
	$(verify) -p hanzod --lib -- ha:: socket::tests vm_node:: cluster:: sync::tests network_worker:: chain_native_zap:: hardening:: mesh_rns::
	$(verify) -p hanzod --bin hanzod -- research::tests research::fence vm_manager::tests auth::tests engine::tests cluster::read
	$(verify) -p hanzod --test usage --test engine_lifecycle
	$(verify) -p hanzod --test p0_failure_matrix -- --test-threads 1
	$(verify) -p hanzo-poai -p hanzo-chain -p hanzo-steward
	cargo test --manifest-path kv/Cargo.toml

tools:
	$(call provider,mke2fs) -V
	$(call provider,systemctl) --version
	$(call provider,nft) --version
	$(call provider,unshare) --version
	rustc --version | grep -F 'rustc 1.100.1 '
	cargo --version | grep -F 'cargo 1.100.1 '

release-linux: tools
	bash .hanzo/scripts/build.sh $(ARCH)

release-darwin: tools
	bash .hanzo/scripts/build-darwin.sh $(ARCH)

release-windows: tools
	bash .hanzo/scripts/build-windows.sh
