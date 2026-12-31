# hanzo-chain — built for the architecture it is built on, and run on almost nothing.
#
# NO CROSS-COMPILE HERE. Each architecture is built on a runner of that
# architecture, so the binary that ships for an arch was compiled by a native
# toolchain rather than emulated. The lab runs both pools.
FROM rust:1-slim-bookworm AS build
WORKDIR /src

# git, because cargo may fetch locked workspace git dependencies over HTTPS.
RUN apt-get update \
 && apt-get install --no-install-recommends -y git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
ENV CARGO_NET_GIT_FETCH_WITH_CLI=true

# Manifests first, so a source edit re-runs the compile and not the resolve.
COPY Cargo.toml Cargo.lock ./
COPY LICENSE README.md ./
COPY chain chain
COPY daemon daemon
COPY o11y o11y
COPY vendor vendor
COPY zap zap

# Locked, and the lockfile ships: a resolver left free to drift builds a tree
# nobody ran. Core chain crates (`lux-node`, `lux-evm`, `lux-consensus`) are
# vendored under `vendor/` so no private repository credential is required.
RUN GIT_TERMINAL_PROMPT=0 cargo build --release --locked -p hanzo-chain \
 && test -s target/release/hanzo-chain

# cc, not static: hanzo-chain links libc and libgcc and nothing else, so the image is
# the binary plus the two libraries it names.
FROM gcr.io/distroless/cc-debian12
COPY --from=build /src/target/release/hanzo-chain /usr/local/bin/hanzo-chain
# The RPC and the validator mesh. A validator is named by the key it proves on
# every link, so the mesh port is not an admin surface and needs no gate of its
# own.
EXPOSE 9630 9631
ENTRYPOINT ["/usr/local/bin/hanzo-chain"]
