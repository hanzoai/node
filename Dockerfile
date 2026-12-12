# hanzo-chain — built for the architecture it is built on, and run on almost nothing.
#
# NO CROSS-COMPILE HERE. Each architecture is built on a runner of that
# architecture, so the binary that ships for an arch was compiled by a native
# toolchain rather than emulated. The lab runs both pools.
FROM rust:1-slim-bookworm AS build
WORKDIR /src

# git, because cargo needs it here. lux-node is a private git dependency and
# cargo's built-in fetcher resolved neither the URL rewrite nor the tag it is
# locked to — it authenticated and then reported the revision missing. Handing
# the fetch to git itself resolves both, and this base ships no git binary.
RUN apt-get update \
 && apt-get install --no-install-recommends -y git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
ENV CARGO_NET_GIT_FETCH_WITH_CLI=true

# Manifests first, so a source edit re-runs the compile and not the resolve.
COPY Cargo.toml Cargo.lock ./
COPY LICENSE README.md ./
COPY chain chain
COPY daemon daemon
COPY zap zap
# lux-node and lux-evm are vendored and patched in by path (Cargo.toml [patch]);
# without them the workspace does not resolve.
COPY vendor vendor

# Locked, and the lockfile ships: a resolver left free to drift builds a tree
# nobody ran. lux-node and lux-evm are vendored; every remaining git dependency
# is public. A gh_token secret, when given, is used for the fetch (rate limits)
# through a rewrite rather than an edit, so the lock stays valid; it is
# readable only by this command and lands in no layer.
RUN --mount=type=secret,id=gh_token,required=false \
    export GIT_CONFIG_GLOBAL=/tmp/gitcred && : > "$GIT_CONFIG_GLOBAL" && \
    if [ -s /run/secrets/gh_token ]; then \
      printf '[url "https://x-access-token:%s@github.com/"]\n\tinsteadOf = https://github.com/\n' "$(cat /run/secrets/gh_token)" > "$GIT_CONFIG_GLOBAL"; \
    fi && \
    git config --global --add url.https://github.com/.insteadOf ssh://git@github.com/ && \
    cargo build --release --locked -p hanzo-chain \
 && test -s target/release/hanzo-chain \
 && rm -f /tmp/gitcred

# cc, not static: hanzo-chain links libc and libgcc and nothing else, so the image is
# the binary plus the two libraries it names.
FROM gcr.io/distroless/cc-debian12
COPY --from=build /src/target/release/hanzo-chain /usr/local/bin/hanzo-chain
# The RPC and the validator mesh. A validator is named by the key it proves on
# every link, so the mesh port is not an admin surface and needs no gate of its
# own.
EXPOSE 9630 9631
ENTRYPOINT ["/usr/local/bin/hanzo-chain"]
