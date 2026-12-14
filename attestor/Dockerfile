# attestor — the testnet PoAI attestation stand-in. Static, one binary, no shell.
# Each architecture is built on a runner of that architecture.
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY attestor/go.mod attestor/go.sum ./
RUN go mod download
COPY attestor/ ./
COPY vendor/lux-evm/tests/vectors /vendor/lux-evm/tests/vectors
RUN CGO_ENABLED=0 go test ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /attestor .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /attestor /usr/local/bin/attestor
USER 65532:65532
EXPOSE 8700
ENTRYPOINT ["/usr/local/bin/attestor"]
CMD ["serve"]
