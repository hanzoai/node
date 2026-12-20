// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

// attestor is the testnet stand-in for the A-chain's PoAI attestation: it
// verifies signed compute receipts, closes emission epochs on the chain's clock,
// signs each Record as the pinned attester set, and submits the mints.
//
//	attestor serve      run the service (configuration by environment)
//	attestor audit      re-derive an epoch history from its stored evidence and report any disagreement
//	attestor check-keys <genesis.json> <seedfile>...
//	attestor decode <calldata-hex>
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/holiman/uint256"
	"github.com/luxfi/crypto"
	"github.com/luxfi/precompile/poai"

	"hanzo.ai/attestor/receipt"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve()
	case "audit":
		err = auditCmd()
	case "decode":
		if len(os.Args) != 3 {
			usage()
		}
		err = decode(os.Args[2])
	case "check-keys":
		if len(os.Args) < 4 {
			usage()
		}
		err = checkKeys(os.Args[2], os.Args[3:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: attestor serve | audit | decode <calldata-hex> | check-keys <genesis.json> <seedfile>...")
	os.Exit(2)
}

type genesis struct {
	Config struct {
		AI struct {
			AChainID     string   `json:"aChainId"`
			Attesters    []string `json:"attesters"`
			Threshold    int      `json:"threshold"`
			Generation   uint64   `json:"generation"`
			ChainID      uint64   `json:"chainId"`
			NetworkID    uint32   `json:"networkId"`
			GenesisStart uint64   `json:"genesisStart"`
		} `json:"aiMiningConfig"`
	} `json:"config"`
}

func readGenesis(path string) (*genesis, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var g genesis
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, err
	}
	if len(g.Config.AI.Attesters) == 0 {
		return nil, errors.New("genesis has no aiMiningConfig")
	}
	return &g, nil
}

func checkKeys(genesisPath string, seeds []string) error {
	g, err := readGenesis(genesisPath)
	if err != nil {
		return err
	}
	_, pubs, err := loadSeeds(seeds)
	if err == nil {
		err = pinned(pubs, g.Config.AI.Attesters)
	}
	if err != nil {
		return err
	}
	fmt.Printf("ok: %d seeds derive the %d pinned attesters\n", len(pubs), len(g.Config.AI.Attesters))
	return nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// serve is configured by environment so no secret rides in argv. Key material
// is read from files (mounted from KMS): ATTESTOR_SEEDS is a comma-separated
// list of seed files in attester order; ATTESTOR_SUBMIT_KEY is a hex secp256k1
// key file for the account that pays gas.
func serve() error {
	g, err := readGenesis(env("ATTESTOR_GENESIS", "/genesis/genesis.json"))
	if err != nil {
		return err
	}
	ai := g.Config.AI
	sks, pubs, err := loadSeeds(strings.Split(env("ATTESTOR_SEEDS", ""), ","))
	if err != nil {
		return err
	}
	if err := pinned(pubs, ai.Attesters); err != nil {
		return err
	}
	ac, err := hex.DecodeString(strings.TrimPrefix(ai.AChainID, "0x"))
	if err != nil || len(ac) != 32 {
		return errors.New("genesis aChainId is not 32 bytes")
	}
	var achain [32]byte
	copy(achain[:], ac)
	kraw, err := os.ReadFile(env("ATTESTOR_SUBMIT_KEY", ""))
	if err != nil {
		return err
	}
	key, err := crypto.HexToECDSA(strings.TrimPrefix(strings.TrimSpace(string(kraw)), "0x"))
	if err != nil {
		return errors.New("submit key is not a secp256k1 hex key")
	}
	rate, overflow := uint256.FromDecimal(env("ATTESTOR_WEI_PER_MICRO_USD", "100000000000000"))
	if overflow != nil {
		return errors.New("bad ATTESTOR_WEI_PER_MICRO_USD")
	}
	var signers []int
	for i := 0; i < ai.Threshold; i++ {
		signers = append(signers, i)
	}
	set := &Set{NetworkID: ai.NetworkID, AChain: achain, Generation: ai.Generation, Keys: sks}
	chain := &Chain{URLs: strings.Split(env("ATTESTOR_RPC", ""), ",")}
	pol, err := loadPolicy(ai.NetworkID, ai.GenesisStart)
	if err != nil {
		return err
	}
	ds, err := datastore(ai.NetworkID)
	if err != nil {
		return err
	}
	var stores Stores
	var arch Archive
	if j := env("ATTESTOR_JOURNAL", ""); j != "" {
		jr := &Journal{Path: j}
		stores, arch = append(stores, jr), jr
	}
	if ds != nil {
		if err := ds.Ensure(context.Background()); err != nil {
			return err
		}
		stores, arch = append(stores, ds), ds
	}
	if len(stores) == 0 {
		return errors.New("no store: set ATTESTOR_JOURNAL or ATTESTOR_DATASTORE_URL; evidence that is not kept is not accepted")
	}
	svc := &Service{
		Network: env("ATTESTOR_NETWORK", "testnet"), ChainID: ai.ChainID, Policy: pol, Set: set, Signers: signers,
		Ledger: NewLedger(ai.NetworkID, pol.Params, 1), Chain: chain,
		Sub:  &Submitter{Chain: chain, Key: key, ChainID: new(big.Int).SetUint64(ai.ChainID)},
		done: map[string]bool{}, counts: map[string]uint64{}, Rate: rate, Store: stores, Archive: arch,
	}

	if err := svc.replay(context.Background()); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	every, _ := strconv.Atoi(env("ATTESTOR_CLOSE_SECS", "60"))
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(every) * time.Second):
			}
			if err := svc.Close(ctx); err != nil {
				log.Printf("close: %v", err)
			}
		}
	}()
	srv := &http.Server{Addr: env("ATTESTOR_LISTEN", ":8700"), Handler: svc.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); srv.Shutdown(context.Background()) }()
	log.Printf("attestor %s: %d attesters, threshold %d, listening %s", svc.Network, len(sks), ai.Threshold, srv.Addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

type operator struct {
	Node     string `json:"node"`     // 32-byte node id, hex
	Provider string `json:"provider"` // payout address
}

// loadPolicy reads what the verifier trusts. All of it is public material: the
// issuer's public key and the operator registry. Mainnet is refused outright,
// with no switch: this process settles only the other networks.
func loadPolicy(network uint32, genesisStart uint64) (*Policy, error) {
	if network == 36963 {
		return nil, errors.New("this attestor does not settle mainnet: the A-chain does")
	}
	var issuers [][]byte
	for _, h := range strings.Split(env("ATTESTOR_USAGE_ISSUER", ""), ",") {
		k, err := hex.DecodeString(strings.TrimSpace(h))
		if err != nil || len(k) != receipt.PublicKeySize {
			return nil, fmt.Errorf("ATTESTOR_USAGE_ISSUER is a comma-separated list of hex ML-DSA-65 public keys (%d bytes each)", receipt.PublicKeySize)
		}
		issuers = append(issuers, k)
	}
	quorum, err := strconv.Atoi(env("ATTESTOR_USAGE_QUORUM", "1"))
	if err != nil || quorum < 1 || quorum > len(issuers) {
		return nil, fmt.Errorf("ATTESTOR_USAGE_QUORUM must be 1 to %d, the number of pinned issuers", len(issuers))
	}
	for i, a := range issuers {
		for _, b := range issuers[:i] {
			if bytes.Equal(a, b) {
				return nil, errors.New("ATTESTOR_USAGE_ISSUER repeats a key")
			}
		}
	}
	raw, err := os.ReadFile(env("ATTESTOR_OPERATORS", ""))
	if err != nil {
		return nil, fmt.Errorf("operators: %w", err)
	}
	var ops []operator
	if err := json.Unmarshal(raw, &ops); err != nil {
		return nil, fmt.Errorf("operators: %w", err)
	}
	reg := map[receipt.ID][20]byte{}
	for _, o := range ops {
		id, err := unhexID(o.Node)
		if err != nil {
			return nil, fmt.Errorf("operators: node %q: %w", o.Node, err)
		}
		a, err := addr20(o.Provider)
		if err != nil {
			return nil, fmt.Errorf("operators: provider %q: %w", o.Provider, err)
		}
		reg[id] = a
	}
	if len(reg) == 0 {
		return nil, errors.New("operators: none registered")
	}
	return &Policy{Network: network, Issuers: issuers, Quorum: quorum, Operators: reg, Params: poai.Default(genesisStart), MaxAge: 7 * 24 * 3600, MaxSkew: 60}, nil
}

func addr20(s string) (a [20]byte, err error) {
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"))
	if err != nil || len(b) != 20 {
		return a, errors.New("want a 20-byte hex address")
	}
	copy(a[:], b)
	return a, nil
}

// datastore is the shared evidence store, or nil when none is configured. Its
// password is read from a file mounted from KMS, never from argv or the
// environment.
func datastore(network uint32) (*Datastore, error) {
	u := env("ATTESTOR_DATASTORE_URL", "")
	if u == "" {
		return nil, nil
	}
	d := &Datastore{URL: u, Database: env("ATTESTOR_DATASTORE_DB", "hanzo"), User: env("ATTESTOR_DATASTORE_USER", "default"), Network: network}
	if f := env("ATTESTOR_DATASTORE_PASSWORD_FILE", ""); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		d.Password = strings.TrimSpace(string(b))
	}
	return d, nil
}

// auditCmd re-derives the history in the store and exits non-zero on any
// disagreement. It reads the same store the service writes, with the same
// policy, and shares no memory with the service.
func auditCmd() error {
	g, err := readGenesis(env("ATTESTOR_GENESIS", "/genesis/genesis.json"))
	if err != nil {
		return err
	}
	ai := g.Config.AI
	pol, err := loadPolicy(ai.NetworkID, ai.GenesisStart)
	if err != nil {
		return err
	}
	rate, overflow := uint256.FromDecimal(env("ATTESTOR_WEI_PER_MICRO_USD", "100000000000000"))
	if overflow != nil {
		return errors.New("bad ATTESTOR_WEI_PER_MICRO_USD")
	}
	var arch Archive
	if ds, err := datastore(ai.NetworkID); err != nil {
		return err
	} else if ds != nil {
		arch = ds
	} else if j := env("ATTESTOR_JOURNAL", ""); j != "" {
		arch = &Journal{Path: j}
	} else {
		return errors.New("nothing to audit: set ATTESTOR_DATASTORE_URL or ATTESTOR_JOURNAL")
	}
	var chain *Chain
	if rpc := env("ATTESTOR_RPC", ""); rpc != "" {
		chain = &Chain{URLs: strings.Split(rpc, ",")}
	}
	rep, err := Audit(context.Background(), pol, rate, arch, chain)
	if err != nil {
		return err
	}
	fmt.Printf("evidence %d  epochs %d  settled %d  confirmed on chain %d  head %x\n", rep.Evidence, rep.Epochs, rep.Settled, rep.OnChain, rep.LastDigest[:8])
	for _, p := range rep.Problems {
		fmt.Println("PROBLEM:", p)
	}
	if len(rep.Problems) > 0 {
		return fmt.Errorf("%d problems", len(rep.Problems))
	}
	return nil
}
