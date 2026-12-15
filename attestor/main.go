// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

// attestor is the testnet stand-in for the A-chain's PoAI attestation: it
// verifies signed compute receipts, closes emission epochs on the chain's clock,
// signs each Record as the pinned attester set, and submits the mints.
//
//	attestor serve      run the service (configuration by environment)
//	attestor check-keys <genesis.json> <seedfile>...
//	attestor decode <calldata-hex>
package main

import (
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
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve()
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
	fmt.Fprintln(os.Stderr, "usage: attestor serve | decode <calldata-hex> | check-keys <genesis.json> <seedfile>...")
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
	var nodes *NodeRegistry
	if p := env("ATTESTOR_NODES_FILE", ""); p != "" {
		nodes, err = LoadNodeRegistryFile(p)
		if err != nil {
			return err
		}
	}
	var models *ModelRegistry
	if p := env("ATTESTOR_MODELS_FILE", ""); p != "" {
		models, err = LoadModelRegistryFile(p)
		if err != nil {
			return err
		}
	}
	var sink *DatastoreSink
	if u := env("ATTESTOR_O11Y_URL", ""); u != "" {
		sink = &DatastoreSink{Endpoint: u, Token: env("ATTESTOR_O11Y_TOKEN", "")}
	}
	o11yStore := NewLocalO11yStore(env("ATTESTOR_O11Y_JOURNAL", ""), sink)
	strictV2 := env("ATTESTOR_ALLOW_LEGACY_V1", "") != "1"

	set := &Set{NetworkID: ai.NetworkID, AChain: achain, Generation: ai.Generation, Keys: sks}
	chain := &Chain{URLs: strings.Split(env("ATTESTOR_RPC", ""), ",")}
	svc := &Service{
		Network: env("ATTESTOR_NETWORK", "testnet"), ChainID: ai.ChainID, Set: set, Signers: signers,
		Ledger: NewLedger(poai.Default(ai.GenesisStart), 1), Chain: chain,
		Sub:  &Submitter{Chain: chain, Key: key, ChainID: new(big.Int).SetUint64(ai.ChainID)},
		done: map[string]bool{}, Rate: rate, Journal: env("ATTESTOR_JOURNAL", ""),
		Nodes: nodes, Models: models, O11y: o11yStore, StrictV2: strictV2,
	}

	if err := svc.replay(); err != nil {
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
