package main

import (
	"encoding/json"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "decode" {
		if err := decode(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 3 || os.Args[1] != "check-keys" {
		fmt.Fprintln(os.Stderr, "usage: attestor decode <calldata-hex> | check-keys <genesis.json> <seedfile>...")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var g struct {
		Config struct {
			AI struct {
				Attesters []string `json:"attesters"`
			} `json:"aiMiningConfig"`
		} `json:"config"`
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_, pubs, err := loadSeeds(os.Args[3:])
	if err == nil {
		err = pinned(pubs, g.Config.AI.Attesters)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("ok: %d seeds derive the %d pinned attesters\n", len(pubs), len(g.Config.AI.Attesters))
}
