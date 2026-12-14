package main

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/luxfi/precompile/poai"
	"github.com/luxfi/warp"
)

// decode prints the payload of a mint or anchor transaction's input: what an
// attested envelope actually says. Read-only; used to audit what was submitted.
func decode(input string) error {
	b, err := hex.DecodeString(strings.TrimPrefix(input, "0x"))
	if err != nil || len(b) < 4 {
		return fmt.Errorf("not calldata")
	}
	sel := b[:4]
	e, err := warp.ParseEnvelope(b[4:])
	if err != nil {
		return err
	}
	m := e.Message
	fmt.Printf("selector %x  network %d  source %x  generation %d  payload %dB  mldsa-lane %v\n", sel, m.NetworkID, m.SourceChainID[:], m.SourceGeneration, len(m.Payload), e.HasMLDSACertSet())
	fmt.Printf("payload len %d (anchorAtt %d, record %d)\n", len(m.Payload), poai.AnchorAttestationSize, poai.RecordSize)
	switch sel[0] {
	case 0x0c:
		a, err := poai.UnmarshalAnchorAttestation(m.Payload)
		if err != nil {
			return err
		}
		fmt.Printf("anchor attestation: chain %d gen %d seqFloor %d era %d replayEpochs %d cumulative %s claimsRoot %x\n", a.ChainID, a.Generation, a.SeqFloor, a.Era, a.ReplayEpochs, a.Cumulative.Dec(), a.ClaimsRoot)
	case 0x07:
		r, err := poai.Unmarshal(m.Payload)
		if err != nil {
			return err
		}
		fmt.Printf("record: era %d epoch %d/%d requests %d quality %d work %d/%d gross %s fee %s cum %s seq %d issued %d expiry %d\n", r.Era, r.Epoch, r.EraEpochs, r.Requests, r.Quality, r.Work, r.EpochWork, r.Gross.Dec(), r.Fee.Dec(), r.CumulativeAfter.Dec(), r.Seq, r.Issued, r.Expiry)
	}
	return nil
}
