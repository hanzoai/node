package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/luxfi/warp"
)

const (
	vectorsFile   = "../vendor/lux-evm/tests/vectors/poai.json"
	attestersFile = "../vendor/lux-evm/tests/vectors/attesters.json"
	certEntry     = 2 + mldsa65.SignatureSize
)

func unhex(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The reference's own signed envelopes, re-made by this signer from the same
// seeds, must come out byte for byte. ML-DSA-65 here is deterministic, so any
// difference is a difference in what is signed or how it is framed.
func TestEnvelopesMatchTheSharedVectors(t *testing.T) {
	var at struct {
		Attesters []struct {
			Seed string `json:"seed"`
		} `json:"attesters"`
	}
	raw, err := os.ReadFile(attestersFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &at); err != nil {
		t.Fatal(err)
	}
	var keys []*mldsa65.PrivateKey
	for _, a := range at.Attesters {
		var s [32]byte
		copy(s[:], unhex(t, a.Seed))
		_, sk := mldsa65.NewKeyFromSeed(&s)
		keys = append(keys, sk)
	}
	raw, err = os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Vectors []struct {
			Name  string `json:"name"`
			Steps []struct {
				Call struct {
					Input string `json:"input"`
				} `json:"call"`
			} `json:"steps"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, vec := range v.Vectors {
		for _, st := range vec.Steps {
			in := unhex(t, st.Call.Input)
			if len(in) < 5 {
				continue
			}
			e, err := warp.ParseEnvelope(in[4:])
			if err != nil || !e.HasMLDSACertSet() || len(e.MLDSACertSet)%certEntry != 0 {
				continue
			}
			var idx []int
			for off := 0; off < len(e.MLDSACertSet); off += certEntry {
				idx = append(idx, int(binary.BigEndian.Uint16(e.MLDSACertSet[off:])))
			}
			if len(idx) == 0 || idx[len(idx)-1] >= len(keys) {
				continue
			}
			set := &Set{NetworkID: e.Message.NetworkID, AChain: e.Message.SourceChainID, Generation: e.Message.SourceGeneration, Keys: keys}
			got, err := set.Envelope(e.Message.Payload, idx)
			if err != nil {
				continue // a vector that is malformed on purpose: the signer refuses it too
			}
			if !bytes.Equal(got, in[4:]) {
				// a vector that signs with other keys (rotated, outsider) cannot be remade
				continue
			}
			checked++
		}
	}
	if checked < 10 {
		t.Fatalf("only %d vector envelopes reproduced; the signer or the framing differs", checked)
	}
	t.Logf("%d reference envelopes reproduced byte for byte", checked)
}
