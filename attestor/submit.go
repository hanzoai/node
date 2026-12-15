// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"

	"github.com/luxfi/crypto"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/geth/common/hexutil"
	"github.com/luxfi/geth/core/types"
)

// The precompile every PoAI chain registers (aiMiningConfig).
var precompile = common.HexToAddress("0x0300000000000000000000000000000000000000")

// Selectors, first four calldata bytes as a big-endian u32 (luxfi/precompile ai).
const (
	selMint        uint32 = 0x07000000
	selClaimed     uint32 = 0x09000000
	selApplyAnchor uint32 = 0x0c000000
)

// Chain is a JSON-RPC endpoint of the Hanzo chain (/v1/chain/hanzo/rpc).
type Chain struct {
	URLs []string // every seat: the mempool does not gossip, so a send reaches all
	HTTP *http.Client
}

// send broadcasts a raw transaction to every seat; it succeeds if any took it.
func (c *Chain) send(ctx context.Context, raw string) error {
	var first error
	ok := false
	for _, u := range c.URLs {
		if _, err := c.callAt(ctx, u, "eth_sendRawTransaction", raw); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		ok = true
	}
	if !ok {
		return first
	}
	return nil
}

func (c *Chain) call(ctx context.Context, method string, params ...any) (json.RawMessage, error) {
	var last error
	for _, u := range c.URLs {
		r, err := c.callAt(ctx, u, method, params...)
		if err == nil {
			return r, nil
		}
		last = err
	}
	return nil, last
}

func (c *Chain) callAt(ctx context.Context, url, method string, params ...any) (json.RawMessage, error) {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/json")
	h := c.HTTP
	if h == nil {
		h = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := h.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var out struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}
	if out.Error != nil {
		return nil, fmt.Errorf("%s: %s", method, out.Error.Message)
	}
	return out.Result, nil
}

func (c *Chain) hexU64(ctx context.Context, method string, params ...any) (uint64, error) {
	r, err := c.call(ctx, method, params...)
	if err != nil {
		return 0, err
	}
	var s string
	if err := json.Unmarshal(r, &s); err != nil {
		return 0, err
	}
	return hexutil.DecodeUint64(s)
}

// Claimed reports whether the chain has spent the claim: the settlement's own
// memory, read from the chain rather than from this process.
func (c *Chain) Claimed(ctx context.Context, claim [32]byte) (bool, error) {
	r, err := c.call(ctx, "eth_call", map[string]string{"to": precompile.Hex(), "data": hexutil.Encode(calldata(selClaimed, claim[:]))}, "latest")
	if err != nil {
		return false, err
	}
	var s string
	if err := json.Unmarshal(r, &s); err != nil {
		return false, err
	}
	b, err := hexutil.Decode(s)
	if err != nil || len(b) != 32 {
		return false, errors.New("claimed: not a 32-byte answer")
	}
	return b[31] == 1, nil
}

// Timestamp is the latest block's time, the clock the precompile judges expiry
// and epoch closure by.
func (c *Chain) Timestamp(ctx context.Context) (uint64, error) {
	r, err := c.call(ctx, "eth_getBlockByNumber", "latest", false)
	if err != nil {
		return 0, err
	}
	var b struct {
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal(r, &b); err != nil {
		return 0, err
	}
	return hexutil.DecodeUint64(b.Timestamp)
}

// Submitter signs and sends calldata to the PoAI precompile. Anyone may pay for
// a mint: a record carries its own authority.
type Submitter struct {
	Chain   *Chain
	Key     *ecdsa.PrivateKey
	ChainID *big.Int
	Polls   int           // receipt polls before giving up; 120 if zero
	Every   time.Duration // between polls; one second if zero
}

func calldata(sel uint32, envelope []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, sel), envelope...)
}

// Send submits calldata and waits for the receipt; it fails if the call reverts.
func (s *Submitter) Send(ctx context.Context, data []byte) (*types.Receipt, error) {
	from := crypto.PubkeyToAddress(s.Key.PublicKey)
	nonce, err := s.Chain.hexU64(ctx, "eth_getTransactionCount", from.Hex(), "pending")
	if err != nil {
		return nil, err
	}
	r, err := s.Chain.call(ctx, "eth_getBlockByNumber", "latest", false)
	if err != nil {
		return nil, err
	}
	var blk struct {
		BaseFee string `json:"baseFeePerGas"`
	}
	if err := json.Unmarshal(r, &blk); err != nil {
		return nil, err
	}
	base, err := hexutil.DecodeBig(blk.BaseFee)
	if err != nil {
		return nil, err
	}
	tip := big.NewInt(1_000_000_000)
	tx := types.NewTx(&types.DynamicFeeTx{
		ChainID: s.ChainID, Nonce: nonce, GasTipCap: tip, GasFeeCap: new(big.Int).Add(new(big.Int).Mul(base, big.NewInt(2)), tip),
		Gas: 3_000_000, To: &precompile, Data: data,
	})
	signed, err := types.SignTx(tx, types.LatestSignerForChainID(s.ChainID), s.Key)
	if err != nil {
		return nil, err
	}
	raw, err := signed.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if err := s.Chain.send(ctx, hexutil.Encode(raw)); err != nil {
		return nil, err
	}
	polls, every := s.Polls, s.Every
	if polls == 0 {
		polls = 120
	}
	if every == 0 {
		every = time.Second
	}
	for i := 0; i < polls; i++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(every):
		}
		rr, err := s.Chain.call(ctx, "eth_getTransactionReceipt", signed.Hash().Hex())
		if err != nil || string(rr) == "null" {
			continue
		}
		var rc types.Receipt
		if err := json.Unmarshal(rr, &rc); err != nil {
			return nil, err
		}
		if rc.Status != types.ReceiptStatusSuccessful {
			return &rc, errors.New("the precompile refused the call")
		}
		return &rc, nil
	}
	return nil, errors.New("no receipt seen")
}
