// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"hanzo.ai/attestor/receipt"
)

// Entry is one accepted workload as stored.
type Entry struct {
	Epoch    uint32   `json:"epoch"`
	Evidence Evidence `json:"evidence"`
}

// Store is where evidence, commitments and settlements are recorded. A write
// that fails fails the operation that caused it: nothing is accepted that is
// not also kept.
type Store interface {
	PutWork(ctx context.Context, e Entry) error
	PutEpoch(ctx context.Context, c Commitment) error
	PutMint(ctx context.Context, m Minted) error
}

// Archive reads everything a Store kept, in the order it was written.
type Archive interface {
	Load(ctx context.Context) ([]Entry, []Commitment, []Minted, error)
}

// Journal is an append-only JSON-lines file: the local, durable record the
// service replays on boot.
type Journal struct {
	Path string
	mu   sync.Mutex
}

type line struct {
	Work   *Entry      `json:"work,omitempty"`
	Epoch  *Commitment `json:"epoch,omitempty"`
	Minted *Minted     `json:"minted,omitempty"`
}

func (j *Journal) append(l line) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	f, err := os.OpenFile(j.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	b, err := json.Marshal(l)
	if err == nil {
		_, err = f.Write(append(b, '\n'))
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (j *Journal) PutWork(_ context.Context, e Entry) error       { return j.append(line{Work: &e}) }
func (j *Journal) PutEpoch(_ context.Context, c Commitment) error { return j.append(line{Epoch: &c}) }
func (j *Journal) PutMint(_ context.Context, m Minted) error      { return j.append(line{Minted: &m}) }

func (j *Journal) Load(context.Context) (es []Entry, cs []Commitment, ms []Minted, err error) {
	f, err := os.Open(j.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil, nil
	}
	if err != nil {
		return nil, nil, nil, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)
	for {
		raw, err := r.ReadBytes('\n')
		if len(bytes.TrimSpace(raw)) > 0 {
			var l line
			if jerr := json.Unmarshal(raw, &l); jerr != nil {
				return nil, nil, nil, fmt.Errorf("journal: %w", jerr)
			}
			switch {
			case l.Work != nil:
				es = append(es, *l.Work)
			case l.Epoch != nil:
				cs = append(cs, *l.Epoch)
			case l.Minted != nil:
				ms = append(ms, *l.Minted)
			}
		}
		if err == io.EOF {
			return es, cs, ms, nil
		}
		if err != nil {
			return nil, nil, nil, err
		}
	}
}

// Datastore is Hanzo Datastore over its HTTP interface. Rows are keyed by
// (network, epoch, claim) in ReplacingMergeTree tables, so writing a row twice
// leaves one: the store is idempotent, and the ledger above it is what refuses
// duplicates.
type Datastore struct {
	URL      string // e.g. http://datastore:8123
	Database string
	User     string
	Password string
	Network  uint32
	HTTP     *http.Client
}

// DDL creates the tables. It is the one definition of the schema.
func (d *Datastore) DDL() []string {
	db := d.Database
	return []string{
		"CREATE DATABASE IF NOT EXISTS " + db,
		`CREATE TABLE IF NOT EXISTS ` + db + `.poai_receipt (
			network UInt32, epoch UInt32, claim String, workload String, node String, model String,
			input_tokens UInt64, output_tokens UInt64, compute_ms UInt64, paid_micro_usd UInt64,
			leaf String, compute String, pub String, compute_sig String, usage String, usage_sig String,
			accepted_at DateTime
		) ENGINE = ReplacingMergeTree ORDER BY (network, epoch, claim)`,
		`CREATE TABLE IF NOT EXISTS ` + db + `.poai_epoch (
			network UInt32, epoch UInt32, count UInt32, requests UInt64, work UInt64,
			input_tokens UInt64, output_tokens UInt64, compute_ms UInt64, paid_micro_usd UInt64,
			root String, prev String, digest String, closed_at DateTime
		) ENGINE = ReplacingMergeTree ORDER BY (network, epoch)`,
		`CREATE TABLE IF NOT EXISTS ` + db + `.poai_mint (
			network UInt32, epoch UInt32, seq UInt64, claim String, user String, provider String,
			gross_wei String, fee_wei String, tx String, block UInt64, minted_at DateTime
		) ENGINE = ReplacingMergeTree ORDER BY (network, epoch, claim)`,
	}
}

func (d *Datastore) do(ctx context.Context, query string, body io.Reader) ([]byte, error) {
	u := strings.TrimRight(d.URL, "/") + "/?" + url.Values{"query": {query}, "database": {d.Database}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, body)
	if err != nil {
		return nil, err
	}
	if d.User != "" {
		req.Header.Set("X-ClickHouse-User", d.User)
		req.Header.Set("X-ClickHouse-Key", d.Password) // header, never the URL: argv and logs stay clean
	}
	h := d.HTTP
	if h == nil {
		h = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := h.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("datastore: %s: %s", resp.Status, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// Ensure creates the schema.
func (d *Datastore) Ensure(ctx context.Context) error {
	for _, s := range d.DDL() {
		if _, err := d.do(ctx, s, nil); err != nil {
			return err
		}
	}
	return nil
}

func (d *Datastore) insert(ctx context.Context, table string, row any) error {
	b, err := json.Marshal(row)
	if err != nil {
		return err
	}
	_, err = d.do(ctx, "INSERT INTO "+d.Database+"."+table+" FORMAT JSONEachRow", bytes.NewReader(append(b, '\n')))
	return err
}

func now() int64 { return time.Now().Unix() }

func (d *Datastore) PutWork(ctx context.Context, e Entry) error {
	c, u := e.Evidence.Signed()
	cr, err := receipt.UnmarshalCompute(c.Body)
	if err != nil {
		return err
	}
	ur, err := receipt.UnmarshalUsage(u.Body)
	if err != nil {
		return err
	}
	claim := ClaimOf(cr.Node, cr.Workload)
	leaf := receipt.Leaf(claim, c.Body, u.Body)
	return d.insert(ctx, "poai_receipt", map[string]any{
		"network": cr.Network, "epoch": e.Epoch, "claim": hex.EncodeToString(claim[:]), "workload": hex.EncodeToString(cr.Workload[:]),
		"node": hex.EncodeToString(cr.Node[:]), "model": hex.EncodeToString(cr.Model[:]),
		"input_tokens": cr.InputTokens, "output_tokens": cr.OutputTokens, "compute_ms": cr.ComputeMs, "paid_micro_usd": ur.PaidMicroUSD,
		"leaf": hex.EncodeToString(leaf[:]), "compute": hex.EncodeToString(c.Body), "pub": hex.EncodeToString(c.Pub), "compute_sig": hex.EncodeToString(c.Sig),
		"usage": hex.EncodeToString(u.Body), "usage_sig": hex.EncodeToString(u.Sig), "accepted_at": now(),
	})
}

func (d *Datastore) PutEpoch(ctx context.Context, c Commitment) error {
	dg := c.Digest()
	return d.insert(ctx, "poai_epoch", map[string]any{
		"network": c.Network, "epoch": c.Epoch, "count": c.Count, "requests": c.Requests, "work": c.Work,
		"input_tokens": c.InputTokens, "output_tokens": c.OutputTokens, "compute_ms": c.ComputeMs, "paid_micro_usd": c.PaidMicroUSD,
		"root": hex.EncodeToString(c.Root[:]), "prev": hex.EncodeToString(c.Prev[:]), "digest": hex.EncodeToString(dg[:]), "closed_at": now(),
	})
}

func (d *Datastore) PutMint(ctx context.Context, m Minted) error {
	return d.insert(ctx, "poai_mint", map[string]any{
		"network": d.Network, "epoch": m.Epoch, "seq": m.Seq, "claim": m.ClaimID, "user": m.User, "provider": m.Provider,
		"gross_wei": m.Gross, "fee_wei": m.Fee, "tx": m.Tx, "block": m.Block, "minted_at": now(),
	})
}

func unhexID(s string) (id receipt.ID, err error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return id, errors.New("not a 32-byte hex id")
	}
	copy(id[:], b)
	return id, nil
}

func (d *Datastore) Load(ctx context.Context) (es []Entry, cs []Commitment, ms []Minted, err error) {
	rows := func(q string, each func(json.RawMessage) error) error {
		out, err := d.do(ctx, q+" FORMAT JSONEachRow", nil)
		if err != nil {
			return err
		}
		sc := bufio.NewScanner(bytes.NewReader(out))
		sc.Buffer(nil, 16<<20)
		for sc.Scan() {
			if len(sc.Bytes()) > 0 {
				if err := each(append(json.RawMessage(nil), sc.Bytes()...)); err != nil {
					return err
				}
			}
		}
		return sc.Err()
	}
	n := d.Network
	if err = rows(fmt.Sprintf("SELECT epoch, compute, pub, compute_sig, usage, usage_sig FROM %s.poai_receipt FINAL WHERE network = %d ORDER BY epoch, claim", d.Database, n), func(r json.RawMessage) error {
		var raw struct {
			Epoch      uint32 `json:"epoch"`
			Compute    string `json:"compute"`
			Pub        string `json:"pub"`
			ComputeSig string `json:"compute_sig"`
			Usage      string `json:"usage"`
			UsageSig   string `json:"usage_sig"`
		}
		if err := json.Unmarshal(r, &raw); err != nil {
			return err
		}
		e := Entry{Epoch: raw.Epoch}
		for _, f := range []struct {
			s string
			d *Hex
		}{{raw.Compute, &e.Evidence.Compute}, {raw.Pub, &e.Evidence.Pub}, {raw.ComputeSig, &e.Evidence.ComputeSig}, {raw.Usage, &e.Evidence.Usage}, {raw.UsageSig, &e.Evidence.UsageSig}} {
			if err := f.d.UnmarshalText([]byte(f.s)); err != nil {
				return err
			}
		}
		es = append(es, e)
		return nil
	}); err != nil {
		return nil, nil, nil, err
	}
	if err = rows(fmt.Sprintf("SELECT * FROM %s.poai_epoch FINAL WHERE network = %d ORDER BY epoch", d.Database, n), func(r json.RawMessage) error {
		var raw struct {
			Network      uint32 `json:"network"`
			Epoch        uint32 `json:"epoch"`
			Count        uint32 `json:"count"`
			Requests     uint64 `json:"requests,string"`
			Work         uint64 `json:"work,string"`
			InputTokens  uint64 `json:"input_tokens,string"`
			OutputTokens uint64 `json:"output_tokens,string"`
			ComputeMs    uint64 `json:"compute_ms,string"`
			PaidMicroUSD uint64 `json:"paid_micro_usd,string"`
			Root         string `json:"root"`
			Prev         string `json:"prev"`
		}
		if err := json.Unmarshal(r, &raw); err != nil {
			return err
		}
		root, err := unhexID(raw.Root)
		if err != nil {
			return err
		}
		prev, err := unhexID(raw.Prev)
		if err != nil {
			return err
		}
		cs = append(cs, Commitment{Network: raw.Network, Epoch: raw.Epoch, Count: raw.Count, Requests: raw.Requests, Work: raw.Work,
			InputTokens: raw.InputTokens, OutputTokens: raw.OutputTokens, ComputeMs: raw.ComputeMs, PaidMicroUSD: raw.PaidMicroUSD, Root: root, Prev: prev})
		return nil
	}); err != nil {
		return nil, nil, nil, err
	}
	err = rows(fmt.Sprintf("SELECT epoch, seq, claim, user, provider, gross_wei, fee_wei, tx, block FROM %s.poai_mint FINAL WHERE network = %d ORDER BY seq", d.Database, n), func(r json.RawMessage) error {
		var m struct {
			Epoch    uint32 `json:"epoch"`
			Seq      uint64 `json:"seq,string"`
			ClaimID  string `json:"claim"`
			User     string `json:"user"`
			Provider string `json:"provider"`
			Gross    string `json:"gross_wei"`
			Fee      string `json:"fee_wei"`
			Tx       string `json:"tx"`
			Block    uint64 `json:"block,string"`
		}
		if err := json.Unmarshal(r, &m); err != nil {
			return err
		}
		ms = append(ms, Minted{Epoch: m.Epoch, Seq: m.Seq, ClaimID: m.ClaimID, User: m.User, Provider: m.Provider, Gross: m.Gross, Fee: m.Fee, Tx: m.Tx, Block: m.Block})
		return nil
	})
	return es, cs, ms, err
}

// Stores writes to each store in order and stops at the first failure.
type Stores []Store

func (s Stores) PutWork(ctx context.Context, e Entry) error {
	for _, x := range s {
		if err := x.PutWork(ctx, e); err != nil {
			return err
		}
	}
	return nil
}
func (s Stores) PutEpoch(ctx context.Context, c Commitment) error {
	for _, x := range s {
		if err := x.PutEpoch(ctx, c); err != nil {
			return err
		}
	}
	return nil
}
func (s Stores) PutMint(ctx context.Context, m Minted) error {
	for _, x := range s {
		if err := x.PutMint(ctx, m); err != nil {
			return err
		}
	}
	return nil
}
