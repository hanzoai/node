// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// IngestedReceipt is the O11y / Datastore record of one compute receipt
// observed by the PoAI pipeline (both accepted and rejected, with explicit
// verification verdict and reason for full auditability).
type IngestedReceipt struct {
	IngestedAtUnix  int64   `json:"ingested_at_unix"`
	Network         string  `json:"network"`
	Epoch           uint32  `json:"epoch"`
	ClaimID         string  `json:"claim_id,omitempty"`
	ReceiptLeaf     string  `json:"receipt_leaf,omitempty"`
	Verified        bool    `json:"verified"`
	RejectionReason string  `json:"rejection_reason,omitempty"`
	User            string  `json:"user,omitempty"`
	Provider        string  `json:"provider,omitempty"`
	Requests        uint32  `json:"requests"`
	PaidMicroUSD    uint64  `json:"paid_usd_micros"`
	Receipt         Receipt `json:"receipt"`
}

// O11yStats summarizes compute receipt ingestion, verification, commitment, and
// settlement activity observed by the O11y bridge.
type O11yStats struct {
	ReceiptsIngested  int64 `json:"receipts_ingested"`
	ReceiptsVerified  int64 `json:"receipts_verified"`
	ReceiptsRejected  int64 `json:"receipts_rejected"`
	CommitmentsStored int64 `json:"commitments_stored"`
	SettlementsStored int64 `json:"settlements_stored"`
	RemotePushErrors  int64 `json:"remote_push_errors"`
}

// O11yStore is the Hanzo O11y / Datastore persistence & query boundary for the
// PoAI compute accounting pipeline.
type O11yStore interface {
	IngestReceipt(ctx context.Context, rec IngestedReceipt) error
	IngestCommitment(ctx context.Context, c EpochCommitment) error
	IngestSettlement(ctx context.Context, m Minted) error
	GetReceipt(receiptID string) (IngestedReceipt, bool)
	ListEpochReceipts(epoch uint32) []IngestedReceipt
	GetCommitment(epoch uint32) (EpochCommitment, bool)
	Stats() O11yStats
}

// LocalO11yStore provides thread-safe indexed O11y storage with optional 0600
// append-only JSONL persistence and optional push to a remote Hanzo O11y /
// Datastore endpoint (`ATTESTOR_O11Y_URL`).
type LocalO11yStore struct {
	mu          sync.RWMutex
	journalPath string
	remote      *DatastoreSink
	receipts    map[string]IngestedReceipt
	byEpoch     map[uint32][]IngestedReceipt
	commitments map[uint32]EpochCommitment
	settlements []Minted

	ingested    atomic.Int64
	verified    atomic.Int64
	rejected    atomic.Int64
	committed   atomic.Int64
	settled     atomic.Int64
	remoteErrs  atomic.Int64
}

// NewLocalO11yStore creates an O11y store backed by in-memory indices, optional
// durable JSONL file, and optional remote Datastore HTTP sink.
func NewLocalO11yStore(journalPath string, remote *DatastoreSink) *LocalO11yStore {
	return &LocalO11yStore{
		journalPath: journalPath,
		remote:      remote,
		receipts:    make(map[string]IngestedReceipt),
		byEpoch:     make(map[uint32][]IngestedReceipt),
		commitments: make(map[uint32]EpochCommitment),
	}
}

func (s *LocalO11yStore) IngestReceipt(ctx context.Context, rec IngestedReceipt) error {
	if rec.IngestedAtUnix == 0 {
		rec.IngestedAtUnix = time.Now().Unix()
	}
	s.mu.Lock()
	if rec.Receipt.ReceiptID != "" {
		// Preserve first verified entry; never overwrite an accepted receipt with a
		// later rejected duplicate.
		if prev, exists := s.receipts[rec.Receipt.ReceiptID]; !exists || (!prev.Verified && rec.Verified) {
			s.receipts[rec.Receipt.ReceiptID] = rec
		}
	}
	s.byEpoch[rec.Epoch] = append(s.byEpoch[rec.Epoch], rec)
	s.mu.Unlock()

	s.ingested.Add(1)
	if rec.Verified {
		s.verified.Add(1)
	} else {
		s.rejected.Add(1)
	}
	s.appendJournal(map[string]any{"kind": "compute_receipt", "record": rec})
	if s.remote != nil {
		if err := s.remote.Push(ctx, "event.compute_receipt", rec); err != nil {
			s.remoteErrs.Add(1)
		}
	}
	return nil
}

func (s *LocalO11yStore) IngestCommitment(ctx context.Context, c EpochCommitment) error {
	s.mu.Lock()
	s.commitments[c.Epoch] = c
	s.mu.Unlock()

	s.committed.Add(1)
	s.appendJournal(map[string]any{"kind": "epoch_commitment", "record": c})
	if s.remote != nil {
		if err := s.remote.Push(ctx, "event.poai_epoch_commitment", c); err != nil {
			s.remoteErrs.Add(1)
		}
	}
	return nil
}

func (s *LocalO11yStore) IngestSettlement(ctx context.Context, m Minted) error {
	s.mu.Lock()
	s.settlements = append(s.settlements, m)
	s.mu.Unlock()

	s.settled.Add(1)
	s.appendJournal(map[string]any{"kind": "poai_settlement", "record": m})
	if s.remote != nil {
		if err := s.remote.Push(ctx, "event.poai_settlement", m); err != nil {
			s.remoteErrs.Add(1)
		}
	}
	return nil
}

func (s *LocalO11yStore) GetReceipt(receiptID string) (IngestedReceipt, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.receipts[receiptID]
	return r, ok
}

func (s *LocalO11yStore) ListEpochReceipts(epoch uint32) []IngestedReceipt {
	s.mu.RLock()
	defer s.mu.RUnlock()
	src := s.byEpoch[epoch]
	out := make([]IngestedReceipt, len(src))
	copy(out, src)
	return out
}

func (s *LocalO11yStore) GetCommitment(epoch uint32) (EpochCommitment, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.commitments[epoch]
	return c, ok
}

func (s *LocalO11yStore) Stats() O11yStats {
	return O11yStats{
		ReceiptsIngested:  s.ingested.Load(),
		ReceiptsVerified:  s.verified.Load(),
		ReceiptsRejected:  s.rejected.Load(),
		CommitmentsStored: s.committed.Load(),
		SettlementsStored: s.settled.Load(),
		RemotePushErrors:  s.remoteErrs.Load(),
	}
}

func (s *LocalO11yStore) appendJournal(v any) {
	if s.journalPath == "" {
		return
	}
	f, err := os.OpenFile(s.journalPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
}

// DatastoreSink ships canonical JSON rows to a Hanzo O11y / Datastore HTTP
// ingest endpoint (`/v1/o11y/poai/ingest` or ClickHouse HTTP `INSERT INTO <table> FORMAT JSONEachRow`).
type DatastoreSink struct {
	Endpoint string
	Token    string
	HTTP     *http.Client
}

// Push posts a single JSON row to the configured O11y / Datastore endpoint.
func (d *DatastoreSink) Push(ctx context.Context, table string, row any) error {
	if d == nil || strings.TrimSpace(d.Endpoint) == "" {
		return nil
	}
	payload, err := json.Marshal(map[string]any{"table": table, "row": row})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/json")
	if d.Token != "" {
		req.Header.Set("authorization", "Bearer "+d.Token)
	}
	client := d.HTTP
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("o11y sink %s returned %d", table, resp.StatusCode)
	}
	return nil
}
