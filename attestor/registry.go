// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

var (
	ErrUnknownNode       = errors.New("unauthorized node identity: not registered")
	ErrRevokedNode       = errors.New("unauthorized node identity: revoked")
	ErrNodeKeyMismatch   = errors.New("unauthorized node identity: public key or algorithm mismatch")
	ErrUnapprovedModel   = errors.New("unapproved model: not in model registry")
	ErrModelHashMismatch = errors.New("model hash mismatch against approved registry commitment")
)

// NodeIdentity is one authorized compute node registered to submit PoAI compute
// receipts (HIP-0097 / HIP-0901). Fail-closed: unknown or revoked nodes cannot
// earn credits.
type NodeIdentity struct {
	NodeID           string `json:"node_id"`
	PublicKeyB64     string `json:"public_key_b64"`
	SigAlg           string `json:"sig_alg"`
	PayoutAddress    string `json:"payout_address,omitempty"`
	Active           bool   `json:"active"`
	RegisteredAtUnix int64  `json:"registered_at_unix,omitempty"`
}

// NodeRegistry holds the authorized compute nodes for an attestor instance.
type NodeRegistry struct {
	mu    sync.RWMutex
	nodes map[string]NodeIdentity
}

// NewNodeRegistry creates an empty authorized node registry.
func NewNodeRegistry() *NodeRegistry {
	return &NodeRegistry{nodes: make(map[string]NodeIdentity)}
}

// Register adds or updates an authorized node identity.
func (r *NodeRegistry) Register(id NodeIdentity) error {
	if id.NodeID == "" || id.PublicKeyB64 == "" {
		return errors.New("node_id and public_key_b64 are required")
	}
	if id.SigAlg == "" {
		id.SigAlg = SigAlgMLDSA65
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nodes[id.NodeID] = id
	return nil
}

// Revoke disables a previously registered node so future receipts are refused.
func (r *NodeRegistry) Revoke(nodeID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	n, ok := r.nodes[nodeID]
	if !ok {
		return false
	}
	n.Active = false
	r.nodes[nodeID] = n
	return true
}

// Verify checks that nodeID is registered, active, and bound to the exact
// public key and signature algorithm carried by a receipt.
func (r *NodeRegistry) Verify(nodeID, pubKeyB64, sigAlg string) (NodeIdentity, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n, ok := r.nodes[nodeID]
	if !ok {
		return NodeIdentity{}, ErrUnknownNode
	}
	if !n.Active {
		return NodeIdentity{}, ErrRevokedNode
	}
	if n.PublicKeyB64 != pubKeyB64 || !strings.EqualFold(n.SigAlg, sigAlg) {
		return NodeIdentity{}, ErrNodeKeyMismatch
	}
	return n, nil
}

// LoadNodeRegistryFile loads a JSON array of NodeIdentity records from disk.
func LoadNodeRegistryFile(path string) (*NodeRegistry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list []NodeIdentity
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("nodes registry %s: %w", path, err)
	}
	reg := NewNodeRegistry()
	for _, n := range list {
		if err := reg.Register(n); err != nil {
			return nil, fmt.Errorf("nodes registry %s: %w", path, err)
		}
	}
	return reg, nil
}

// ModelRegistry maps approved model names to their canonical 32-byte measured
// weight commitments (mirroring precompile/modelregistry GetApproved(name) per
// HIP-0901 and the compute settlement specification).
type ModelRegistry struct {
	mu     sync.RWMutex
	models map[string]string // model name -> lowercase 64-char hex digest
}

// NewModelRegistry creates an empty approved model registry.
func NewModelRegistry() *ModelRegistry {
	return &ModelRegistry{models: make(map[string]string)}
}

// Approve registers a model name with its canonical 32-byte hex weight digest.
func (m *ModelRegistry) Approve(model, hashHex string) error {
	norm, err := normalizeHash32Hex(hashHex)
	if err != nil {
		return fmt.Errorf("approve model %q: %w", model, err)
	}
	if strings.TrimSpace(model) == "" {
		return errors.New("model name is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.models[model] = norm
	return nil
}

// Verify checks that model is approved and hashHex matches its canonical digest.
func (m *ModelRegistry) Verify(model, hashHex string) error {
	norm, err := normalizeHash32Hex(hashHex)
	if err != nil {
		return ErrModelHashMismatch
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	want, ok := m.models[model]
	if !ok {
		return ErrUnapprovedModel
	}
	if want != norm {
		return ErrModelHashMismatch
	}
	return nil
}

// LoadModelRegistryFile loads a JSON object {model: hashHex} from disk.
func LoadModelRegistryFile(path string) (*ModelRegistry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries map[string]string
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("model registry %s: %w", path, err)
	}
	reg := NewModelRegistry()
	for name, h := range entries {
		if err := reg.Approve(name, h); err != nil {
			return nil, fmt.Errorf("model registry %s: %w", path, err)
		}
	}
	return reg, nil
}

func normalizeHash32Hex(s string) (string, error) {
	clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "0x"))
	if len(clean) != 64 {
		return "", errors.New("want 32-byte hex hash (64 hex chars)")
	}
	if _, err := hex.DecodeString(clean); err != nil {
		return "", errors.New("invalid hex hash")
	}
	return clean, nil
}
