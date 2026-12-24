// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! The world state: what every account holds, and what that hashes to.
//!
//! revm arrives at a state *diff* — the accounts one transaction touched — and
//! stops there, deliberately: where that diff is kept is a node's business, not
//! an interpreter's. This module is that business. It holds every account the
//! chain has, applies revm's diff to it, and computes the root a header commits
//! to.
//!
//! The root is the reason this type cannot be a `HashMap` the caller keeps. A
//! `stateRoot` is a Merkle-Patricia hash over `keccak(address)`, and each
//! account's third field is itself a trie over `keccak(slot)` — so a store that
//! does not keep storage per account cannot produce one. [`root`](crate::root)
//! owns the trie; what is here is the world it is taken over.
//!
//! Two rules from Ethereum's state that a naive store gets wrong, and that
//! change the root when missed:
//!
//! - **a zero slot is an absent slot.** Writing `0` to storage deletes the key.
//!   A store that keeps it holds a trie entry nobody else has.
//! - **an empty account is an absent account** (EIP-161): nonce 0, balance 0,
//!   no code. Touching one and leaving it behind forks the state root.
//!
//! Both are applied in [`World::commit`], which is the only way state changes.
//!
//! THE WORLD IS ITS TRIES. Accounts live in the state trie, keyed by
//! `keccak(address)`, and each account's storage in its own trie, keyed by
//! `keccak(slot)` — [`crate::trie`], whose nodes never change once made. A
//! transaction's changes make new nodes along the changed paths and share the
//! rest, so a copy of the world is a pointer, and its root costs the nodes made
//! since the root before it. Nothing is cached beside the state: every hash is
//! a node's own, of a node that cannot change, so there is no second place for
//! the state to be and nothing to invalidate.

use std::collections::BTreeMap;
use std::convert::Infallible;

use alloy_primitives::{keccak256, Address, B256, U256};
use revm::bytecode::Bytecode;
use revm::primitives::{StorageKey, StorageValue, KECCAK_EMPTY};
use revm::state::{AccountInfo, EvmState};
use revm::{Database, DatabaseCommit};

use crate::root;
use crate::trie::{Trie, Value};

/// One account's storage: its trie, keyed by `keccak(slot)`.
///
/// A zero slot is never held — writing zero removes the key — so what is here
/// is exactly what the storage root commits to.
#[derive(Clone, Default)]
pub struct Storage(Trie<StorageValue>);

impl Value for StorageValue {
    fn rlp(&self) -> Vec<u8> {
        alloy_rlp::encode(self)
    }
}

fn slot(key: &StorageKey) -> B256 {
    keccak256(key.to_be_bytes::<32>())
}

impl Storage {
    /// The value at `key`; an unset slot is zero.
    pub fn get(&self, key: &StorageKey) -> StorageValue {
        self.0.get(&slot(key)).copied().unwrap_or_default()
    }

    /// Set a slot. Zero removes it.
    pub fn set(&mut self, key: &StorageKey, value: StorageValue) {
        if value.is_zero() {
            self.0.remove(&slot(key));
        } else {
            self.0.insert(&slot(key), value);
        }
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Visit every `(keccak256(slot), value)` entry in lexicographic order.
    pub fn for_each_hashed(&self, f: impl FnMut(B256, &StorageValue)) {
        self.0.for_each(f);
    }

    /// Insert a non-zero slot directly under its pre-hashed trie key.
    pub fn insert_hashed(&mut self, slot_hash: B256, value: StorageValue) {
        if !value.is_zero() {
            self.0.insert(&slot_hash, value);
        }
    }

    /// The `storageRoot`.
    pub fn root(&self) -> B256 {
        self.0.root()
    }
}

impl FromIterator<(StorageKey, StorageValue)> for Storage {
    fn from_iter<I: IntoIterator<Item = (StorageKey, StorageValue)>>(slots: I) -> Self {
        let mut s = Self::default();
        for (k, v) in slots {
            s.set(&k, v);
        }
        s
    }
}

/// Two storages are equal when they commit to the same root.
impl PartialEq for Storage {
    fn eq(&self, other: &Self) -> bool {
        self.root() == other.root()
    }
}

impl Eq for Storage {}

impl std::fmt::Debug for Storage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Storage({} slots, root {})", self.len(), self.root())
    }
}

/// One account as the world holds it: the four fields the trie commits to,
/// with storage kept as its own trie.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub nonce: u64,
    pub balance: U256,
    /// `keccak(code)`, or [`KECCAK_EMPTY`] for an account with no code — never
    /// zero, which is a different account to every other implementation.
    pub code_hash: B256,
    pub storage: Storage,
}

impl Default for Account {
    fn default() -> Self {
        Self {
            nonce: 0,
            balance: U256::ZERO,
            code_hash: KECCAK_EMPTY,
            storage: Storage::default(),
        }
    }
}

impl Account {
    /// An account with a balance and nothing else — what a genesis allocation
    /// is.
    pub fn funded(balance: U256) -> Self {
        Self {
            balance,
            ..Default::default()
        }
    }

    /// Whether this account is EIP-161's empty: nonce 0, balance 0, no code.
    ///
    /// Storage is not part of the test, as it is not of Go's
    /// (`stateObject.empty`, core/state/state_object.go:90): a touched account
    /// that is empty is deleted storage and all (`Finalise(true)`). A genesis
    /// allocation of storage alone makes one.
    pub fn is_empty(&self) -> bool {
        self.nonce == 0 && self.balance.is_zero() && self.code_hash == KECCAK_EMPTY
    }

    /// This account's `storageRoot`.
    pub fn storage_root(&self) -> B256 {
        self.storage.root()
    }
}

impl Value for Account {
    fn rlp(&self) -> Vec<u8> {
        alloy_rlp::encode(root::account(
            self.nonce,
            self.balance,
            self.storage_root(),
            self.code_hash,
        ))
    }
}

/// Every account on the chain, and the code they run.
///
/// A copy is cheap and shares everything with the world it was copied from
/// until one of them changes — which is what lets a block be executed on a
/// copy of its parent's world, and the copy kept or dropped.
#[derive(Clone, Default)]
pub struct World {
    accounts: Trie<Account>,
    code: BTreeMap<B256, Bytecode>,
    /// The last 256 block hashes, for `BLOCKHASH`. Keyed by number, and the
    /// EVM asks for numbers that may not be here — an unknown number is zero,
    /// which is what the opcode is defined to return.
    hashes: BTreeMap<u64, B256>,
}

impl std::fmt::Debug for World {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "World({} accounts, root {})", self.len(), self.root())
    }
}

fn key(who: &Address) -> B256 {
    keccak256(who)
}

impl World {
    pub fn new() -> Self {
        Self::default()
    }

    /// A world holding a genesis allocation.
    pub fn allocated(alloc: impl IntoIterator<Item = (Address, U256)>) -> Self {
        let mut w = Self::new();
        for (who, balance) in alloc {
            w.accounts.insert(&key(&who), Account::funded(balance));
        }
        w
    }

    pub fn len(&self) -> usize {
        self.accounts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }

    pub fn get(&self, who: &Address) -> Option<&Account> {
        self.accounts.get(&key(who))
    }

    /// What an account holds. An account nobody has ever touched holds zero,
    /// which is the same answer as an account that spent everything.
    pub fn balance(&self, who: &Address) -> U256 {
        self.get(who).map(|a| a.balance).unwrap_or_default()
    }

    pub fn nonce(&self, who: &Address) -> u64 {
        self.get(who).map(|a| a.nonce).unwrap_or_default()
    }

    /// The code at an address, empty if there is none.
    pub fn code(&self, who: &Address) -> Bytecode {
        self.get(who)
            .and_then(|a| self.code.get(&a.code_hash))
            .cloned()
            .unwrap_or_default()
    }

    /// One storage slot. An unset slot is zero — it is not absent, it is zero.
    pub fn storage(&self, who: &Address, slot: StorageKey) -> StorageValue {
        self.get(who)
            .map(|a| a.storage.get(&slot))
            .unwrap_or_default()
    }

    /// Put an account in place directly. For building a genesis, not for
    /// executing — execution goes through [`World::commit`], which applies the
    /// rules that keep the root right.
    pub fn insert(&mut self, who: Address, account: Account, code: Option<Bytecode>) {
        if let Some(code) = code {
            if !code.is_empty() {
                self.code.insert(code.hash_slow(), code);
            }
        }
        self.accounts.insert(&key(&who), account);
    }

    /// Record a block hash for `BLOCKHASH`, keeping the last 256 — the window
    /// the opcode can reach, so anything older is memory nothing can read.
    pub fn remember(&mut self, number: u64, hash: B256) {
        self.hashes.insert(number, hash);
        while self.hashes.len() > 256 {
            let oldest = *self.hashes.keys().next().expect("non-empty");
            self.hashes.remove(&oldest);
        }
    }

    /// The `stateRoot`: the state trie's root, each account carrying the root
    /// of its own storage trie.
    pub fn root(&self) -> B256 {
        self.accounts.root()
    }

    /// Serialize the full world state (accounts, hashed storage tries, contract
    /// bytecode, and the 256-block `BLOCKHASH` window) in a deterministic
    /// binary format.
    pub fn write_snapshot(&self, w: &mut impl std::io::Write) -> std::io::Result<()> {
        w.write_all(&(self.accounts.len() as u64).to_le_bytes())?;
        let mut err: Option<std::io::Error> = None;
        self.accounts.for_each(|addr_hash, acct| {
            if err.is_some() {
                return;
            }
            let res = (|| -> std::io::Result<()> {
                w.write_all(addr_hash.as_slice())?;
                w.write_all(&acct.nonce.to_le_bytes())?;
                w.write_all(&acct.balance.to_le_bytes::<32>())?;
                w.write_all(acct.code_hash.as_slice())?;
                w.write_all(&(acct.storage.len() as u64).to_le_bytes())?;
                let mut serr: Option<std::io::Error> = None;
                acct.storage.for_each_hashed(|slot_hash, val| {
                    if serr.is_some() {
                        return;
                    }
                    if let Err(e) = (|| -> std::io::Result<()> {
                        w.write_all(slot_hash.as_slice())?;
                        w.write_all(&val.to_le_bytes::<32>())
                    })() {
                        serr = Some(e);
                    }
                });
                match serr {
                    Some(e) => Err(e),
                    None => Ok(()),
                }
            })();
            if let Err(e) = res {
                err = Some(e);
            }
        });
        if let Some(e) = err {
            return Err(e);
        }

        w.write_all(&(self.code.len() as u64).to_le_bytes())?;
        for (hash, code) in &self.code {
            let raw = code.original_byte_slice();
            let len = u32::try_from(raw.len()).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "bytecode exceeds u32")
            })?;
            w.write_all(hash.as_slice())?;
            w.write_all(&len.to_le_bytes())?;
            w.write_all(raw)?;
        }

        w.write_all(&(self.hashes.len() as u64).to_le_bytes())?;
        for (num, hash) in &self.hashes {
            w.write_all(&num.to_le_bytes())?;
            w.write_all(hash.as_slice())?;
        }
        Ok(())
    }

    /// Deserialize a world state written by [`World::write_snapshot`].
    pub fn read_snapshot(r: &mut impl std::io::Read) -> std::io::Result<Self> {
        fn read_u64(r: &mut impl std::io::Read) -> std::io::Result<u64> {
            let mut b = [0u8; 8];
            r.read_exact(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn read_u32(r: &mut impl std::io::Read) -> std::io::Result<u32> {
            let mut b = [0u8; 4];
            r.read_exact(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn read_b256(r: &mut impl std::io::Read) -> std::io::Result<B256> {
            let mut b = [0u8; 32];
            r.read_exact(&mut b)?;
            Ok(B256::from(b))
        }
        fn read_u256(r: &mut impl std::io::Read) -> std::io::Result<U256> {
            let mut b = [0u8; 32];
            r.read_exact(&mut b)?;
            Ok(U256::from_le_bytes(b))
        }
        const MAX_ACCOUNTS: u64 = 50_000_000;
        const MAX_SLOTS: u64 = 50_000_000;
        const MAX_CODE: u64 = 10_000_000;
        const MAX_CODE_BYTES: usize = 16 << 20;

        let mut world = World::new();
        let n_accounts = read_u64(r)?;
        if n_accounts > MAX_ACCOUNTS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "snapshot account count exceeds limit",
            ));
        }
        for _ in 0..n_accounts {
            let addr_hash = read_b256(r)?;
            let nonce = read_u64(r)?;
            let balance = read_u256(r)?;
            let code_hash = read_b256(r)?;
            let n_slots = read_u64(r)?;
            if n_slots > MAX_SLOTS {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "snapshot slot count exceeds limit",
                ));
            }
            let mut storage = Storage::default();
            for _ in 0..n_slots {
                let slot_hash = read_b256(r)?;
                let val = read_u256(r)?;
                storage.insert_hashed(slot_hash, val);
            }
            world.accounts.insert(
                &addr_hash,
                Account {
                    nonce,
                    balance,
                    code_hash,
                    storage,
                },
            );
        }

        let n_code = read_u64(r)?;
        if n_code > MAX_CODE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "snapshot code count exceeds limit",
            ));
        }
        for _ in 0..n_code {
            let hash = read_b256(r)?;
            let len = read_u32(r)? as usize;
            if len > MAX_CODE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "snapshot bytecode exceeds limit",
                ));
            }
            let mut buf = vec![0u8; len];
            r.read_exact(&mut buf)?;
            let code = Bytecode::new_raw(buf.into());
            if code.hash_slow() != hash {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "snapshot bytecode hash mismatch",
                ));
            }
            world.code.insert(hash, code);
        }

        let n_hashes = read_u64(r)?;
        if n_hashes > 256 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "snapshot blockhash window exceeds 256",
            ));
        }
        for _ in 0..n_hashes {
            let num = read_u64(r)?;
            let hash = read_b256(r)?;
            world.hashes.insert(num, hash);
        }
        Ok(world)
    }

    /// Apply what a transaction did.
    ///
    /// This is [`DatabaseCommit`], and the three cases revm distinguishes are
    /// all here: an untouched account is not a change, a self-destructed one is
    /// gone, and a newly created one starts from empty storage rather than
    /// inheriting whatever an earlier incarnation left at that address.
    fn apply(&mut self, changes: EvmState) {
        for (who, account) in changes {
            if !account.is_touched() {
                continue;
            }
            let at = key(&who);
            if account.is_selfdestructed() {
                self.accounts.remove(&at);
                continue;
            }

            if let Some(code) = &account.info.code {
                if !code.is_empty() {
                    self.code.insert(account.info.code_hash, code.clone());
                }
            }

            let mut entry = self.accounts.get(&at).cloned().unwrap_or_default();
            entry.nonce = account.info.nonce;
            entry.balance = account.info.balance;
            entry.code_hash = account.info.code_hash;
            // A created account is created empty. Anything at this address
            // before belonged to a contract that no longer exists.
            if account.is_created() {
                entry.storage = Storage::default();
            }
            for (slot, value) in account.storage {
                // A zero slot is an absent slot; keeping it would put a key in
                // the trie that no other implementation has.
                entry.storage.set(&slot, value.present_value);
            }

            // EIP-161: an account touched while empty is deleted, whatever
            // storage it holds.
            if entry.is_empty() {
                self.accounts.remove(&at);
            } else {
                self.accounts.insert(&at, entry);
            }
        }
    }
}

impl DatabaseCommit for World {
    fn commit(&mut self, changes: EvmState) {
        self.apply(changes);
    }
}

impl Database for World {
    /// A world always answers: it is memory, and there is no read that can
    /// fail. Making that `Infallible` rather than a stub error type means the
    /// caller's error handling has nothing to pretend about.
    type Error = Infallible;

    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        Ok(self.get(&address).map(|a| AccountInfo {
            balance: a.balance,
            nonce: a.nonce,
            code_hash: a.code_hash,
            code: self.code.get(&a.code_hash).cloned(),
            account_id: None,
        }))
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        Ok(self.code.get(&code_hash).cloned().unwrap_or_default())
    }

    fn storage(
        &mut self,
        address: Address,
        index: StorageKey,
    ) -> Result<StorageValue, Self::Error> {
        Ok(World::storage(self, &address, index))
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, Self::Error> {
        Ok(self.hashes.get(&number).copied().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;
    use revm::state::{Account as RevmAccount, AccountStatus, EvmStorageSlot};

    const A: Address = address!("00000000000000000000000000000000000000a1");

    /// A touched account carrying `info`, as revm hands one back.
    fn touched(info: AccountInfo, status: AccountStatus) -> RevmAccount {
        RevmAccount {
            original_info: Box::new(info.clone()),
            info,
            transaction_id: 0,
            storage: Default::default(),
            status: status | AccountStatus::Touched,
        }
    }

    #[test]
    fn an_empty_world_is_the_empty_root() {
        assert_eq!(World::new().root(), root::EMPTY);
    }

    #[test]
    fn a_funded_account_moves_the_root() {
        let w = World::allocated([(A, U256::from(1u64))]);
        assert_ne!(w.root(), root::EMPTY);
        assert_eq!(w.balance(&A), U256::from(1u64));
        // And it is the trie's number, not some digest of our own: the same
        // account built through `root` directly must agree.
        assert_eq!(
            w.root(),
            root::state([(
                A,
                root::account(0, U256::from(1u64), root::EMPTY, KECCAK_EMPTY)
            )])
        );
    }

    #[test]
    fn an_untouched_account_is_not_a_change() {
        let mut w = World::new();
        let mut untouched = touched(
            AccountInfo {
                balance: U256::from(5u64),
                ..Default::default()
            },
            AccountStatus::empty(),
        );
        untouched.status = AccountStatus::empty();
        w.commit(EvmState::from_iter([(A, untouched)]));
        assert_eq!(
            w.root(),
            root::EMPTY,
            "nothing was touched, nothing changed"
        );
    }

    #[test]
    fn a_zero_slot_is_deleted_not_stored() {
        let mut w = World::new();
        let mut acct = touched(
            AccountInfo {
                balance: U256::from(1u64),
                nonce: 1,
                ..Default::default()
            },
            AccountStatus::empty(),
        );
        acct.storage.insert(
            StorageKey::from(1u64),
            EvmStorageSlot::new_changed(StorageValue::ZERO, StorageValue::from(7u64), 0),
        );
        w.commit(EvmState::from_iter([(A, acct.clone())]));
        assert_eq!(
            w.storage(&A, StorageKey::from(1u64)),
            StorageValue::from(7u64)
        );
        let with_slot = w.root();

        // Now write zero to it. The slot must leave the trie entirely, so the
        // root returns to what it was before the slot existed.
        let mut cleared = acct;
        cleared.storage.insert(
            StorageKey::from(1u64),
            EvmStorageSlot::new_changed(StorageValue::from(7u64), StorageValue::ZERO, 0),
        );
        w.commit(EvmState::from_iter([(A, cleared)]));
        assert_eq!(w.storage(&A, StorageKey::from(1u64)), StorageValue::ZERO);
        assert_ne!(w.root(), with_slot);
        assert_eq!(
            w.get(&A).expect("account").storage_root(),
            root::EMPTY,
            "a storage trie whose only key was zeroed is the empty trie"
        );
    }

    #[test]
    fn an_account_touched_into_emptiness_leaves_the_trie() {
        let mut w = World::allocated([(A, U256::from(10u64))]);
        assert_ne!(w.root(), root::EMPTY);
        w.commit(EvmState::from_iter([(
            A,
            touched(AccountInfo::default(), AccountStatus::empty()),
        )]));
        assert_eq!(w.root(), root::EMPTY, "EIP-161 deletes it");
        assert!(w.get(&A).is_none());
    }

    #[test]
    fn a_self_destructed_account_is_gone() {
        let mut w = World::allocated([(A, U256::from(10u64))]);
        w.commit(EvmState::from_iter([(
            A,
            touched(AccountInfo::default(), AccountStatus::SelfDestructed),
        )]));
        assert!(w.get(&A).is_none());
        assert_eq!(w.root(), root::EMPTY);
    }

    #[test]
    fn a_created_account_does_not_inherit_old_storage() {
        let mut w = World::new();
        let mut first = touched(
            AccountInfo {
                nonce: 1,
                ..Default::default()
            },
            AccountStatus::empty(),
        );
        first.storage.insert(
            StorageKey::from(1u64),
            EvmStorageSlot::new_changed(StorageValue::ZERO, StorageValue::from(9u64), 0),
        );
        w.commit(EvmState::from_iter([(A, first)]));
        assert_eq!(
            w.storage(&A, StorageKey::from(1u64)),
            StorageValue::from(9u64)
        );

        let created = touched(
            AccountInfo {
                nonce: 1,
                ..Default::default()
            },
            AccountStatus::Created,
        );
        w.commit(EvmState::from_iter([(A, created)]));
        assert_eq!(
            w.storage(&A, StorageKey::from(1u64)),
            StorageValue::ZERO,
            "creation clears whatever the address held before"
        );
    }

    #[test]
    fn the_blockhash_window_holds_the_last_256() {
        let mut w = World::new();
        for n in 0..300u64 {
            w.remember(n, B256::with_last_byte(n as u8));
        }
        let mut db = w.clone();
        assert_eq!(
            db.block_hash(299).expect("infallible"),
            B256::with_last_byte(43)
        );
        assert_eq!(
            db.block_hash(0).expect("infallible"),
            B256::ZERO,
            "outside the window is zero, which is what BLOCKHASH returns"
        );
    }

    #[test]
    fn snapshot_round_trip_preserves_root_code_storage_and_blockhashes() {
        let mut w = World::allocated([(A, U256::from(12345u64))]);
        let contract = address!("00000000000000000000000000000000000000c0");
        let code = Bytecode::new_raw(vec![0x60, 0x00, 0x60, 0x00, 0xf3].into());
        let code_hash = code.hash_slow();
        let mut storage = Storage::default();
        storage.set(&StorageKey::from(7u64), StorageValue::from(42u64));
        storage.set(&StorageKey::from(99u64), StorageValue::from(u64::MAX));
        w.insert(
            contract,
            Account {
                nonce: 3,
                balance: U256::from(999u64),
                code_hash,
                storage,
            },
            Some(code.clone()),
        );
        for n in 10..20u64 {
            w.remember(n, B256::with_last_byte(n as u8));
        }

        let mut buf = Vec::new();
        w.write_snapshot(&mut buf).expect("write snapshot");
        let mut restored = World::read_snapshot(&mut buf.as_slice()).expect("read snapshot");
        assert_eq!(restored.root(), w.root());
        assert_eq!(restored.balance(&A), U256::from(12345u64));
        assert_eq!(restored.nonce(&contract), 3);
        assert_eq!(restored.balance(&contract), U256::from(999u64));
        assert_eq!(restored.code(&contract).original_byte_slice(), code.original_byte_slice());
        assert_eq!(restored.storage(&contract, StorageKey::from(7u64)), StorageValue::from(42u64));
        assert_eq!(
            restored.storage(&contract, StorageKey::from(99u64)),
            StorageValue::from(u64::MAX)
        );
        assert_eq!(restored.block_hash(15).expect("infallible"), B256::with_last_byte(15));
    }
}
