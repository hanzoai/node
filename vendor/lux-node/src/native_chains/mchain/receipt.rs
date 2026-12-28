//! Finalized Pulsar-65 results. Only consumes signatures, never holds signing keys.
//! A second signature binds the message signature to this specific request and Q history.
use super::*;
use crate::native_chains::{hex_decode, NativeBlock};
use crate::qchain::{verify_pulsar65_fips204, PULSAR65_SIG_LEN};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Receipt {
    pub id: Id,
    pub signature: String,
    pub receipt_signature: String,
}

/// Canonical M-chain receipt challenge shared with the Go and C++ clients.
pub fn receipt_digest(id: &Id, message: &Id, epoch: u64, key_hash: &[u8; 48], tip: &Id) -> Id {
    sha3_256_parts(&[b"LUX-MVM-RECEIPT-V1", id, message, &epoch.to_be_bytes(), key_hash, tip])
}

impl MChainState {
    pub(super) fn challenge(&self, q: &QChainVm, id: Id) -> Result<(Value, Vec<u8>, Id), Error> {
        let r = self.requests.get(&id).ok_or(Error::NotFound)?;
        let block = self.core.blocks_by_height.get(&r.block_height).ok_or(Error::NotFound)?;
        let epoch = block.qchain_epoch;
        let tip = block.qchain_tip_hash;
        if epoch == 0
            || r.protocol != "pulsar65"
            || r.key_set_id != format!("pulsar65-epoch-{epoch}")
            || r.qchain_height != block.qchain_height
            || r.threshold == 0
            || r.threshold > r.committee_size
        {
            return Err(Error::Invalid("expected a Q-anchored Pulsar-65 request".into()));
        }
        let ec = q
            .receipt_anchor(epoch, r.qchain_height, tip)
            .ok_or_else(|| Error::Invalid("missing accepted Q anchor for signing epoch".into()))?;
        let digest = receipt_digest(&id, &r.message_hash, epoch, &ec.group_public_key_hash, &tip);
        let json = json!({
            "requestId":format!("0x{}",hex_encode(&id)),
            "messageHash":format!("0x{}",hex_encode(&r.message_hash)),
            "protocol":r.protocol, "keySetId":r.key_set_id, "epoch":epoch,
            "groupPublicKeyHash":format!("0x{}",hex_encode(&ec.group_public_key_hash)),
            "qchainTipHash":format!("0x{}",hex_encode(&tip)),
            "receiptDigest":format!("0x{}",hex_encode(&digest)),
        });
        Ok((json, ec.group_public_key, digest))
    }

    pub(super) fn result(&self, q: &QChainVm, id: Id) -> Result<Value, Error> {
        let mut json = self.requests.get(&id).ok_or(Error::NotFound)?.to_json();
        if let Some(r) = self.receipts.get(&id) {
            let (fields, _, _) = self.challenge(q, id)?;
            json.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
            json["signature"] = json!(r.signature);
            json["receiptSignature"] = json!(r.receipt_signature);
        }
        Ok(json)
    }

    fn validate_receipt(&self, q: &QChainVm, r: &Receipt, epoch: u64) -> Result<(), Error> {
        let req = self.requests.get(&r.id).ok_or(Error::NotFound)?;
        if req.status != "pending" || self.receipts.contains_key(&r.id) {
            return Err(Error::Invalid("request already completed".into()));
        }
        let (_, pk, digest) = self.challenge(q, r.id)?;
        if req.key_set_id != format!("pulsar65-epoch-{epoch}") {
            return Err(Error::Invalid("receipt epoch mismatch".into()));
        }
        for (msg, sig) in [(&req.message_hash, &r.signature), (&digest, &r.receipt_signature)] {
            let bytes = hex_decode(sig).map_err(|e| Error::BadRequest(e.into()))?;
            if sig != &format!("0x{}", hex_encode(&bytes)) {
                return Err(Error::Invalid("noncanonical signature".into()));
            }
            verify_pulsar65_fips204(&pk, msg, &bytes).map_err(|e| Error::Invalid(e.to_string()))?;
        }
        Ok(())
    }

    // Recheck receipts on peer acceptance and durable replay, not just at the RPC boundary.
    pub(super) fn checked_op(&self, q: &QChainVm, block: &NativeBlock) -> Result<MChainOp, Error> {
        let op: MChainOp =
            serde_json::from_slice(&block.payload).map_err(|e| Error::Invalid(e.to_string()))?;
        match &op {
            MChainOp::SignRequest { request: r } => {
                let expected = sha3_256_parts(&[
                    b"LUX-MVM-SIGNREQ-V1",
                    r.key_set_id.as_bytes(),
                    b"|",
                    r.protocol.as_bytes(),
                    &r.message_hash,
                    r.requester.as_bytes(),
                    &r.nonce.to_be_bytes(),
                ]);
                if block.kind != "sign_request"
                    || r.status != "pending"
                    || r.request_id != expected
                    || self.requests.contains_key(&r.request_id)
                {
                    return Err(Error::Invalid("invalid signing request".into()));
                }
            }
            MChainOp::Complete { receipt: r } => {
                let previous = self
                    .core
                    .blocks_by_height
                    .get(&block.height.saturating_sub(1))
                    .ok_or(Error::NotFound)?;
                if block.kind != "sign_complete"
                    || block.state_root != receipt_root(&previous.state_root, r)
                    || q.receipt_anchor(
                        block.qchain_epoch,
                        block.qchain_height,
                        block.qchain_tip_hash,
                    )
                    .is_none()
                {
                    return Err(Error::Invalid("invalid receipt block".into()));
                }
                self.validate_receipt(q, r, block.qchain_epoch)?;
            }
        }
        Ok(op)
    }
}

fn receipt_root(previous: &Id, r: &Receipt) -> Id {
    sha3_256_parts(&[
        b"LUX-MVM-STATE-V1",
        previous,
        &r.id,
        b"SIGN_COMPLETE",
        r.signature.as_bytes(),
        r.receipt_signature.as_bytes(),
    ])
}

impl MChainVm {
    pub(super) fn submit_result(&self, params: &Value) -> Result<Value, Error> {
        let obj = param_object(params)?;
        let id = parse_hex32(&req_str(obj, &["requestId"], 66)?, "requestId")?;
        let receipt = Receipt {
            id,
            signature: req_str(obj, &["signature"], PULSAR65_SIG_LEN * 2 + 2)?,
            receipt_signature: req_str(obj, &["receiptSignature"], PULSAR65_SIG_LEN * 2 + 2)?,
        };
        let mut st = self.state.lock().unwrap();
        let (height, tip, epoch, _) = self.qchain.tip_snapshot();
        st.validate_receipt(&self.qchain, &receipt, epoch)?;
        if self.qchain.receipt_anchor(epoch, height, tip).is_none() {
            return Err(Error::Invalid("no finalized Q block for current epoch".into()));
        }
        let root = receipt_root(&st.core.state_root, &receipt);
        let op = MChainOp::Complete { receipt };
        let payload = serde_json::to_vec(&op).map_err(|e| Error::Unavailable(e.to_string()))?;
        let block = st.core.commit_block("sign_complete", payload, root, height, tip, epoch)?;
        st.apply_op(op, block.height);
        st.result(&self.qchain, id)
    }
}
