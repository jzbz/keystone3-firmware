//! BC-UR CBOR wrappers for Decred air-gapped and USB EAPDU transport.
//!
//! Kept in `app_decred` so the firmware uses upstream `ur-registry` unmodified
//! without vendoring the entire registry crate.
//!
//! Wire registry types (top-level CBOR maps, no CBOR tags):
//! - `dcr-sign-request`: `{ 1: bytes }` — `dcr-rs` CBOR `SignRequest`
//! - `dcr-signed-tx`:    `{ 1: bytes }` — full serialized Decred `MsgTx`
//! - `dcr-sign-message`: `{ 1: bytes }` — `dcr-rs` CBOR `MessageSignRequest`
//! - `dcr-signature`:    `{ 1: bytes }` — 65-byte Decred compact recoverable ECDSA sig
//! - `dcr-accounts`:     `{ 1: bytes(4), 2: [account...], ?3: text }`
//!   where each `account` entry is:
//!   `{ 1: xpub (text), 2: path (text), 3: network (u8), 4: account (u32), ?5: account_fp (bytes(4)) }`

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dcr_rs::hd::{ExtPubKey, HARDENED};
use dcr_rs::Network;
use minicbor::{Decoder, Encoder};
use ur_registry::error::{URError, URResult};

use crate::{inspect_message_request_target, inspect_sign_request_target, RequestTarget};

pub const DCR_SIGN_REQUEST_TYPE: &str = "dcr-sign-request";
pub const DCR_SIGNED_TX_TYPE: &str = "dcr-signed-tx";
pub const DCR_SIGN_MESSAGE_TYPE: &str = "dcr-sign-message";
pub const DCR_SIGNATURE_TYPE: &str = "dcr-signature";
pub const DCR_ACCOUNTS_TYPE: &str = "dcr-accounts";

const KEY_DATA: u8 = 1;
const MAX_ACCOUNTS_ENTRIES: u64 = 64;

fn encode_single_bytes_map(data: &[u8]) -> URResult<Vec<u8>> {
    let mut buf = Vec::with_capacity(data.len() + 8);
    let mut enc = Encoder::new(&mut buf);
    enc.map(1)
        .and_then(|e| e.u8(KEY_DATA))
        .and_then(|e| e.bytes(data))
        .map_err(|e| URError::CborEncodeError(e.to_string()))?;
    Ok(buf)
}

fn decode_single_bytes_map(cbor: &[u8]) -> URResult<Vec<u8>> {
    let mut d = Decoder::new(cbor);
    let len = d
        .map()
        .map_err(|e| URError::CborDecodeError(e.to_string()))?
        .ok_or_else(|| {
            URError::CborDecodeError("indefinite map unsupported in Decred UR".to_string())
        })?;
    if len != 1 {
        return Err(URError::CborDecodeError(
            "expected single-entry map in Decred UR".to_string(),
        ));
    }
    let k = d
        .u8()
        .map_err(|e| URError::CborDecodeError(e.to_string()))?;
    if k != KEY_DATA {
        return Err(URError::CborDecodeError(
            "unexpected key in Decred UR map".to_string(),
        ));
    }
    let data = d
        .bytes()
        .map_err(|e| URError::CborDecodeError(e.to_string()))?
        .to_vec();
    if d.position() != cbor.len() {
        return Err(URError::CborDecodeError(
            "trailing bytes in Decred UR map".to_string(),
        ));
    }
    Ok(data)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DcrSignRequest {
    data: Vec<u8>,
    cached_target: Option<RequestTarget>,
}

impl DcrSignRequest {
    pub fn new(data: Vec<u8>) -> Self {
        let cached_target = inspect_sign_request_target(&data).ok();
        Self {
            data,
            cached_target,
        }
    }

    pub fn get_data(&self) -> &[u8] {
        &self.data
    }

    pub fn cached_target(&self) -> Option<RequestTarget> {
        self.cached_target
    }

    pub fn to_cbor(&self) -> URResult<Vec<u8>> {
        encode_single_bytes_map(&self.data)
    }
}

impl TryFrom<Vec<u8>> for DcrSignRequest {
    type Error = URError;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        let data = decode_single_bytes_map(&value)?;
        Ok(Self::new(data))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DcrSignedTx {
    data: Vec<u8>,
}

impl DcrSignedTx {
    pub fn new(data: Vec<u8>) -> Self {
        Self { data }
    }

    pub fn get_data(&self) -> &[u8] {
        &self.data
    }

    pub fn to_cbor(&self) -> URResult<Vec<u8>> {
        encode_single_bytes_map(&self.data)
    }
}

impl TryFrom<Vec<u8>> for DcrSignedTx {
    type Error = URError;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        Ok(Self {
            data: decode_single_bytes_map(&value)?,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DcrSignMessage {
    data: Vec<u8>,
    cached_target: Option<RequestTarget>,
}

impl DcrSignMessage {
    pub fn new(data: Vec<u8>) -> Self {
        let cached_target = inspect_message_request_target(&data).ok();
        Self {
            data,
            cached_target,
        }
    }

    pub fn get_data(&self) -> &[u8] {
        &self.data
    }

    pub fn cached_target(&self) -> Option<RequestTarget> {
        self.cached_target
    }

    pub fn to_cbor(&self) -> URResult<Vec<u8>> {
        encode_single_bytes_map(&self.data)
    }
}

impl TryFrom<Vec<u8>> for DcrSignMessage {
    type Error = URError;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        let data = decode_single_bytes_map(&value)?;
        Ok(Self::new(data))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DcrSignature {
    data: Vec<u8>,
}

impl DcrSignature {
    pub fn new(data: Vec<u8>) -> Self {
        Self { data }
    }

    pub fn get_data(&self) -> &[u8] {
        &self.data
    }

    pub fn to_cbor(&self) -> URResult<Vec<u8>> {
        encode_single_bytes_map(&self.data)
    }
}

impl TryFrom<Vec<u8>> for DcrSignature {
    type Error = URError;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        let data = decode_single_bytes_map(&value)?;
        if data.len() != 65 {
            return Err(URError::CborDecodeError(
                "dcr-signature must be 65 bytes".to_string(),
            ));
        }
        Ok(Self { data })
    }
}

/// One exported Decred account inside a `dcr-accounts` pairing UR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DcrAccountEntry {
    pub network: u8,
    pub account: u32,
    pub xpub: String,
    pub path: String,
    pub account_fp: [u8; 4],
}

/// Multi-account / multi-network Decred wallet-linking payload (`ur:dcr-accounts/...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DcrAccounts {
    pub master_fingerprint: [u8; 4],
    pub accounts: Vec<DcrAccountEntry>,
    pub device: Option<String>,
}

impl DcrAccounts {
    /// Encode as canonical CBOR:
    /// `{ 1: master_fingerprint, 2: [ { 1: xpub, 2: path, 3: network, 4: account, 5: account_fp }, ... ], ?3: device }`.
    pub fn to_cbor(&self) -> URResult<Vec<u8>> {
        let mut buf = Vec::new();
        let mut enc = Encoder::new(&mut buf);
        let fields = if self.device.is_some() { 3 } else { 2 };
        enc.map(fields)
            .map_err(|e| URError::CborEncodeError(e.to_string()))?;
        enc.u8(1)
            .and_then(|e| e.bytes(&self.master_fingerprint))
            .map_err(|e| URError::CborEncodeError(e.to_string()))?;
        enc.u8(2)
            .and_then(|e| e.array(self.accounts.len() as u64))
            .map_err(|e| URError::CborEncodeError(e.to_string()))?;
        for acct in &self.accounts {
            enc.map(5)
                .and_then(|e| e.u8(1)?.str(&acct.xpub))
                .and_then(|e| e.u8(2)?.str(&acct.path))
                .and_then(|e| e.u8(3)?.u8(acct.network))
                .and_then(|e| e.u8(4)?.u32(acct.account))
                .and_then(|e| e.u8(5)?.bytes(&acct.account_fp))
                .map_err(|e| URError::CborEncodeError(e.to_string()))?;
        }
        if let Some(ref dev) = self.device {
            enc.u8(3)
                .and_then(|e| e.str(dev))
                .map_err(|e| URError::CborEncodeError(e.to_string()))?;
        }
        Ok(buf)
    }
}

impl TryFrom<Vec<u8>> for DcrAccounts {
    type Error = URError;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        let mut d = Decoder::new(&value);
        let map_len = d
            .map()
            .map_err(|e| URError::CborDecodeError(e.to_string()))?
            .ok_or_else(|| URError::CborDecodeError("indefinite map unsupported".to_string()))?;
        if map_len > 3 {
            return Err(URError::CborDecodeError(
                "unexpected fields in dcr-accounts map".to_string(),
            ));
        }
        let mut master_fingerprint: Option<[u8; 4]> = None;
        let mut accounts: Option<Vec<DcrAccountEntry>> = None;
        let mut device: Option<String> = None;

        for _ in 0..map_len {
            let k = d
                .u8()
                .map_err(|e| URError::CborDecodeError(e.to_string()))?;
            match k {
                1 => {
                    if master_fingerprint.is_some() {
                        return Err(URError::CborDecodeError(
                            "duplicate master fingerprint key".to_string(),
                        ));
                    }
                    let b = d
                        .bytes()
                        .map_err(|e| URError::CborDecodeError(e.to_string()))?;
                    let fp: [u8; 4] = b.try_into().map_err(|_| {
                        URError::CborDecodeError("master fingerprint must be 4 bytes".to_string())
                    })?;
                    master_fingerprint = Some(fp);
                }
                2 => {
                    if accounts.is_some() {
                        return Err(URError::CborDecodeError(
                            "duplicate accounts key".to_string(),
                        ));
                    }
                    let n = d
                        .array()
                        .map_err(|e| URError::CborDecodeError(e.to_string()))?
                        .ok_or_else(|| {
                            URError::CborDecodeError("indefinite array unsupported".to_string())
                        })?;
                    if n == 0 || n > MAX_ACCOUNTS_ENTRIES {
                        return Err(URError::CborDecodeError(
                            "invalid number of accounts".to_string(),
                        ));
                    }
                    let mut list = Vec::with_capacity(n as usize);
                    for _ in 0..n {
                        let emap = d
                            .map()
                            .map_err(|e| URError::CborDecodeError(e.to_string()))?
                            .ok_or_else(|| {
                                URError::CborDecodeError(
                                    "indefinite account map unsupported".to_string(),
                                )
                            })?;
                        if emap > 5 {
                            return Err(URError::CborDecodeError(
                                "unexpected fields in account entry".to_string(),
                            ));
                        }
                        let mut xpub: Option<String> = None;
                        let mut path: Option<String> = None;
                        let mut net: Option<u8> = None;
                        let mut acct: Option<u32> = None;
                        let mut afp: Option<[u8; 4]> = None;
                        for _ in 0..emap {
                            let ek = d
                                .u8()
                                .map_err(|e| URError::CborDecodeError(e.to_string()))?;
                            match ek {
                                1 => {
                                    if xpub.is_some() {
                                        return Err(URError::CborDecodeError(
                                            "duplicate account xpub key".to_string(),
                                        ));
                                    }
                                    xpub = Some(
                                        d.str()
                                            .map_err(|e| URError::CborDecodeError(e.to_string()))?
                                            .to_string(),
                                    );
                                }
                                2 => {
                                    if path.is_some() {
                                        return Err(URError::CborDecodeError(
                                            "duplicate account path key".to_string(),
                                        ));
                                    }
                                    path = Some(
                                        d.str()
                                            .map_err(|e| URError::CborDecodeError(e.to_string()))?
                                            .to_string(),
                                    );
                                }
                                3 => {
                                    if net.is_some() {
                                        return Err(URError::CborDecodeError(
                                            "duplicate account network key".to_string(),
                                        ));
                                    }
                                    net = Some(
                                        d.u8()
                                            .map_err(|e| URError::CborDecodeError(e.to_string()))?,
                                    );
                                }
                                4 => {
                                    if acct.is_some() {
                                        return Err(URError::CborDecodeError(
                                            "duplicate account index key".to_string(),
                                        ));
                                    }
                                    acct = Some(
                                        d.u32()
                                            .map_err(|e| URError::CborDecodeError(e.to_string()))?,
                                    );
                                }
                                5 => {
                                    if afp.is_some() {
                                        return Err(URError::CborDecodeError(
                                            "duplicate account fingerprint key".to_string(),
                                        ));
                                    }
                                    let b = d
                                        .bytes()
                                        .map_err(|e| URError::CborDecodeError(e.to_string()))?;
                                    let fp: [u8; 4] = b.try_into().map_err(|_| {
                                        URError::CborDecodeError(
                                            "account fingerprint must be 4 bytes".to_string(),
                                        )
                                    })?;
                                    afp = Some(fp);
                                }
                                _ => {
                                    return Err(URError::CborDecodeError(
                                        "unknown key in account entry".to_string(),
                                    ));
                                }
                            }
                        }

                        let xpub = xpub.ok_or_else(|| {
                            URError::CborDecodeError("missing account xpub".to_string())
                        })?;
                        let path = path.ok_or_else(|| {
                            URError::CborDecodeError("missing account path".to_string())
                        })?;
                        let net_id = net.ok_or_else(|| {
                            URError::CborDecodeError("missing account network".to_string())
                        })?;
                        let acct_idx = acct.ok_or_else(|| {
                            URError::CborDecodeError("missing account index".to_string())
                        })?;

                        let parsed_net = Network::from_airgap_id(net_id).ok_or_else(|| {
                            URError::CborDecodeError("unknown account network id".to_string())
                        })?;
                        if acct_idx >= HARDENED {
                            return Err(URError::CborDecodeError(
                                "hardened account index in dcr-accounts".to_string(),
                            ));
                        }
                        let parsed_key = ExtPubKey::from_base58(xpub.trim()).map_err(|_| {
                            URError::CborDecodeError("invalid account xpub".to_string())
                        })?;
                        if parsed_key.network != parsed_net
                            || parsed_key.depth != crate::ACCOUNT_DEPTH
                            || parsed_key.child_number != (acct_idx | HARDENED)
                        {
                            return Err(URError::CborDecodeError(
                                "account xpub metadata mismatch".to_string(),
                            ));
                        }
                        let expected_path =
                            format!("m/44'/{}'/{}'", parsed_net.slip44(), acct_idx);
                        if !path.eq_ignore_ascii_case(&expected_path) {
                            return Err(URError::CborDecodeError(
                                "account path does not match network/account".to_string(),
                            ));
                        }
                        let derived_fp = parsed_key.fingerprint();
                        let account_fp = match afp {
                            Some(fp) => {
                                if fp != derived_fp {
                                    return Err(URError::CborDecodeError(
                                        "account fingerprint does not match xpub".to_string(),
                                    ));
                                }
                                fp
                            }
                            None => derived_fp,
                        };

                        list.push(DcrAccountEntry {
                            network: net_id,
                            account: acct_idx,
                            xpub: parsed_key.to_base58(),
                            path: expected_path,
                            account_fp,
                        });
                    }
                    accounts = Some(list);
                }
                3 => {
                    if device.is_some() {
                        return Err(URError::CborDecodeError(
                            "duplicate device key".to_string(),
                        ));
                    }
                    device = Some(
                        d.str()
                            .map_err(|e| URError::CborDecodeError(e.to_string()))?
                            .to_string(),
                    );
                }
                _ => {
                    return Err(URError::CborDecodeError(
                        "unknown key in dcr-accounts map".to_string(),
                    ));
                }
            }
        }
        if d.position() != value.len() {
            return Err(URError::CborDecodeError(
                "trailing bytes in dcr-accounts".to_string(),
            ));
        }
        Ok(DcrAccounts {
            master_fingerprint: master_fingerprint.ok_or_else(|| {
                URError::CborDecodeError("missing master fingerprint".to_string())
            })?,
            accounts: accounts
                .ok_or_else(|| URError::CborDecodeError("missing accounts".to_string()))?,
            device,
        })
    }
}
