//! BC-UR CBOR wrappers for Decred air-gapped and USB EAPDU transport.
//!
//! Kept in `app_decred` so the firmware uses upstream `ur-registry` unmodified
//! without vendoring the entire registry crate.
//!
//! Wire registry types & CBOR tags:
//! - `dcr-sign-request` (8701): `{ 1: bytes }` — `dcr-rs` CBOR `SignRequest`
//! - `dcr-signed-tx`    (8702): `{ 1: bytes }` — full serialized Decred `MsgTx`
//! - `dcr-sign-message` (8703): `{ 1: bytes }` — `dcr-rs` CBOR `MessageSignRequest`
//! - `dcr-signature`    (8704): `{ 1: bytes }` — 65-byte Decred compact recoverable ECDSA sig
//! - `dcr-accounts`     (8705): `{ 1: bytes(4), 2: [account...], ?3: text }`

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use minicbor::{Decoder, Encoder};
use ur_registry::error::{URError, URResult};

pub const DCR_SIGN_REQUEST_TYPE: &str = "dcr-sign-request";
pub const DCR_SIGNED_TX_TYPE: &str = "dcr-signed-tx";
pub const DCR_SIGN_MESSAGE_TYPE: &str = "dcr-sign-message";
pub const DCR_SIGNATURE_TYPE: &str = "dcr-signature";
pub const DCR_ACCOUNTS_TYPE: &str = "dcr-accounts";

pub const DCR_SIGN_REQUEST_TAG: u64 = 8701;
pub const DCR_SIGNED_TX_TAG: u64 = 8702;
pub const DCR_SIGN_MESSAGE_TAG: u64 = 8703;
pub const DCR_SIGNATURE_TAG: u64 = 8704;
pub const DCR_ACCOUNTS_TAG: u64 = 8705;

const KEY_DATA: u8 = 1;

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
    let entries = d
        .map()
        .map_err(|e| URError::CborDecodeError(e.to_string()))?;
    let mut data: Option<Vec<u8>> = None;
    match entries {
        Some(len) => {
            for _ in 0..len {
                let k = d
                    .u8()
                    .map_err(|e| URError::CborDecodeError(e.to_string()))?;
                if k == KEY_DATA {
                    data = Some(
                        d.bytes()
                            .map_err(|e| URError::CborDecodeError(e.to_string()))?
                            .to_vec(),
                    );
                } else {
                    d.skip()
                        .map_err(|e| URError::CborDecodeError(e.to_string()))?;
                }
            }
        }
        None => {
            while d
                .datatype()
                .map_err(|e| URError::CborDecodeError(e.to_string()))?
                != minicbor::data::Type::Break
            {
                let k = d
                    .u8()
                    .map_err(|e| URError::CborDecodeError(e.to_string()))?;
                if k == KEY_DATA {
                    data = Some(
                        d.bytes()
                            .map_err(|e| URError::CborDecodeError(e.to_string()))?
                            .to_vec(),
                    );
                } else {
                    d.skip()
                        .map_err(|e| URError::CborDecodeError(e.to_string()))?;
                }
            }
            d.skip()
                .map_err(|e| URError::CborDecodeError(e.to_string()))?;
        }
    }
    if d.position() != cbor.len() {
        return Err(URError::CborDecodeError(
            "trailing bytes in Decred UR map".to_string(),
        ));
    }
    data.ok_or_else(|| URError::CborDecodeError("missing data field in Decred UR".to_string()))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DcrSignRequest {
    data: Vec<u8>,
}

impl DcrSignRequest {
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

impl TryFrom<Vec<u8>> for DcrSignRequest {
    type Error = URError;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        Ok(Self {
            data: decode_single_bytes_map(&value)?,
        })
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
}

impl DcrSignMessage {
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

impl TryFrom<Vec<u8>> for DcrSignMessage {
    type Error = URError;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        Ok(Self {
            data: decode_single_bytes_map(&value)?,
        })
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
                .and_then(|e| e.u8(1)?.u8(acct.network))
                .and_then(|e| e.u8(2)?.u32(acct.account))
                .and_then(|e| e.u8(3)?.str(&acct.xpub))
                .and_then(|e| e.u8(4)?.str(&acct.path))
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
        let mut master_fingerprint: Option<[u8; 4]> = None;
        let mut accounts: Option<Vec<DcrAccountEntry>> = None;
        let mut device: Option<String> = None;

        for _ in 0..map_len {
            let k = d
                .u8()
                .map_err(|e| URError::CborDecodeError(e.to_string()))?;
            match k {
                1 => {
                    let b = d
                        .bytes()
                        .map_err(|e| URError::CborDecodeError(e.to_string()))?;
                    let fp: [u8; 4] = b.try_into().map_err(|_| {
                        URError::CborDecodeError("master fingerprint must be 4 bytes".to_string())
                    })?;
                    master_fingerprint = Some(fp);
                }
                2 => {
                    let n = d
                        .array()
                        .map_err(|e| URError::CborDecodeError(e.to_string()))?
                        .ok_or_else(|| {
                            URError::CborDecodeError("indefinite array unsupported".to_string())
                        })?;
                    if n > 64 {
                        return Err(URError::CborDecodeError("too many accounts".to_string()));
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
                        let mut net = None;
                        let mut acct = None;
                        let mut xpub = None;
                        let mut path = None;
                        let mut afp = None;
                        for _ in 0..emap {
                            let ek = d
                                .u8()
                                .map_err(|e| URError::CborDecodeError(e.to_string()))?;
                            match ek {
                                1 => {
                                    net = Some(
                                        d.u8()
                                            .map_err(|e| URError::CborDecodeError(e.to_string()))?,
                                    )
                                }
                                2 => {
                                    acct = Some(
                                        d.u32()
                                            .map_err(|e| URError::CborDecodeError(e.to_string()))?,
                                    )
                                }
                                3 => {
                                    xpub = Some(
                                        d.str()
                                            .map_err(|e| URError::CborDecodeError(e.to_string()))?
                                            .to_string(),
                                    )
                                }
                                4 => {
                                    path = Some(
                                        d.str()
                                            .map_err(|e| URError::CborDecodeError(e.to_string()))?
                                            .to_string(),
                                    )
                                }
                                5 => {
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
                                _ => d
                                    .skip()
                                    .map_err(|e| URError::CborDecodeError(e.to_string()))?,
                            }
                        }
                        list.push(DcrAccountEntry {
                            network: net.ok_or_else(|| {
                                URError::CborDecodeError("missing account network".to_string())
                            })?,
                            account: acct.ok_or_else(|| {
                                URError::CborDecodeError("missing account index".to_string())
                            })?,
                            xpub: xpub.ok_or_else(|| {
                                URError::CborDecodeError("missing account xpub".to_string())
                            })?,
                            path: path.ok_or_else(|| {
                                URError::CborDecodeError("missing account path".to_string())
                            })?,
                            account_fp: afp.ok_or_else(|| {
                                URError::CborDecodeError("missing account fp".to_string())
                            })?,
                        });
                    }
                    accounts = Some(list);
                }
                3 => {
                    device = Some(
                        d.str()
                            .map_err(|e| URError::CborDecodeError(e.to_string()))?
                            .to_string(),
                    );
                }
                _ => d
                    .skip()
                    .map_err(|e| URError::CborDecodeError(e.to_string()))?,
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
