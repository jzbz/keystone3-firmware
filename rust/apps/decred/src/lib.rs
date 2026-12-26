//! Decred (DCR) firmware application for Keystone 3 Pro, built over `dcr-rs`.
//!
//! Capabilities:
//! - Mainnet (`m/44'/42'/account'`, `dpub`, `Ds`/`Dc`) and Testnet3
//!   (`m/44'/1'/account'`, `tpub`, `Ts`/`Tc`) with `dcrd`-compatible hardened
//!   key derivation (leading-zero stripping on derived child keys).
//! - Multi-account support (accounts `0..N`), including account-targeted
//!   inspection so the firmware routes each request to its exact stored xpub.
//! - Trustless transaction review & signing for regular P2PKH spends,
//!   `OP_RETURN` memos, `SStx` staking ticket purchases, and mature stake-tree
//!   spends (`OP_SSTXCHANGE`, `OP_SSGEN`, `OP_SSRTX`), surfacing `lock_time`,
//!   `expiry`, and non-final sequence warnings.
//! - Decred message signing (`ur:dcr-sign-message` -> `ur:dcr-signature`,
//!   65-byte compact recoverable BLAKE-256 ECDSA signature).
//! - Rich wallet-linking QR export (`ur:dcr-accounts`) and plain `dpub`/`tpub`.

#![no_std]

extern crate alloc;

pub mod errors;
pub mod ur;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dcr_rs::hd::{ExtPrivKey, ExtPubKey, HARDENED};
use dcr_rs::secp256k1::Secp256k1;
use dcr_rs::{airgap, Address, Network, TxKind};

use crate::errors::{DecredError, Result};
use crate::ur::{DcrAccountEntry, DcrAccounts};

pub use dcr_rs::format_amount;
pub use dcr_rs::Network as DecredNetwork;
pub use dcr_rs::TxKind as DecredTxKind;

/// Branch constants shared with the companion protocol.
pub mod hd {
    pub use dcr_rs::hd::{BRANCH_EXTERNAL, BRANCH_INTERNAL};
}

/// BIP44 account depth (`m/44'/coin'/account'`).
const ACCOUNT_DEPTH: u8 = 3;

/// Maximum CBOR payload length accepted on-device (64 KiB, well within MCU RAM).
const MAX_DEVICE_PACKAGE_BYTES: usize = 64 * 1024;

/// Parse a stored Decred extended public key (`dpub...` / `tpub...` / `spub...` / `rpub...`).
pub fn account_from_dpub(dpub: &str) -> Result<ExtPubKey> {
    Ok(ExtPubKey::from_base58(dpub.trim())?)
}

/// Human-readable display label for a Decred network.
pub fn network_display_name(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "Decred Mainnet",
        Network::Testnet => "Decred Testnet3",
        Network::Simnet => "Decred Simnet",
        Network::Regnet => "Decred Regnet",
    }
}

/// Format an `OP_RETURN` payload for human display: printable UTF-8 text when
/// safe, otherwise lowercase `0x...` hex.
pub fn format_op_return(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "<empty>".to_string();
    }
    if let Ok(text) = core::str::from_utf8(bytes) {
        if text
            .chars()
            .all(|c| !c.is_control() || c == '\n' || c == '\t')
        {
            return text.to_string();
        }
    }
    format!("0x{}", hex::encode(bytes))
}

/// Format a message payload for on-device display, returning `(display_text, is_utf8)`.
pub fn format_message_for_display(bytes: &[u8]) -> (String, bool) {
    if let Ok(text) = core::str::from_utf8(bytes) {
        if text
            .chars()
            .all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t')
        {
            return (text.to_string(), true);
        }
    }
    (format!("0x{}", hex::encode(bytes)), false)
}

/// Extract `(network, account_index)` from a Decred BIP44 account path.
///
/// Accepts `M/44'/42'/<account>'` (Mainnet) and `M/44'/1'/<account>'` (Testnet3),
/// with case-insensitive `m` and `'`, `h`, or `H` hardened suffixes.
pub fn account_spec_from_path(path: &str) -> Result<(Network, u32)> {
    let bad =
        || DecredError::GenerateAddressError(format!("bad decred account path: {path}"));
    let mut parts = path.trim().split('/');
    match parts.next() {
        Some(p) if p.eq_ignore_ascii_case("m") => {}
        _ => return Err(bad()),
    }
    let mut next_hardened = || -> Result<u32> {
        let seg = parts.next().ok_or_else(bad)?;
        let digits = seg
            .strip_suffix('\'')
            .or_else(|| seg.strip_suffix('h'))
            .or_else(|| seg.strip_suffix('H'))
            .ok_or_else(bad)?;
        let v: u32 = digits.parse().map_err(|_| bad())?;
        if v >= HARDENED {
            return Err(bad());
        }
        Ok(v)
    };
    if next_hardened()? != 44 {
        return Err(bad());
    }
    let coin = next_hardened()?;
    let network = match coin {
        42 => Network::Mainnet,
        1 => Network::Testnet,
        _ => return Err(DecredError::UnsupportedNetwork),
    };
    let account = next_hardened()?;
    if parts.next().is_some() {
        return Err(bad());
    }
    Ok((network, account))
}

/// Derive a Decred account extended public key (`dpub...` for Mainnet, `tpub...`
/// for Testnet3) from the wallet seed using `dcrd`'s hardened derivation.
pub fn get_account_xpub_by_seed(seed: &[u8], network: Network, account: u32) -> Result<String> {
    let secp = Secp256k1::new();
    let master = ExtPrivKey::master_from_seed(seed, network)?;
    let acct = master.account_key(&secp, account)?.neuter(&secp);
    Ok(acct.to_base58())
}

/// Derive the Decred account extended public key for a path string (`M/44'/42'/0'`
/// or `M/44'/1'/0'`).
pub fn get_account_xpub_by_path(seed: &[u8], path: &str) -> Result<String> {
    let (network, account) = account_spec_from_path(path)?;
    get_account_xpub_by_seed(seed, network, account)
}

/// Verify that `account` is an account-level key matching the request's network
/// and account index.
fn check_account_matches(
    req_network: Network,
    req_account: u32,
    req_fp: Option<[u8; 4]>,
    account: &ExtPubKey,
) -> Result<()> {
    if account.depth != ACCOUNT_DEPTH {
        return Err(DecredError::GenerateAddressError(
            "expected an account-level extended public key".to_string(),
        ));
    }
    if account.network != req_network {
        return Err(DecredError::WrongWalletOrAccount);
    }
    let ours = account.child_number & !HARDENED;
    if req_account != ours {
        return Err(DecredError::WrongWalletOrAccount);
    }
    if let Some(fp) = req_fp {
        if account.fingerprint() != fp {
            return Err(DecredError::WrongWalletOrAccount);
        }
    }
    Ok(())
}

/// Target `(network_id, account_index)` extracted from a sign request without
/// needing key material, so C firmware can select the matching stored xpub slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestTarget {
    pub network: Network,
    pub account: u32,
}

/// Inspect a `dcr-sign-request` payload to determine its target network and account.
pub fn inspect_sign_request_target(payload: &[u8]) -> Result<RequestTarget> {
    if payload.len() > MAX_DEVICE_PACKAGE_BYTES {
        return Err(DecredError::InvalidRequest("package too large for device".to_string()));
    }
    let req = airgap::decode_sign_request(payload)?;
    let network = req.resolved_network()?;
    if req.account >= HARDENED {
        return Err(DecredError::InvalidRequest("hardened account number".to_string()));
    }
    Ok(RequestTarget {
        network,
        account: req.account,
    })
}

/// Inspect a `dcr-sign-message` payload to determine its target network and account.
pub fn inspect_message_request_target(payload: &[u8]) -> Result<RequestTarget> {
    if payload.len() > MAX_DEVICE_PACKAGE_BYTES {
        return Err(DecredError::InvalidRequest("message request too large".to_string()));
    }
    let req = airgap::decode_message_sign_request(payload)?;
    let network = req.resolved_network()?;
    Ok(RequestTarget {
        network,
        account: req.account,
    })
}

/// One display row of the transaction review screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayItem {
    pub address: String,
    pub value: String,
}

/// Pre-formatted, device-verified Decred transaction review data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDcrTx {
    pub network: String,
    pub account_label: String,
    pub tx_kind: TxKind,
    pub is_ticket_purchase: bool,
    pub total_send_value: String,
    pub total_input_value: String,
    pub total_output_value: String,
    pub fee_value: String,
    pub from: Vec<DisplayItem>,
    pub to: Vec<DisplayItem>,
    pub change: Vec<DisplayItem>,
    pub op_returns: Vec<String>,
    pub ticket_price: Option<String>,
    pub ticket_voting_address: Option<String>,
    pub ticket_commitments: Vec<DisplayItem>,
    pub lock_time: Option<String>,
    pub expiry: Option<String>,
    pub has_nonfinal_sequence: bool,
}

/// Pre-formatted, device-verified Decred message-signing review data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDcrMessage {
    pub network: String,
    pub path: String,
    pub address: String,
    pub message: String,
    pub is_utf8: bool,
}

fn non_zero(v: u32) -> Option<String> {
    if v == 0 {
        None
    } else {
        Some(format!("{v}"))
    }
}

/// Pre-sign validation of a `dcr-sign-request` payload (no seed required).
pub fn check_sign_request(payload: &[u8], account_dpub: &str) -> Result<()> {
    if payload.len() > MAX_DEVICE_PACKAGE_BYTES {
        return Err(DecredError::InvalidRequest("package too large for device".to_string()));
    }
    let secp = Secp256k1::new();
    let req = airgap::decode_sign_request(payload)?;
    let network = req.resolved_network()?;
    let account = account_from_dpub(account_dpub)?;
    check_account_matches(network, req.account, req.account_fp, &account)?;
    req.check_owned_inputs(&secp, &account)?;
    Ok(())
}

/// Decode and trustlessly classify a `dcr-sign-request` payload for UI display.
pub fn parse_sign_request(payload: &[u8], account_dpub: &str) -> Result<ParsedDcrTx> {
    if payload.len() > MAX_DEVICE_PACKAGE_BYTES {
        return Err(DecredError::InvalidRequest("package too large for device".to_string()));
    }
    let secp = Secp256k1::new();
    let req = airgap::decode_sign_request(payload)?;
    req.validate()?;
    let network = req.resolved_network()?;
    let account = account_from_dpub(account_dpub)?;
    check_account_matches(network, req.account, req.account_fp, &account)?;
    let summary = req.review_owned(&secp, &account)?;

    let mut from = Vec::with_capacity(req.inputs.len());
    for input in &req.inputs {
        let address = match account.pubkey_at(&secp, input.branch, input.index) {
            Ok(pubkey) => Address::from_pubkey(&pubkey, network).encode(),
            Err(_) => "<unknown input>".to_string(),
        };
        from.push(DisplayItem {
            address,
            value: format_amount(input.value_in),
        });
    }

    let items = |v: Vec<(String, i64)>| -> Vec<DisplayItem> {
        v.into_iter()
            .map(|(address, value)| DisplayItem {
                address,
                value: format_amount(value),
            })
            .collect()
    };

    let (is_ticket_purchase, total_send_value, ticket_price, ticket_voting_address, ticket_commitments) =
        match summary.ticket {
            Some(ref t) => {
                let commits = t
                    .commitments
                    .iter()
                    .map(|c| DisplayItem {
                        address: c.reward_address.clone(),
                        value: format_amount(c.committed_amount),
                    })
                    .collect();
                (
                    true,
                    format_amount(t.ticket_price),
                    Some(format_amount(t.ticket_price)),
                    Some(t.voting_address.clone()),
                    commits,
                )
            }
            None => {
                let send_total: i64 = summary.recipients.iter().map(|r| r.1).sum();
                (false, format_amount(send_total), None, None, Vec::new())
            }
        };

    let op_returns = summary
        .op_returns
        .iter()
        .map(|b| format_op_return(b))
        .collect();

    Ok(ParsedDcrTx {
        network: network_display_name(network).to_string(),
        account_label: format!("Account #{}", summary.account),
        tx_kind: summary.tx_kind,
        is_ticket_purchase,
        total_send_value,
        total_input_value: format_amount(summary.input_total),
        total_output_value: format_amount(summary.output_total),
        fee_value: format_amount(summary.fee),
        from,
        to: items(summary.recipients),
        change: items(summary.change),
        op_returns,
        ticket_price,
        ticket_voting_address,
        ticket_commitments,
        lock_time: non_zero(summary.lock_time),
        expiry: non_zero(summary.expiry),
        has_nonfinal_sequence: summary.has_nonfinal_sequence,
    })
}

/// Sign a `dcr-sign-request` payload using the wallet seed, returning the
/// broadcast-ready full serialized transaction bytes.
pub fn sign_sign_request(payload: &[u8], seed: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_DEVICE_PACKAGE_BYTES {
        return Err(DecredError::InvalidRequest("package too large for device".to_string()));
    }
    let secp = Secp256k1::new();
    let req = airgap::decode_sign_request(payload)?;
    let network = req.resolved_network()?;
    let master = ExtPrivKey::master_from_seed(seed, network)
        .map_err(|_| DecredError::SigningError("invalid seed".to_string()))?;
    Ok(airgap::sign_request(&secp, &master, &req)?)
}

/// Pre-sign validation of a `dcr-sign-message` payload.
pub fn check_message_request(payload: &[u8], account_dpub: &str) -> Result<()> {
    if payload.len() > MAX_DEVICE_PACKAGE_BYTES {
        return Err(DecredError::InvalidRequest("message request too large".to_string()));
    }
    let secp = Secp256k1::new();
    let req = airgap::decode_message_sign_request(payload)?;
    let network = req.resolved_network()?;
    let account = account_from_dpub(account_dpub)?;
    check_account_matches(network, req.account, req.account_fp, &account)?;
    let _ = req.review_owned(&secp, &account)?;
    Ok(())
}

/// Decode and prepare a `dcr-sign-message` payload for on-device review.
pub fn parse_message_request(payload: &[u8], account_dpub: &str) -> Result<ParsedDcrMessage> {
    if payload.len() > MAX_DEVICE_PACKAGE_BYTES {
        return Err(DecredError::InvalidRequest("message request too large".to_string()));
    }
    let secp = Secp256k1::new();
    let req = airgap::decode_message_sign_request(payload)?;
    let network = req.resolved_network()?;
    let account = account_from_dpub(account_dpub)?;
    check_account_matches(network, req.account, req.account_fp, &account)?;
    let summary = req.review_owned(&secp, &account)?;
    let (message, is_utf8) = format_message_for_display(&summary.message);
    Ok(ParsedDcrMessage {
        network: network_display_name(network).to_string(),
        path: format!(
            "m/44'/{}'/{}'/{}/{}",
            network.slip44(),
            summary.account,
            summary.branch,
            summary.index
        ),
        address: summary.address,
        message,
        is_utf8,
    })
}

/// Sign a `dcr-sign-message` payload with the wallet seed, returning the 65-byte
/// Decred compact recoverable ECDSA signature.
pub fn sign_message_request(payload: &[u8], seed: &[u8]) -> Result<[u8; 65]> {
    if payload.len() > MAX_DEVICE_PACKAGE_BYTES {
        return Err(DecredError::InvalidRequest("message request too large".to_string()));
    }
    let secp = Secp256k1::new();
    let req = airgap::decode_message_sign_request(payload)?;
    let network = req.resolved_network()?;
    let master = ExtPrivKey::master_from_seed(seed, network)
        .map_err(|_| DecredError::SigningError("invalid seed".to_string()))?;
    Ok(airgap::sign_message_request(&secp, &master, &req)?)
}

/// Derive a Decred receive or change address (`Ds...` / `Ts...`) from a stored
/// account `dpub`/`tpub`.
pub fn get_address(account_dpub: &str, branch: u32, index: u32) -> Result<String> {
    let secp = Secp256k1::new();
    let account = account_from_dpub(account_dpub)?;
    let pubkey = account.pubkey_at(&secp, branch, index)?;
    Ok(Address::from_pubkey(&pubkey, account.network).encode())
}

/// Validate and return the canonical `dpub...`/`tpub...` string for an account.
pub fn get_dpub(account_dpub: &str) -> Result<String> {
    Ok(account_from_dpub(account_dpub)?.to_base58())
}

/// Build a `dcr-accounts` UR payload from one or more stored Decred account keys.
pub fn build_accounts_ur(
    master_fingerprint: [u8; 4],
    account_dpubs: &[&str],
    device: Option<&str>,
) -> Result<DcrAccounts> {
    if account_dpubs.is_empty() {
        return Err(DecredError::InvalidRequest("no accounts to export".to_string()));
    }
    let mut accounts = Vec::with_capacity(account_dpubs.len());
    for raw in account_dpubs {
        let key = account_from_dpub(raw)?;
        if key.depth != ACCOUNT_DEPTH {
            return Err(DecredError::GenerateAddressError(
                "expected an account-level extended public key".to_string(),
            ));
        }
        let acct_idx = key.child_number & !HARDENED;
        accounts.push(DcrAccountEntry {
            network: key.network.airgap_id(),
            account: acct_idx,
            xpub: key.to_base58(),
            path: format!("m/44'/{}'/{}'", key.network.slip44(), acct_idx),
            account_fp: key.fingerprint(),
        });
    }
    Ok(DcrAccounts {
        master_fingerprint,
        accounts,
        device: device.map(|s| s.to_string()),
    })
}
