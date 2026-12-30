//! Decred (DCR) firmware application for Keystone 3 Pro, built over `dcr-rs`.
//!
//! Capabilities:
//! - Mainnet (`m/44'/42'/account'`, `dpub`, `Ds`/`Dc`) and Testnet3
//!   (`m/44'/1'/account'`, `tpub`, `Ts`/`Tc`) with `dcrd`-compatible hardened
//!   key derivation (leading-zero stripping on derived child keys).
//! - Multi-account support (accounts `0..N`), including account-targeted
//!   inspection so the firmware routes each request to its exact stored xpub.
//! - Trustless transaction review & signing for regular P2PKH spends,
//!   `OP_RETURN` memos, `SStx` staking ticket purchases (with decoded vote and
//!   revocation fee limits), and mature stake-tree spends (`OP_SSTXCHANGE`,
//!   `OP_SSGEN`, `OP_SSRTX`), surfacing `lock_time`, `expiry`, and non-final
//!   sequence warnings.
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
pub(crate) const ACCOUNT_DEPTH: u8 = 3;

/// Maximum inner CBOR payload length accepted on-device (16 KiB).
///
/// Fits strictly within both `MPU_SANDBOX_CBOR_INPUT_MAX_SIZE` on Multi-Coins
/// (17 KiB) and Cypherpunk (32 KiB) firmware builds while comfortably covering
/// reviewable multi-input Decred transactions.
pub const MAX_DEVICE_PACKAGE_BYTES: usize = 16 * 1024;

/// Maximum inputs accepted on-device so LVGL review height and MCU SRAM stay
/// tightly bounded and every input is individually inspectable.
pub const MAX_DEVICE_INPUTS: usize = 32;

/// Maximum outputs accepted on-device so LVGL review height stays strictly
/// below `LV_COORD_MAX` with zero hidden outputs.
pub const MAX_DEVICE_OUTPUTS: usize = 32;

/// Maximum `OP_RETURN` outputs accepted on-device.
pub const MAX_DEVICE_OP_RETURNS: usize = 4;

/// Maximum message byte length accepted on-device for `ur:dcr-sign-message`.
pub const MAX_DEVICE_MESSAGE_BYTES: usize = 2048;

const SSTX_VOTE_FRACTION_FLAG: u16 = 0x0040;
const SSTX_VOTE_RETURN_FRACTION_MASK: u16 = 0x003f;
const SSTX_REV_FRACTION_FLAG: u16 = 0x4000;
const SSTX_REV_RETURN_FRACTION_MASK: u16 = 0x3f00;
const SSTX_REV_RETURN_FRACTION_SHIFT: u16 = 8;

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

/// Returns `true` iff every byte is safely renderable by the firmware's ASCII
/// LVGL font without control-character, carriage-return, bidi-override, or
/// zero-width-glyph spoofing.
fn is_safe_ascii_display(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|&b| (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\t')
}

/// One decoded `OP_RETURN` memo row for on-device display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpReturnDisplay {
    pub text: String,
    pub is_text: bool,
}

/// Format an `OP_RETURN` payload for human display: printable ASCII text when
/// safe (`is_text = true`), otherwise lowercase `0x...` hex (`is_text = false`).
pub fn format_op_return(bytes: &[u8]) -> OpReturnDisplay {
    if bytes.is_empty() {
        return OpReturnDisplay {
            text: "0x".to_string(),
            is_text: false,
        };
    }
    if is_safe_ascii_display(bytes) {
        if let Ok(text) = core::str::from_utf8(bytes) {
            return OpReturnDisplay {
                text: text.to_string(),
                is_text: true,
            };
        }
    }
    OpReturnDisplay {
        text: format!("0x{}", hex::encode(bytes)),
        is_text: false,
    }
}

/// Format a message payload for on-device display, returning `(display_text, is_ascii_text)`.
pub fn format_message_for_display(bytes: &[u8]) -> (String, bool) {
    if bytes.is_empty() {
        return ("0x".to_string(), false);
    }
    if is_safe_ascii_display(bytes) {
        if let Ok(text) = core::str::from_utf8(bytes) {
            return (text.to_string(), true);
        }
    }
    (format!("0x{}", hex::encode(bytes)), false)
}

/// Decode a Decred 16-bit `SStx` commitment `fee_limits` field into a human-
/// readable summary and a flag indicating whether any non-zero bits are set.
///
/// Decred consensus layout:
/// - Low byte (`0x0040` enable flag, `0x003f` log2 exponent): max vote fee
///   (`0 DCR` when unset, `2^exp` atoms for `exp < 63`, `100%` for `exp == 63`).
/// - High byte (`0x4000` enable flag, `0x3f00 >> 8` log2 exponent): max
///   revocation fee (same encoding).
pub fn format_sstx_fee_limits(fee_limits: u16) -> (String, bool) {
    if fee_limits == 0 {
        return ("None (0 DCR)".to_string(), false);
    }
    let format_one = |enabled: bool, exp: u16| -> String {
        if !enabled {
            "0 DCR".to_string()
        } else if exp < 63 {
            format!("<= {}", format_amount(1i64 << exp))
        } else {
            "<= 100% (ALL)".to_string()
        }
    };
    let vote_enabled = (fee_limits & SSTX_VOTE_FRACTION_FLAG) != 0;
    let vote_exp = fee_limits & SSTX_VOTE_RETURN_FRACTION_MASK;
    let rev_enabled = (fee_limits & SSTX_REV_FRACTION_FLAG) != 0;
    let rev_exp = (fee_limits & SSTX_REV_RETURN_FRACTION_MASK) >> SSTX_REV_RETURN_FRACTION_SHIFT;
    let vote_str = format_one(vote_enabled, vote_exp);
    let rev_str = format_one(rev_enabled, rev_exp);
    (
        format!("Vote {vote_str}, Rev {rev_str} (0x{fee_limits:04x})"),
        true,
    )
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
    if account.child_number != (req_account | HARDENED) {
        return Err(DecredError::WrongWalletOrAccount);
    }
    if let Some(fp) = req_fp {
        if account.fingerprint() != fp {
            return Err(DecredError::WrongWalletOrAccount);
        }
    }
    Ok(())
}

/// Enforce on-device MCU reviewability & memory bounds on a decoded `SignRequest`.
fn check_tx_device_limits(req: &airgap::SignRequest) -> Result<()> {
    if req.inputs.len() > MAX_DEVICE_INPUTS {
        return Err(DecredError::InvalidRequest(format!(
            "too many inputs for device review (max {MAX_DEVICE_INPUTS})"
        )));
    }
    if req.outputs.len() > MAX_DEVICE_OUTPUTS {
        return Err(DecredError::InvalidRequest(format!(
            "too many outputs for device review (max {MAX_DEVICE_OUTPUTS})"
        )));
    }
    Ok(())
}

/// Enforce on-device MCU reviewability bounds on a decoded `MessageSignRequest`.
fn check_message_device_limits(req: &airgap::MessageSignRequest) -> Result<()> {
    if req.message.len() > MAX_DEVICE_MESSAGE_BYTES {
        return Err(DecredError::InvalidRequest(format!(
            "message too large for device review (max {MAX_DEVICE_MESSAGE_BYTES} bytes)"
        )));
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
        return Err(DecredError::InvalidRequest(
            "package too large for device".to_string(),
        ));
    }
    let req = airgap::decode_sign_request(payload)?;
    check_tx_device_limits(&req)?;
    let network = req.resolved_network()?;
    if req.account >= HARDENED {
        return Err(DecredError::InvalidRequest(
            "hardened account number".to_string(),
        ));
    }
    Ok(RequestTarget {
        network,
        account: req.account,
    })
}

/// Inspect a `dcr-sign-message` payload to determine its target network and account.
pub fn inspect_message_request_target(payload: &[u8]) -> Result<RequestTarget> {
    if payload.len() > MAX_DEVICE_PACKAGE_BYTES {
        return Err(DecredError::InvalidRequest(
            "message request too large".to_string(),
        ));
    }
    let req = airgap::decode_message_sign_request(payload)?;
    check_message_device_limits(&req)?;
    let network = req.resolved_network()?;
    if req.account >= HARDENED {
        return Err(DecredError::InvalidRequest(
            "hardened account number".to_string(),
        ));
    }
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

/// One `SStx` ticket reward commitment row with decoded vote/revocation fee limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketCommitmentDisplay {
    pub address: String,
    pub value: String,
    pub fee_limits: String,
    pub has_nonzero_fee_limits: bool,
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
    pub op_returns: Vec<OpReturnDisplay>,
    pub ticket_price: Option<String>,
    pub ticket_voting_address: Option<String>,
    pub ticket_commitments: Vec<TicketCommitmentDisplay>,
    pub external_change_warning: Option<String>,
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
        return Err(DecredError::InvalidRequest(
            "package too large for device".to_string(),
        ));
    }
    let secp = Secp256k1::new();
    let req = airgap::decode_sign_request(payload)?;
    check_tx_device_limits(&req)?;
    let network = req.resolved_network()?;
    let account = account_from_dpub(account_dpub)?;
    check_account_matches(network, req.account, req.account_fp, &account)?;
    req.check_owned_inputs(&secp, &account)?;
    Ok(())
}

/// Decode and trustlessly classify a `dcr-sign-request` payload for UI display.
pub fn parse_sign_request(payload: &[u8], account_dpub: &str) -> Result<ParsedDcrTx> {
    if payload.len() > MAX_DEVICE_PACKAGE_BYTES {
        return Err(DecredError::InvalidRequest(
            "package too large for device".to_string(),
        ));
    }
    let secp = Secp256k1::new();
    let req = airgap::decode_sign_request(payload)?;
    check_tx_device_limits(&req)?;
    let network = req.resolved_network()?;
    let account = account_from_dpub(account_dpub)?;
    check_account_matches(network, req.account, req.account_fp, &account)?;
    let summary = req.review_owned(&secp, &account)?;
    if summary.op_returns.len() > MAX_DEVICE_OP_RETURNS {
        return Err(DecredError::InvalidRequest(format!(
            "too many OP_RETURN outputs for device review (max {MAX_DEVICE_OP_RETURNS})"
        )));
    }

    let items = |v: Vec<(String, i64)>| -> Vec<DisplayItem> {
        v.into_iter()
            .map(|(address, value)| DisplayItem {
                address,
                value: format_amount(value),
            })
            .collect()
    };

    let from = items(summary.inputs);

    let (
        is_ticket_purchase,
        total_send_value,
        ticket_price,
        ticket_voting_address,
        ticket_commitments,
        external_change_warning,
    ) = match summary.ticket {
        Some(ref t) => {
            let commits = t
                .commitments
                .iter()
                .map(|c| {
                    let (fee_limits, has_nonzero_fee_limits) =
                        format_sstx_fee_limits(c.fee_limits);
                    TicketCommitmentDisplay {
                        address: c.reward_address.clone(),
                        value: format_amount(c.committed_amount),
                        fee_limits,
                        has_nonzero_fee_limits,
                    }
                })
                .collect();
            let external_change_total: i64 = summary
                .recipients
                .iter()
                .fold(0i64, |acc, r| acc.saturating_add(r.1));
            let has_unowned_reward = t.commitments.iter().any(|c| !c.reward_is_own);
            let headline = t.ticket_price.saturating_add(external_change_total);
            let mut warnings = Vec::new();
            if has_unowned_reward {
                warnings.push("Unverified external ticket reward address".to_string());
            }
            if external_change_total > 0 {
                warnings.push(format!(
                    "Unverified external stake change: {}",
                    format_amount(external_change_total)
                ));
            }
            let warning = if warnings.is_empty() {
                None
            } else {
                Some(warnings.join("; "))
            };
            (
                true,
                format_amount(headline),
                Some(format_amount(t.ticket_price)),
                Some(t.voting_address.clone()),
                commits,
                warning,
            )
        }
        None => {
            let send_total: i64 = summary
                .recipients
                .iter()
                .fold(0i64, |acc, r| acc.saturating_add(r.1));
            (false, format_amount(send_total), None, None, Vec::new(), None)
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
        external_change_warning,
        lock_time: non_zero(summary.lock_time),
        expiry: non_zero(summary.expiry),
        has_nonfinal_sequence: summary.has_nonfinal_sequence,
    })
}

/// Sign a `dcr-sign-request` payload using the wallet seed, returning the
/// broadcast-ready full serialized transaction bytes.
pub fn sign_sign_request(payload: &[u8], seed: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_DEVICE_PACKAGE_BYTES {
        return Err(DecredError::InvalidRequest(
            "package too large for device".to_string(),
        ));
    }
    let secp = Secp256k1::new();
    let req = airgap::decode_sign_request(payload)?;
    check_tx_device_limits(&req)?;
    let network = req.resolved_network()?;
    let master = ExtPrivKey::master_from_seed(seed, network)
        .map_err(|_| DecredError::SigningError("invalid seed".to_string()))?;
    Ok(airgap::sign_request(&secp, &master, &req)?)
}

/// Pre-sign validation of a `dcr-sign-message` payload.
pub fn check_message_request(payload: &[u8], account_dpub: &str) -> Result<()> {
    if payload.len() > MAX_DEVICE_PACKAGE_BYTES {
        return Err(DecredError::InvalidRequest(
            "message request too large".to_string(),
        ));
    }
    let secp = Secp256k1::new();
    let req = airgap::decode_message_sign_request(payload)?;
    check_message_device_limits(&req)?;
    let network = req.resolved_network()?;
    let account = account_from_dpub(account_dpub)?;
    check_account_matches(network, req.account, req.account_fp, &account)?;
    let _ = req.review_owned(&secp, &account)?;
    Ok(())
}

/// Decode and prepare a `dcr-sign-message` payload for on-device review.
pub fn parse_message_request(payload: &[u8], account_dpub: &str) -> Result<ParsedDcrMessage> {
    if payload.len() > MAX_DEVICE_PACKAGE_BYTES {
        return Err(DecredError::InvalidRequest(
            "message request too large".to_string(),
        ));
    }
    let secp = Secp256k1::new();
    let req = airgap::decode_message_sign_request(payload)?;
    check_message_device_limits(&req)?;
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
        return Err(DecredError::InvalidRequest(
            "message request too large".to_string(),
        ));
    }
    let secp = Secp256k1::new();
    let req = airgap::decode_message_sign_request(payload)?;
    check_message_device_limits(&req)?;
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
        return Err(DecredError::InvalidRequest(
            "no accounts to export".to_string(),
        ));
    }
    let mut accounts = Vec::with_capacity(account_dpubs.len());
    for raw in account_dpubs {
        let key = account_from_dpub(raw)?;
        if key.depth != ACCOUNT_DEPTH {
            return Err(DecredError::GenerateAddressError(
                "expected an account-level extended public key".to_string(),
            ));
        }
        if key.child_number < HARDENED {
            return Err(DecredError::GenerateAddressError(
                "expected a hardened account-level extended public key".to_string(),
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
