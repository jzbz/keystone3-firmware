pub mod structs;

use alloc::string::ToString;
use alloc::vec::Vec;
use cty::c_char;
use zeroize::Zeroize;

use app_decred::hd::BRANCH_EXTERNAL;
use app_decred::ur::{
    DcrSignMessage, DcrSignRequest, DcrSignature, DcrSignedTx, DCR_ACCOUNTS_TYPE,
    DCR_SIGNATURE_TYPE, DCR_SIGNED_TX_TYPE,
};

use crate::common::{
    errors::RustCError,
    free::Free,
    structs::{SimpleResponse, TransactionCheckResult, TransactionParseResult},
    types::{Ptr, PtrBytes, PtrString, PtrT, PtrUR},
    ur::{UREncodeResult, FRAGMENT_MAX_LENGTH_DEFAULT},
    utils::{convert_c_char, recover_c_char},
};
use crate::{extract_array, extract_array_mut, extract_ptr_with_type, make_free_method};
use structs::{DisplayDcrMessage, DisplayDcrTx};

#[no_mangle]
pub unsafe extern "C" fn dcr_get_address(
    dpub: PtrString,
    index: u32,
) -> *mut SimpleResponse<c_char> {
    if dpub.is_null() {
        return SimpleResponse::from(RustCError::InvalidXPub).simple_c_ptr();
    }
    let dpub = recover_c_char(dpub);
    match app_decred::get_address(&dpub, BRANCH_EXTERNAL, index) {
        Ok(address) => SimpleResponse::success(convert_c_char(address)).simple_c_ptr(),
        Err(e) => SimpleResponse::from(e).simple_c_ptr(),
    }
}

/// Derive the Decred account extended public key (`dpub...` for mainnet,
/// `tpub...` for testnet3) from the wallet seed using `dcrd`'s hardened
/// derivation.
#[no_mangle]
pub unsafe extern "C" fn dcr_get_extended_pubkey_by_seed(
    seed: PtrBytes,
    seed_len: u32,
    path: PtrString,
) -> *mut SimpleResponse<c_char> {
    if seed.is_null() || path.is_null() {
        return SimpleResponse::from(RustCError::InvalidData("null seed or path".to_string()))
            .simple_c_ptr();
    }
    let seed = extract_array!(seed, u8, seed_len as usize);
    let path = recover_c_char(path);
    match app_decred::get_account_xpub_by_path(seed, &path) {
        Ok(dpub) => SimpleResponse::success(convert_c_char(dpub)).simple_c_ptr(),
        Err(e) => SimpleResponse::from(e).simple_c_ptr(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn dcr_get_dpub(dpub: PtrString) -> *mut SimpleResponse<c_char> {
    if dpub.is_null() {
        return SimpleResponse::from(RustCError::InvalidXPub).simple_c_ptr();
    }
    let dpub = recover_c_char(dpub);
    match app_decred::get_dpub(&dpub) {
        Ok(out) => SimpleResponse::success(convert_c_char(out)).simple_c_ptr(),
        Err(e) => SimpleResponse::from(e).simple_c_ptr(),
    }
}

/// Wallet-linking QR: plain-text `dpub...`/`tpub...` string for universal
/// watch-only companion import (Decrediton, dcrwallet, Koban).
#[no_mangle]
pub unsafe extern "C" fn get_connect_decred_wallet_ur(dpub: PtrString) -> *mut UREncodeResult {
    if dpub.is_null() {
        return UREncodeResult::from(RustCError::InvalidXPub).c_ptr();
    }
    let dpub = recover_c_char(dpub);
    match app_decred::get_dpub(&dpub) {
        Ok(out) => UREncodeResult::text(out).c_ptr(),
        Err(e) => UREncodeResult::from(e).c_ptr(),
    }
}

/// Rich wallet-linking QR: `ur:dcr-accounts/...` carrying master fingerprint,
/// one or more comma-separated `dpub`/`tpub` accounts, derivation paths, and
/// device label.
#[no_mangle]
pub unsafe extern "C" fn get_connect_decred_accounts_ur(
    master_fp: PtrBytes,
    master_fp_len: u32,
    dpubs_csv: PtrString,
) -> *mut UREncodeResult {
    if master_fp.is_null() || master_fp_len != 4 || dpubs_csv.is_null() {
        return UREncodeResult::from(RustCError::InvalidMasterFingerprint).c_ptr();
    }
    let fp_slice = extract_array!(master_fp, u8, 4);
    let mut fp = [0u8; 4];
    fp.copy_from_slice(fp_slice);
    let csv = recover_c_char(dpubs_csv);
    let list: Vec<&str> = csv
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    match app_decred::build_accounts_ur(fp, &list, Some("Keystone 3 Pro")) {
        Ok(accounts) => match accounts.to_cbor() {
            Ok(cbor) => UREncodeResult::encode(
                cbor,
                DCR_ACCOUNTS_TYPE.to_string(),
                FRAGMENT_MAX_LENGTH_DEFAULT,
            )
            .c_ptr(),
            Err(e) => UREncodeResult::from(e).c_ptr(),
        },
        Err(e) => UREncodeResult::from(e).c_ptr(),
    }
}

/// Inspect a `DcrSignRequest` UR to retrieve its target `(network_id, account)`
/// so C firmware can select the matching stored account key slot.
#[no_mangle]
pub unsafe extern "C" fn dcr_inspect_tx_target(
    tx: PtrUR,
    out_network_id: *mut u8,
    out_account: *mut u32,
) -> bool {
    if tx.is_null() || out_network_id.is_null() || out_account.is_null() {
        return false;
    }
    let sign_request = extract_ptr_with_type!(tx, DcrSignRequest);
    match sign_request.cached_target() {
        Some(target) => {
            *out_network_id = target.network.airgap_id();
            *out_account = target.account;
            true
        }
        None => false,
    }
}

/// Inspect a `DcrSignMessage` UR to retrieve its target `(network_id, account)`.
#[no_mangle]
pub unsafe extern "C" fn dcr_inspect_msg_target(
    msg: PtrUR,
    out_network_id: *mut u8,
    out_account: *mut u32,
) -> bool {
    if msg.is_null() || out_network_id.is_null() || out_account.is_null() {
        return false;
    }
    let sign_msg = extract_ptr_with_type!(msg, DcrSignMessage);
    match sign_msg.cached_target() {
        Some(target) => {
            *out_network_id = target.network.airgap_id();
            *out_account = target.account;
            true
        }
        None => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn check_dcr_tx(tx: PtrUR, dpub: PtrString) -> *mut TransactionCheckResult {
    if tx.is_null() || dpub.is_null() {
        return TransactionCheckResult::from(RustCError::InvalidData(
            "missing Decred tx or account key".to_string(),
        ))
        .c_ptr();
    }
    let sign_request = extract_ptr_with_type!(tx, DcrSignRequest);
    let dpub = recover_c_char(dpub);
    match app_decred::check_sign_request(sign_request.get_data(), &dpub) {
        Ok(_) => TransactionCheckResult::new().c_ptr(),
        Err(e) => TransactionCheckResult::from(e).c_ptr(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn parse_dcr_tx(
    tx: PtrUR,
    dpub: PtrString,
) -> Ptr<TransactionParseResult<DisplayDcrTx>> {
    if tx.is_null() || dpub.is_null() {
        return TransactionParseResult::from(RustCError::InvalidData(
            "missing Decred tx or account key".to_string(),
        ))
        .c_ptr();
    }
    let sign_request = extract_ptr_with_type!(tx, DcrSignRequest);
    let dpub = recover_c_char(dpub);
    match app_decred::parse_sign_request(sign_request.get_data(), &dpub) {
        Ok(parsed) => {
            TransactionParseResult::success(DisplayDcrTx::from(&parsed).c_ptr()).c_ptr()
        }
        Err(e) => TransactionParseResult::from(e).c_ptr(),
    }
}

unsafe fn sign_dcr_tx_inner(
    tx: PtrUR,
    seed: PtrBytes,
    seed_len: u32,
    unlimited: bool,
) -> *mut UREncodeResult {
    if tx.is_null() || seed.is_null() {
        return UREncodeResult::from(RustCError::InvalidData("null tx or seed".to_string())).c_ptr();
    }
    let sign_request = extract_ptr_with_type!(tx, DcrSignRequest);
    let seed = extract_array_mut!(seed, u8, seed_len as usize);
    let result = match app_decred::sign_sign_request(sign_request.get_data(), seed) {
        Ok(signed_tx) => match DcrSignedTx::new(signed_tx).to_cbor() {
            Err(e) => UREncodeResult::from(e).c_ptr(),
            Ok(cbor) => {
                if unlimited {
                    UREncodeResult::encode_full_response(cbor, DCR_SIGNED_TX_TYPE.to_string())
                        .c_ptr()
                } else {
                    UREncodeResult::encode(
                        cbor,
                        DCR_SIGNED_TX_TYPE.to_string(),
                        FRAGMENT_MAX_LENGTH_DEFAULT,
                    )
                    .c_ptr()
                }
            }
        },
        Err(e) => UREncodeResult::from(e).c_ptr(),
    };
    seed.zeroize();
    result
}

#[no_mangle]
pub unsafe extern "C" fn sign_dcr_tx(
    tx: PtrUR,
    seed: PtrBytes,
    seed_len: u32,
) -> *mut UREncodeResult {
    sign_dcr_tx_inner(tx, seed, seed_len, false)
}

#[no_mangle]
pub unsafe extern "C" fn sign_dcr_tx_unlimited(
    tx: PtrUR,
    seed: PtrBytes,
    seed_len: u32,
) -> *mut UREncodeResult {
    sign_dcr_tx_inner(tx, seed, seed_len, true)
}

#[no_mangle]
pub unsafe extern "C" fn check_dcr_message(
    msg: PtrUR,
    dpub: PtrString,
) -> *mut TransactionCheckResult {
    if msg.is_null() || dpub.is_null() {
        return TransactionCheckResult::from(RustCError::InvalidData(
            "missing Decred message or account key".to_string(),
        ))
        .c_ptr();
    }
    let sign_msg = extract_ptr_with_type!(msg, DcrSignMessage);
    let dpub = recover_c_char(dpub);
    match app_decred::check_message_request(sign_msg.get_data(), &dpub) {
        Ok(_) => TransactionCheckResult::new().c_ptr(),
        Err(e) => TransactionCheckResult::from(e).c_ptr(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn parse_dcr_message(
    msg: PtrUR,
    dpub: PtrString,
) -> Ptr<TransactionParseResult<DisplayDcrMessage>> {
    if msg.is_null() || dpub.is_null() {
        return TransactionParseResult::from(RustCError::InvalidData(
            "missing Decred message or account key".to_string(),
        ))
        .c_ptr();
    }
    let sign_msg = extract_ptr_with_type!(msg, DcrSignMessage);
    let dpub = recover_c_char(dpub);
    match app_decred::parse_message_request(sign_msg.get_data(), &dpub) {
        Ok(parsed) => {
            TransactionParseResult::success(DisplayDcrMessage::from(&parsed).c_ptr()).c_ptr()
        }
        Err(e) => TransactionParseResult::from(e).c_ptr(),
    }
}

unsafe fn sign_dcr_message_inner(
    msg: PtrUR,
    seed: PtrBytes,
    seed_len: u32,
    unlimited: bool,
) -> *mut UREncodeResult {
    if msg.is_null() || seed.is_null() {
        return UREncodeResult::from(RustCError::InvalidData("null msg or seed".to_string()))
            .c_ptr();
    }
    let sign_msg = extract_ptr_with_type!(msg, DcrSignMessage);
    let seed = extract_array_mut!(seed, u8, seed_len as usize);
    let result = match app_decred::sign_message_request(sign_msg.get_data(), seed) {
        Ok(sig) => match DcrSignature::new(sig.to_vec()).to_cbor() {
            Err(e) => UREncodeResult::from(e).c_ptr(),
            Ok(cbor) => {
                if unlimited {
                    UREncodeResult::encode_full_response(cbor, DCR_SIGNATURE_TYPE.to_string())
                        .c_ptr()
                } else {
                    UREncodeResult::encode(
                        cbor,
                        DCR_SIGNATURE_TYPE.to_string(),
                        FRAGMENT_MAX_LENGTH_DEFAULT,
                    )
                    .c_ptr()
                }
            }
        },
        Err(e) => UREncodeResult::from(e).c_ptr(),
    };
    seed.zeroize();
    result
}

#[no_mangle]
pub unsafe extern "C" fn sign_dcr_message(
    msg: PtrUR,
    seed: PtrBytes,
    seed_len: u32,
) -> *mut UREncodeResult {
    sign_dcr_message_inner(msg, seed, seed_len, false)
}

#[no_mangle]
pub unsafe extern "C" fn sign_dcr_message_unlimited(
    msg: PtrUR,
    seed: PtrBytes,
    seed_len: u32,
) -> *mut UREncodeResult {
    sign_dcr_message_inner(msg, seed, seed_len, true)
}

make_free_method!(TransactionParseResult<DisplayDcrTx>);
make_free_method!(TransactionParseResult<DisplayDcrMessage>);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::ur::{decode_ur, parse_ur, receive, QRCodeType, ViewType};
    use app_decred::ur::{DcrAccounts, DCR_SIGN_MESSAGE_TYPE, DCR_SIGN_REQUEST_TYPE};

    #[test]
    fn dcr_sign_request_and_message_ur_decode_through_rust_c() {
        // Valid inner CBOR payloads pass both outer and inner sandbox validation.
        let payload = vec![0x84, 0x03, 0x01, 0x00, 0x00];
        let tx_cbor = DcrSignRequest::new(payload.clone()).to_cbor().unwrap();
        let tx_ur = ur_parse_lib::keystone_ur_encoder::probe_encode(
            &tx_cbor,
            FRAGMENT_MAX_LENGTH_DEFAULT,
            DCR_SIGN_REQUEST_TYPE.to_string(),
        )
        .unwrap();
        assert!(!tx_ur.is_multi_part);
        let parsed = decode_ur(tx_ur.data.clone());
        unsafe {
            assert_eq!(parsed.error_code, 0);
            assert!(matches!(parsed.t, ViewType::DcrTx));
            assert!(matches!(parsed.ur_type, QRCodeType::DcrSignRequest));
            let req = &*(parsed.data as *const DcrSignRequest);
            assert_eq!(req.get_data(), payload.as_slice());
            parsed.free();
        }

        let msg_cbor = DcrSignMessage::new(payload.clone()).to_cbor().unwrap();
        let msg_ur = ur_parse_lib::keystone_ur_encoder::probe_encode(
            &msg_cbor,
            FRAGMENT_MAX_LENGTH_DEFAULT,
            DCR_SIGN_MESSAGE_TYPE.to_string(),
        )
        .unwrap();
        let parsed_msg = decode_ur(msg_ur.data.clone());
        unsafe {
            assert_eq!(parsed_msg.error_code, 0);
            assert!(matches!(parsed_msg.t, ViewType::DcrMessage));
            assert!(matches!(parsed_msg.ur_type, QRCodeType::DcrSignMessage));
            let req = &*(parsed_msg.data as *const DcrSignMessage);
            assert_eq!(req.get_data(), payload.as_slice());
            parsed_msg.free();
        }

        // Malformed inner CBOR (truncated map 0xde 0xad...) must be rejected by
        // the inner CBOR sandbox validator even though outer `{ 1: bytes }` is valid.
        let bad_inner = vec![0xde, 0xad, 0xbe, 0xef];
        let bad_cbor = DcrSignRequest::new(bad_inner).to_cbor().unwrap();
        let bad_ur = ur_parse_lib::keystone_ur_encoder::probe_encode(
            &bad_cbor,
            FRAGMENT_MAX_LENGTH_DEFAULT,
            DCR_SIGN_REQUEST_TYPE.to_string(),
        )
        .unwrap();
        let bad_parsed = decode_ur(bad_ur.data.clone());
        assert_ne!(bad_parsed.error_code, 0);
        unsafe {
            bad_parsed.free();
        }
    }

    #[test]
    fn dcr_multipart_ur_reassembly_and_accounts_ffi_roundtrip() {
        // Multi-part fountain encode -> C FFI parse_ur + receive reassembly
        // (exercises KeystoneURDecoder, FragmentBudget, and outer+inner sandbox_parser::validate_cbor).
        let raw_bytes: Vec<u8> = (0u8..=255).cycle().take(420).collect();
        let mut big_payload = Vec::new();
        minicbor::Encoder::new(&mut big_payload)
            .array(2)
            .unwrap()
            .u32(3)
            .unwrap()
            .bytes(&raw_bytes)
            .unwrap();
        let tx_cbor = DcrSignRequest::new(big_payload.clone()).to_cbor().unwrap();
        let probed = ur_parse_lib::keystone_ur_encoder::probe_encode(
            &tx_cbor,
            80,
            DCR_SIGN_REQUEST_TYPE.to_string(),
        )
        .unwrap();
        assert!(probed.is_multi_part);
        let mut encoder = probed.encoder.expect("multi-part encoder");

        unsafe {
            let first_c = alloc::ffi::CString::new(probed.data.to_uppercase()).unwrap();
            let first_res = parse_ur(first_c.as_ptr() as PtrString);
            assert!(!first_res.is_null());
            assert_eq!((*first_res).error_code, 0);
            assert!((*first_res).is_multi_part);
            assert!(!(*first_res).decoder.is_null());

            let mut completed_ptr = core::ptr::null_mut();
            for _ in 0..32 {
                let part = encoder.next_cyclic_part().unwrap().to_uppercase();
                let part_c = alloc::ffi::CString::new(part).unwrap();
                let step = receive(part_c.as_ptr() as PtrString, (*first_res).decoder);
                assert!(!step.is_null());
                assert_eq!((*step).error_code, 0);
                if (*step).is_complete {
                    completed_ptr = step;
                    break;
                }
                (*step).free();
                drop(alloc::boxed::Box::from_raw(step));
            }
            assert!(
                !completed_ptr.is_null(),
                "multi-part UR must complete reassembly"
            );
            assert!(matches!((*completed_ptr).t, ViewType::DcrTx));
            assert!(matches!(
                (*completed_ptr).ur_type,
                QRCodeType::DcrSignRequest
            ));
            let req = &*((*completed_ptr).data as *const DcrSignRequest);
            assert_eq!(req.get_data(), big_payload.as_slice());
            (*completed_ptr).free();
            drop(alloc::boxed::Box::from_raw(completed_ptr));
            (*first_res).free();
            drop(alloc::boxed::Box::from_raw(first_res));
        }

        // End-to-end FFI derivation + get_connect_decred_accounts_ur (Mainnet + Testnet3)
        let seed = [0x42u8; 64];
        let m0 = app_decred::get_account_xpub_by_path(&seed, "M/44'/42'/0'").unwrap();
        let t0 = app_decred::get_account_xpub_by_path(&seed, "M/44'/1'/0'").unwrap();
        let mfp = [0x11u8, 0x22, 0x33, 0x44];

        // Single-account UR (fits in one QR frame)
        let single_c = alloc::ffi::CString::new(m0.as_str()).unwrap();
        unsafe {
            let single_res = get_connect_decred_accounts_ur(
                mfp.as_ptr() as PtrBytes,
                4,
                single_c.as_ptr() as PtrString,
            );
            assert!(!single_res.is_null());
            assert_eq!((*single_res).error_code, 0);
            assert!(!(*single_res).is_multi_part);
            let encoded = recover_c_char((*single_res).data);
            assert!(encoded.starts_with("UR:DCR-ACCOUNTS/"));
            let (kind, raw_cbor) = ur::decode(&encoded.to_ascii_lowercase()).unwrap();
            assert_eq!(kind, ur::ur::Kind::SinglePart);
            let decoded = DcrAccounts::try_from(raw_cbor).unwrap();
            assert_eq!(decoded.master_fingerprint, mfp);
            assert_eq!(decoded.accounts.len(), 1);
            assert_eq!(decoded.accounts[0].xpub, m0);
            (*single_res).free();
            drop(alloc::boxed::Box::from_raw(single_res));
        }

        // Multi-account UR (Mainnet + Testnet3 -> animated multi-part fountain QR)
        let csv = alloc::format!("{m0},{t0}");
        let csv_c = alloc::ffi::CString::new(csv).unwrap();
        unsafe {
            let ur_res = get_connect_decred_accounts_ur(
                mfp.as_ptr() as PtrBytes,
                4,
                csv_c.as_ptr() as PtrString,
            );
            assert!(!ur_res.is_null());
            assert_eq!((*ur_res).error_code, 0);
            assert!((*ur_res).is_multi_part);
            let mut dec = ur::Decoder::default();
            dec.receive(&recover_c_char((*ur_res).data).to_ascii_lowercase())
                .unwrap();
            for _ in 0..16 {
                if dec.complete() {
                    break;
                }
                let next = crate::common::ur::get_next_part((*ur_res).encoder);
                assert!(!next.is_null());
                assert_eq!((*next).error_code, 0);
                let part = recover_c_char((*next).data);
                dec.receive(&part.to_ascii_lowercase()).unwrap();
                (*next).free();
                drop(alloc::boxed::Box::from_raw(next));
            }
            assert!(dec.complete(), "multi-part UR:DCR-ACCOUNTS must reassemble");
            let raw_cbor = dec.message().unwrap().unwrap();
            let decoded = DcrAccounts::try_from(raw_cbor).unwrap();
            assert_eq!(decoded.master_fingerprint, mfp);
            assert_eq!(decoded.accounts.len(), 2);
            assert_eq!(decoded.accounts[0].xpub, m0);
            assert_eq!(decoded.accounts[1].xpub, t0);
            (*ur_res).free();
            drop(alloc::boxed::Box::from_raw(ur_res));
        }
    }
}
