# Decred (DCR) Air-Gap & USB Protocol Specification

Keystone 3 Pro supports Decred across both Multi-Coins and Cypherpunk firmware builds, over both air-gapped BC-UR QR codes and USB EAPDU.

## Key Derivation & Accounts

Decred uses SLIP-0044 coin type `42` on Mainnet and `1` on Testnet3:

- Mainnet accounts `0..4`: `m/44'/42'/0'` .. `m/44'/42'/4'` (encoded as `dpub...`, addresses `Ds...`)
- Testnet3 accounts `0..4`: `m/44'/1'/0'` .. `m/44'/1'/4'` (encoded as `tpub...`, addresses `Ts...`)

All Decred account extended keys are derived with `dcrd`'s hardened derivation semantics (stripping leading zero bytes from derived child keys before subsequent hardened steps), matching `dcrd`, `dcrwallet`, Decrediton, and `dcr-koban`.

## BC-UR Registry Types

All Decred UR types use standard BC-UR Bytewords + CRC32 framing and pass Keystone's MPU sandbox CBOR validation.

| UR Type | CBOR Tag | Direction | Purpose |
| --- | --- | --- | --- |
| `dcr-accounts` | `8705` | Keystone -> Host | Multi-account pairing payload (master fingerprint, Mainnet/Testnet3 `dpub`/`tpub` keys, paths, device label) |
| `dcr-sign-request` | `8701` | Host -> Keystone | Unsigned transaction sign request (v3 + optional network slot 8) |
| `dcr-signed-tx` | `8702` | Keystone -> Host | Signed raw Decred transaction bytes |
| `dcr-sign-message` | `8703` | Host -> Keystone | Decred message sign request (v1) |
| `dcr-signature` | `8704` | Keystone -> Host | 65-byte compact recoverable BLAKE-256 ECDSA signature |

Additionally, the **Decred (dpub)** Connect Wallet option exports the plain-text Mainnet Account 0 `dpub...` QR for generic watch-only companions.

### `ur:dcr-accounts` (Tag `8705`)

CBOR map:
- `1`: `bytes` (4 bytes) — master fingerprint
- `2`: `array` of account maps:
  - `1`: `text` — `dpub...` or `tpub...`
  - `2`: `text` — derivation path (`m/44'/42'/0'`, `m/44'/1'/0'`, etc.)
  - `3`: `uint` — network ID (`0` = Mainnet, `1` = Testnet3)
  - `4`: `uint` — account index (`0..4`)
- `3` (optional): `text` — device label (`"Keystone 3 Pro"`)

### `ur:dcr-sign-request` (Tag `8701`) and `ur:dcr-signed-tx` (Tag `8702`)

CBOR map `{ 1: bytes }` carrying the `dcr-rs` air-gap `SignRequest` (format version `3`) or raw signed transaction bytes:

- Backward-compatible with `dcr-rs` air-gap v3 Mainnet requests (`network` slot 8 omitted defaults to Mainnet).
- Optional slot `8`: `network` (`0` = Mainnet, `1` = Testnet3).
- Trustless on-device verification:
  - Re-hashes every input's `prev_tx_prefix` (BLAKE-256) against `tx_in.prev_tx_hash` to establish authentic input amounts and scripts (`tree == 0` regular P2PKH and `tree == 1` mature `OP_SSTXCHANGE`/`OP_SSGEN`/`OP_SSRTX` P2PKH; `OP_SSTX` inputs are rejected).
  - Verifies change output ownership against the device's own account key (`change_derivation`).
  - Recognizes and summarizes Decred ticket purchases (`SStx`: ticket price, voting address, commitment breakdown, proven stake change).
  - Surfaces regular zero-value `OP_RETURN` payloads, `lock_time`, `expiry`, and non-final `sequence` warnings.

### `ur:dcr-sign-message` (Tag `8703`) and `ur:dcr-signature` (Tag `8704`)

- `ur:dcr-sign-message`: `{ 1: bytes }` carrying `dcr-rs` `MessageSignRequest` (format version `1`: `version`, `network`, `account`, `account_fp`, `branch`, `address_index`, `message`).
- `ur:dcr-signature`: `{ 1: bytes }` carrying the 65-byte compact recoverable BLAKE-256 ECDSA signature (`header = 31 + recid`, `r[32]`, `s[32]`), compatible with `dcrd`, `dcrwallet`, and `dcr-koban`.

## USB EAPDU Integration

Keystone 3 Pro exposes USB VID `0x1209`, PID `0x3001` with a vendor-class (`0xFF`) EAPDU interface (`64`-byte packets):

- `CMD_GET_DEVICE_INFO` (`5`): returns firmware version and device metadata.
- `CMD_CHECK_LOCK_STATUS` (`3`): returns device lock state.
- `CMD_GET_DEVICE_USB_PUBKEY` (`6`):
  - Request payload: `coin_type(4B BE) || depth(1B=3) || 44'(4B BE) || coin_type'(4B BE) || account'(4B BE)` where `coin_type` is `42` (Mainnet) or `1` (Testnet3) and `account` is `0..4`.
  - Response JSON: `{"pubkey": "dpub...", "derivationPath": "44'/42'/0'", "coinType": 42, "network": "mainnet", "account": 0, "masterFingerprint": "a1b2c3d4"}`.
- `CMD_RESOLVE_UR` (`2`): accepts complete single-frame `UR:DCR-SIGN-REQUEST/...` or `UR:DCR-SIGN-MESSAGE/...` strings, opens the on-device review and approval flow, and returns `{"payload": "UR:DCR-SIGNED-TX/..."}` or `{"payload": "UR:DCR-SIGNATURE/..."}` after user confirmation.
