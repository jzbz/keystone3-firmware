# Decred (DCR) Air-Gap & USB Protocol Specification

Keystone 3 Pro supports Decred across both Multi-Coins and Cypherpunk firmware builds, over both air-gapped BC-UR QR codes and USB EAPDU.

## Key Derivation & Accounts

Decred uses SLIP-0044 coin type `42` on Mainnet and `1` on Testnet3:

- Mainnet accounts `0..4`: `m/44'/42'/0'` .. `m/44'/42'/4'` (encoded as `dpub...`, addresses `Ds...`)
- Testnet3 accounts `0..4`: `m/44'/1'/0'` .. `m/44'/1'/4'` (encoded as `tpub...`, addresses `Ts...`)

All Decred account extended keys are derived with `dcrd`'s hardened derivation semantics (stripping leading zero bytes from derived child keys before subsequent hardened steps), matching `dcrd`, `dcrwallet`, Decrediton, and `dcr-koban`.

## BC-UR Registry Types

All Decred UR types use standard BC-UR Bytewords + CRC32 framing with top-level definite CBOR maps (no CBOR tags). Incoming `dcr-sign-request` and `dcr-sign-message` payloads validate both the outer `{ 1: bytes }` CBOR map and the unwrapped inner `dcr-rs` CBOR bytes through Keystone's MPU sandbox CBOR validator.

| UR Type | Direction | Payload Framing | Purpose |
| --- | --- | --- | --- |
| `dcr-accounts` | Keystone -> Host | Definite CBOR map | Multi-account pairing payload (master fingerprint, Mainnet/Testnet3 `dpub`/`tpub` keys, paths, account fingerprints, device label) |
| `dcr-sign-request` | Host -> Keystone | `{ 1: bytes }` | Unsigned transaction sign request (`dcr-rs` v3 + optional network slot 8) |
| `dcr-signed-tx` | Keystone -> Host | `{ 1: bytes }` | Signed raw Decred transaction bytes |
| `dcr-sign-message` | Host -> Keystone | `{ 1: bytes }` | Decred message sign request (`dcr-rs` v1) |
| `dcr-signature` | Keystone -> Host | `{ 1: bytes }` | 65-byte compact recoverable BLAKE-256 ECDSA signature |

Additionally, the **Decred (dpub)** Connect Wallet option exports the plain-text Mainnet Account 0 `dpub...` QR for generic watch-only companions.

### On-Device Review Limits

To guarantee every input, output, commitment, and memo is individually inspectable on-screen within MCU SRAM and LVGL coordinate bounds, firmware enforces:
- Maximum inner CBOR package size: `16 KiB` (`16,384` bytes; outer UR fragment budget `16,448` bytes)
- Maximum inputs: `32`
- Maximum outputs: `32`
- Maximum `OP_RETURN` memos: `4`
- Maximum sign-message body length: `2,048` bytes

### `ur:dcr-accounts`

Definite CBOR map:
- `1`: `bytes` (4 bytes) — master fingerprint
- `2`: `array` (1..64) of definite account maps:
  - `1`: `text` — `dpub...` or `tpub...`
  - `2`: `text` — canonical derivation path (`m/44'/42'/0'`, `m/44'/1'/0'`, etc.)
  - `3`: `uint` — network ID (`0` = Mainnet, `1` = Testnet3)
  - `4`: `uint` — account index (`0..4`)
  - `5` (optional on decode, always emitted by firmware): `bytes` (4 bytes) — account key fingerprint
- `3` (optional): `text` — device label (`"Keystone 3 Pro"`)

### `ur:dcr-sign-request` and `ur:dcr-signed-tx`

Definite CBOR map `{ 1: bytes }` carrying the `dcr-rs` air-gap `SignRequest` (format version `3`) or raw signed transaction bytes:

- Backward-compatible with `dcr-rs` air-gap v3 Mainnet requests (`network` slot 8 omitted defaults to Mainnet).
- Optional slot `8`: `network` (`0` = Mainnet, `1` = Testnet3).
- Trustless on-device verification:
  - Re-hashes every input's `prev_tx_prefix` (BLAKE-256) against `tx_in.prev_tx_hash` to establish authentic input amounts and scripts (`tree == 0` regular P2PKH and `tree == 1` mature `OP_SSTXCHANGE`/`OP_SSGEN`/`OP_SSRTX` P2PKH; `OP_SSTX` inputs are rejected).
  - Verifies change output ownership against the device's own account key (`change_derivation`).
  - Recognizes and summarizes Decred ticket purchases (`SStx`): ticket price, voting address, canonical 32-byte reward commitments (`commit.amount == input - change > 0`), decoded vote and revocation `fee_limits` (highlighted in orange when non-zero), proven stake change, and an explicit warning when external `OP_SSTXCHANGE` outputs leave the wallet.
  - Surfaces regular zero-value `OP_RETURN` payloads (distinguishing printable ASCII text vs hex), `lock_time`, `expiry`, and non-final `sequence` warnings.

### `ur:dcr-sign-message` and `ur:dcr-signature`

- `ur:dcr-sign-message`: definite CBOR map `{ 1: bytes }` carrying `dcr-rs` `MessageSignRequest` (CBOR array `[format_version=1, network, account, branch, index, message, ?account_fp]`). Non-ASCII, control, or carriage-return bytes render as hex (`Message (Hex)`).
- `ur:dcr-signature`: definite CBOR map `{ 1: bytes }` carrying the 65-byte compact recoverable BLAKE-256 ECDSA signature (`header = 31 + recid`, `r[32]`, `s[32]`), compatible with `dcrd`, `dcrwallet`, and `dcr-koban`.

## USB EAPDU Integration

Keystone 3 Pro exposes USB VID `0x1209`, PID `0x3001` with a vendor-class (`0xFF`) EAPDU interface (`64`-byte packets):

- `CMD_GET_DEVICE_INFO` (`5`): returns firmware version and device metadata.
- `CMD_CHECK_LOCK_STATUS` (`3`): returns device lock state.
- `CMD_GET_DEVICE_USB_PUBKEY` (`6`):
  - Refuses Decred requests with `PRS_PARSING_DISALLOWED` while the device is locked or in initial setup.
  - Request payload: `coin_type(4B BE) || depth(1B=3) || 44'(4B BE) || coin_type'(4B BE) || account'(4B BE)` where `coin_type` is `42` (Mainnet) or `1` (Testnet3) and `account` is `0..4`.
  - Response JSON: `{"pubkey": "dpub...", "derivationPath": "44'/42'/0'", "coinType": 42, "network": "mainnet", "account": 0, "masterFingerprint": "a1b2c3d4"}`.
- `CMD_RESOLVE_UR` (`2`): rejects reserved request ID `0xFFFF`, accepts complete single-frame `UR:DCR-SIGN-REQUEST/...` or `UR:DCR-SIGN-MESSAGE/...` strings, opens the on-device review and approval flow, and returns `{"payload": "UR:DCR-SIGNED-TX/..."}` or `{"payload": "UR:DCR-SIGNATURE/..."}` after user confirmation.
