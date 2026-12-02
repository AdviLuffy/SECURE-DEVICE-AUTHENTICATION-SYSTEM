# Authentication Protocol AUTH_V2

This is the device-authentication protocol of the prototype secure device
authentication system for a Zynq-7000 ZedBoard. It is written so that bare-metal C
firmware on the ARM Cortex-A9 (Ed25519, e.g. Monocypher) can reproduce the signed
message **byte for byte** with `snprintf`.

Status: the server and the server-side simulator implement AUTH_V2. The ZedBoard
firmware is **in progress**; keys are currently held in software. Sensor readings
are accepted only with a valid session token; they are **not yet signed** (planned
as a separate protocol item).

## 1. Flow

1. `POST /api/authentication/challenge` with `{"device_id": "<id>"}`
   → server returns a `nonce`: 32 random bytes as **64 lowercase hex** characters.
   The nonce is bound to that device, valid for **60 s**, and single-use.
2. The device builds the **canonical message** (section 2), signs it with Ed25519,
   and sends `POST /api/authentication/verify` with the evidence object (section 3).
3. The server checks, in this order:
   1. device is registered and not revoked (`ERR_UNKNOWN_DEVICE`, `ERR_DEVICE_REVOKED`)
   2. nonce exists, belongs to this device, is unused and unexpired; it is consumed
      atomically (`ERR_CHALLENGE_NOT_FOUND`, `ERR_CHALLENGE_DEVICE_MISMATCH`,
      `ERR_NONCE_REPLAYED`, `ERR_CHALLENGE_EXPIRED`)
   3. Ed25519 signature over the canonical message with the registered public key
      (`ERR_INVALID_SIGNATURE`)
   4. evidence timestamp within **±30 s** of server time, both ends inclusive
      (`ERR_TIMESTAMP_OUT_OF_RANGE`)
   5. `firmware_measurement` equals the device's approved SHA-384 value
      (`ERR_FIRMWARE_MISMATCH`)
4. On success the server returns a session token, valid for **300 s**.

Because the nonce is consumed in step 2, any rejection after it (bad signature,
timestamp, firmware) means the device must request a new challenge.

Malformed evidence (wrong version, wrong algorithm, wrong length, uppercase hex,
non-integer timestamp, missing field) is rejected with **HTTP 422** before any
database lookup and is not written to the audit log. AUTH_V1 / SHA-256 evidence is
rejected this way.

## 2. Canonical signed message (exact bytes)

The device signs, and the server verifies, exactly this ASCII byte sequence:

```
{"device_id":"<device_id>","firmware_measurement":"<firmware_measurement>","measurement_alg":"SHA-384","nonce":"<nonce>","protocol_version":"AUTH_V2","timestamp":<timestamp>}
```

| # | Key (in this order) | Value in the message | Constraint |
|---|---|---|---|
| 1 | `device_id` | JSON string | 3–64 chars of `[A-Za-z0-9_-]` |
| 2 | `firmware_measurement` | JSON string | SHA-384, exactly **96 lowercase hex** chars |
| 3 | `measurement_alg` | JSON string | literally `SHA-384` |
| 4 | `nonce` | JSON string | exactly the 64 lowercase hex chars the server issued |
| 5 | `protocol_version` | JSON string | literally `AUTH_V2` |
| 6 | `timestamp` | bare JSON integer | Unix time in seconds, decimal, no sign for positive values, no leading zeros, no fraction |

Rules:

- Keys appear in the order above (this is also sorted ASCII order). No other keys.
- No whitespace anywhere: no spaces, tabs or newlines; no trailing newline; no NUL.
- Separators are exactly `:` and `,`. Strings use `"` only.
- Every character is plain ASCII. Because of the constraints above, no JSON escaping
  can ever be needed.
- The signature is **not** part of the message.
- Length: `283 + len(device_id) + len(decimal timestamp)` bytes
  (308 bytes for a 15-character device id and a 10-digit timestamp).

### C reference

```c
/* All hex strings must already be lowercase and NUL-terminated. */
char msg[320];
int n = snprintf(msg, sizeof msg,
    "{\"device_id\":\"%s\",\"firmware_measurement\":\"%s\","
    "\"measurement_alg\":\"SHA-384\",\"nonce\":\"%s\","
    "\"protocol_version\":\"AUTH_V2\",\"timestamp\":%lld}",
    device_id, firmware_hex96, nonce_hex64, (long long)unix_seconds);
/* sign exactly n bytes of msg (not including the terminating NUL) */
```

Hex encoding of binary values (SHA-384 digest, signature) must use lowercase,
e.g. `snprintf(out + 2*i, 3, "%02x", bytes[i])`.

**Ed25519 variant:** the signature must be standard Ed25519 (RFC 8032, SHA-512).
In Monocypher this is the optional `crypto_ed25519_*` API (from `monocypher-ed25519`),
**not** the default `crypto_eddsa_*` functions, which use BLAKE2b and will not verify
here. (Check the exact function names against the Monocypher version you vendor; the
test vector below is the authority.)

## 3. Evidence request (`POST /api/authentication/verify`)

The HTTP body is a JSON object with these fields (key order and whitespace in the
HTTP body do not matter; the server rebuilds the canonical message from the values):

```json
{
  "device_id": "SIM-DEV-ZED-001",
  "nonce": "<64 lowercase hex>",
  "firmware_measurement": "<96 lowercase hex>",
  "measurement_alg": "SHA-384",
  "protocol_version": "AUTH_V2",
  "timestamp": 1767225600,
  "signature": "<128 lowercase hex: 64-byte Ed25519 signature>"
}
```

All hex values, including `signature`, must be lowercase. `timestamp` must be a JSON
integer (not a string, float or boolean).

## 4. Test vector

Use this to check a C implementation. All values are public demo values: the seed is
the simulator's documented demo key and **must never be used on a real device**.

- `firmware_measurement` is `SHA-384(firmware_input)` over the ASCII string below.
- `nonce` is the bytes `00 01 02 … 1f` in hex.
- `timestamp` 1767225600 is 2026-01-01T00:00:00Z.
- `public_key_hex` is the Ed25519 public key derived from the 32-byte seed.
- `message` is the exact signed byte sequence (shown as ASCII, no trailing newline).

```testvector
device_id: SIM-DEV-ZED-001
seed_hex: 3031323334353637383961626364656630313233343536373839616263646566
public_key_hex: 23bc54912c1e6e92c4a86825c867e27ffdc555bffbd4244f17a26abfffee965d
firmware_input: ZEDBOARD-XC7Z020-BOOTROM-FW-V1.0.0-APPROVED
firmware_measurement: c49735ac0c8f300574d21db0c115147cef40e67fcb67a757feeea5d0dee10eb12f1cfba54910d18817bf051283c36f68
nonce: 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
timestamp: 1767225600
message_len: 308
message_sha256: ef3a5f657d4717ba97f67b01a6314eea34a4d790066c788e0c47347615e4b8a4
message: {"device_id":"SIM-DEV-ZED-001","firmware_measurement":"c49735ac0c8f300574d21db0c115147cef40e67fcb67a757feeea5d0dee10eb12f1cfba54910d18817bf051283c36f68","measurement_alg":"SHA-384","nonce":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","protocol_version":"AUTH_V2","timestamp":1767225600}
signature: 0470befad5b10f89f293fe6bbd05236f80af3bc99d3fc5c9bee58ebe956b2abd062755a9a8fd6ccfb60ae4413782f24e5e143a84ac7b05769d330911094e690e
```

Ed25519 signatures are deterministic, so a correct implementation produces exactly
this signature from this seed and message. `backend/tests/test_protocol_v2.py` checks
this block against the server code on every test run.

## 5. Changes from AUTH_V1

| | AUTH_V1 (removed) | AUTH_V2 |
|---|---|---|
| `protocol_version` | `"1.0"` | `"AUTH_V2"` |
| measurement | SHA-256, 64 hex, either case | SHA-384, 96 lowercase hex, plus `measurement_alg` |
| signature hex | either case | lowercase only |
| timestamp | any integer, not checked | JSON integer within ±30 s of server time |
| signed bytes | `json.dumps(sort_keys)` | the explicit template in section 2 (byte-identical for valid input) |

Existing registry records: the demo device `SIM-DEV-ZED-001` is migrated once at
backend startup (only if its stored hash is still the old demo SHA-256 value). Any
other device registered with a SHA-256 hash is left unchanged, shown as
"SHA-256 (legacy)", and cannot log in until an admin re-registers it with a SHA-384
value.
