# Device Protocols: AUTH_V2 (authentication) and SENSOR_V2 (telemetry)

These are the device protocols of the prototype secure device authentication system
for a Zynq-7000 ZedBoard. They are written so that bare-metal C firmware on the ARM
Cortex-A9 (Ed25519, e.g. Monocypher) can reproduce every signed message **byte for
byte** with `snprintf`.

Status: the server and the server-side simulator implement AUTH_V2 (sections 1–5)
and SENSOR_V2 (section 6). Verified on a real ZedBoard (Phase 2C): the board firmware
implements AUTH_V2, SENSOR_V2 and the UART_V1 link (section 7), with the firmware
measurement computed by a Caliptra-derived SHA-384 accelerator in the FPGA fabric. Keys
are currently held in software (a compiled-in demo key).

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
4. On success the server returns a `session_token` (secret bearer token, valid for
   **300 s**) and a `session_id` (public: 16 random bytes as **32 lowercase hex**,
   not derived from the token). Readings are bound to the `session_id` (section 6);
   the token is only ever sent in the `X-Device-Session-Token` header.

Because the nonce is consumed in step 2, any rejection after it (bad signature,
timestamp, firmware) means the device must request a new challenge.

**Firmware mismatch revokes the device's sessions.** `ERR_FIRMWARE_MISMATCH` (step 5)
can only be reached after the signature was verified with the registered key (step 3),
so the device itself reported a non-approved firmware. The server then immediately
revokes **all** active sessions of that device and logs a CRITICAL
`SESSIONS_REVOKED_FIRMWARE_MISMATCH` security event (reason `ERR_FIRMWARE_MISMATCH`,
details `{"sessions_revoked": N}`; logged even when N is 0). Readings sent with a revoked
session are rejected with `ERR_SESSION_REVOKED` (section 6). The device is not removed
from the registry: it can log in again once it reports the approved measurement.
Rejections before the signature is trusted (`ERR_UNKNOWN_DEVICE`, any nonce error,
`ERR_INVALID_SIGNATURE`) and `ERR_TIMESTAMP_OUT_OF_RANGE` never revoke sessions, so
an impostor cannot log the genuine device out. This changes no message format.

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

## 6. Telemetry SENSOR_V2 (signed temperature readings)

After AUTH_V2 succeeds, the device sends each temperature reading with
`POST /api/sensor/readings`:

- header `X-Device-Session-Token: <session_token>` (the token is never signed or logged)
- body: the reading fields below plus an Ed25519 `signature` over the canonical message

### 6.1 Canonical signed message (exact bytes)

```
{"device_id":"<device_id>","protocol_version":"SENSOR_V2","seq":<seq>,"session_id":"<session_id>","temperature_centi_c":<temperature_centi_c>,"timestamp":<timestamp>}
```

| # | Key (in this order) | Value in the message | Constraint |
|---|---|---|---|
| 1 | `device_id` | JSON string | 3–64 chars of `[A-Za-z0-9_-]`; must be the device the session belongs to |
| 2 | `protocol_version` | JSON string | literally `SENSOR_V2` |
| 3 | `seq` | bare JSON integer | 1 … 4294967295 (unsigned 32-bit); strictly increasing per session, gaps allowed |
| 4 | `session_id` | JSON string | the 32 lowercase hex chars returned by `/api/authentication/verify` |
| 5 | `temperature_centi_c` | bare JSON integer | hundredths of a degree Celsius, −5000 … 15000 (−50.00 … 150.00 °C); e.g. `2508` = 25.08 °C, `-512` = −5.12 °C |
| 6 | `timestamp` | bare JSON integer | Unix time in seconds; within ±30 s of server time |

Same rules as section 2: sorted keys, no whitespace, ASCII only, no floats anywhere,
negative numbers written with a leading `-` and no `+` for positive ones.
Length: `138 + len(device_id) + digits(seq) + chars(temperature_centi_c) + digits(timestamp)`
bytes, where `chars` includes a minus sign.

```c
char msg[256];
int n = snprintf(msg, sizeof msg,
    "{\"device_id\":\"%s\",\"protocol_version\":\"SENSOR_V2\","
    "\"seq\":%lu,\"session_id\":\"%s\","
    "\"temperature_centi_c\":%ld,\"timestamp\":%lld}",
    device_id, (unsigned long)seq, session_id_hex32,
    (long)temp_centi_c, (long long)unix_seconds);
/* sign exactly n bytes with the same Ed25519 key used for AUTH_V2 */
```

Request body (key order and whitespace in the HTTP body do not matter):

```json
{
  "device_id": "SIM-DEV-ZED-001",
  "protocol_version": "SENSOR_V2",
  "session_id": "<32 lowercase hex>",
  "seq": 1,
  "timestamp": 1767225630,
  "temperature_centi_c": 2508,
  "signature": "<128 lowercase hex>"
}
```

### 6.2 Server checks (in this order)

| Check | Reason code | HTTP |
|---|---|---|
| request body well-formed (types, ranges, lowercase hex, `SENSOR_V2`) | — (validation) | 422 |
| session token present | (header missing) | 401 |
| token is a live session | `ERR_SESSION_NOT_FOUND` / `ERR_SESSION_EXPIRED` / `ERR_SESSION_REVOKED` | 401 |
| `device_id` is the session's device | `ERR_DEVICE_SESSION_MISMATCH` | 403 |
| signed `session_id` is this session's id | `ERR_SESSION_BINDING_MISMATCH` | 403 |
| Ed25519 signature over the canonical message | `ERR_INVALID_TELEMETRY_SIGNATURE` | 401 |
| `timestamp` within ±30 s | `ERR_TIMESTAMP_OUT_OF_RANGE` | 401 |
| `seq` equals a seq already accepted in this session | `ERR_SEQUENCE_REPLAYED` | 409 |
| `seq` lower than the last accepted seq (never used) | `ERR_SEQUENCE_OUT_OF_ORDER` | 409 |

The server stores the last accepted `seq` per session and advances it atomically
(two concurrent copies of one reading cannot both be accepted). A rejected reading
does not advance `seq`. Every rejection is written to the audit log with the
`session_id` and the token's display prefix only. A new session (new login)
starts again at `seq` 1.

### 6.3 Telemetry test vectors

Both use the demo seed and public key from section 4 (demo values only) and a fixed
`session_id`. Vector B checks negative-temperature formatting.

```testvector-telemetry-a
device_id: SIM-DEV-ZED-001
seed_hex: 3031323334353637383961626364656630313233343536373839616263646566
public_key_hex: 23bc54912c1e6e92c4a86825c867e27ffdc555bffbd4244f17a26abfffee965d
session_id: 00112233445566778899aabbccddeeff
seq: 1
timestamp: 1767225630
temperature_centi_c: 2508
message_len: 168
message_sha256: 1bf07f37a50c389ed6cdca716e8c5458cf4b838bbcb0ca8729a045db46620fba
message: {"device_id":"SIM-DEV-ZED-001","protocol_version":"SENSOR_V2","seq":1,"session_id":"00112233445566778899aabbccddeeff","temperature_centi_c":2508,"timestamp":1767225630}
signature: 1231e45f08f2233a13039acb6b24078f15df05f95eb284b95fcf284f3f0b74bf00bd7d04689831581bb4aaf9699610e8302afc9409eda2c36ccffd93ef7bae03
```

```testvector-telemetry-b
device_id: SIM-DEV-ZED-001
seed_hex: 3031323334353637383961626364656630313233343536373839616263646566
public_key_hex: 23bc54912c1e6e92c4a86825c867e27ffdc555bffbd4244f17a26abfffee965d
session_id: 00112233445566778899aabbccddeeff
seq: 2
timestamp: 1767225631
temperature_centi_c: -512
message_len: 168
message_sha256: 9181d7a67fadd740c42f024cd22d2139661a518a4190b6036e5b6f3ba06a085a
message: {"device_id":"SIM-DEV-ZED-001","protocol_version":"SENSOR_V2","seq":2,"session_id":"00112233445566778899aabbccddeeff","temperature_centi_c":-512,"timestamp":1767225631}
signature: 9ae48dd20f23e1dc163c09323b2f57b4170741f99b7695aa2ea8be8b4f236af13e9247f870fd0a692bb783174a319dac6081cf8054416cc8b6fcb1a89e154f01
```

`backend/tests/test_telemetry_v2.py` checks both blocks against the server code.

### 6.4 Changes from the previous (unsigned) reading format

| | Before (removed) | SENSOR_V2 |
|---|---|---|
| authorization | session token only | session token **and** Ed25519 signature bound to `session_id` |
| temperature | float `temperature_celsius` | integer `temperature_centi_c` |
| replay protection | none (identical body accepted twice) | per-session `seq`, stored server-side |
| timestamp | optional float, not checked (stored as sent) | integer, ±30 s, signed |

Database: startup adds columns only (`device_sessions.session_id`, `device_sessions.last_seq`,
`sensor_readings.temperature_centi_c`, `sensor_readings.seq`, `sensor_readings.session_id`).
Existing rows are kept unchanged; readings stored before SENSOR_V2 show no `seq`.

## 7. Device ↔ gateway serial link UART_V1

The ZedBoard has no network stack in this design. The Cortex-A9 firmware talks to a
Python gateway on a PC over the PS UART; the gateway forwards to this server over
HTTP. **The gateway never signs anything and never sees the device key.** It also
keeps the session **token** to itself: the token never crosses the UART. The device
only needs the public `session_id`.

### 7.1 Physical layer and framing

- PS UART (ZedBoard USB-UART), **115200 baud, 8 data bits, no parity, 1 stop bit**, no flow control.
- **One JSON object per line**, terminated by `\n` (0x0A). The gateway also accepts and
  strips a `\r` before the `\n`.
- **Maximum line length: 640 bytes including the `\n`.** (The longest legal line is
  EVIDENCE: 470 bytes with a 15-character `device_id`, 519 with the maximum 64.) A device
  can use a fixed `char line[640]` buffer.
- Characters: printable ASCII 0x20–0x7E only. No JSON escapes are ever needed.
- Lines starting with `#` are **debug output**: the gateway logs them and otherwise
  ignores them. Empty lines are ignored.
- Every message has a `"type"` field first. Lines the device sends should have no
  whitespace and the key order shown below (so they can be built with `snprintf`);
  the gateway parses them as ordinary JSON, so order and whitespace are not strictly
  required.
- Lines the gateway sends always have exactly the fields and key order shown below,
  no whitespace, and string values without escapes, so the device can parse them with
  `strstr` for `"type":"…"`, fixed-length copies (`"nonce":"` → 64 chars,
  `"session_id":"` → 32 chars) and `strtoul`/`strtoll` for numbers.

### 7.2 Messages

Device → gateway:

| type | Fields (in this order) | Sent when |
|---|---|---|
| `HELLO` | `device_id`, `proto` = `"UART_V1"` | after boot, and whenever a re-login is needed |
| `EVIDENCE` | `device_id`, `nonce`, `firmware_measurement`, `measurement_alg`, `protocol_version`, `timestamp`, `signature` (exactly the AUTH_V2 fields, section 3) | after CHALLENGE, within the nonce's 60 s |
| `READING` | `device_id`, `protocol_version`, `session_id`, `seq`, `timestamp`, `temperature_centi_c`, `signature` (exactly the SENSOR_V2 fields, section 6) | after SESSION, one per reading |

Gateway → device:

| type | Fields (in this order) | Reply to |
|---|---|---|
| `CHALLENGE` | `nonce` (64 hex), `ttl` (seconds), `time` (server Unix time, integer) | HELLO |
| `SESSION` | `session_id` (32 hex), `expires_in` (seconds) | EVIDENCE that the server accepted |
| `ACK` | `seq` | READING that the server accepted |
| `ERROR` | `for` (`HELLO`/`EVIDENCE`/`READING`/`LINE`), `code`, `seq` (the READING's seq, else 0) | any request that failed |

The `type` field is **not** part of any signed message. For EVIDENCE and READING the
gateway removes `type`, forwards the remaining fields unchanged as the HTTP JSON body,
and adds the session token header itself for READING.

The `time` in CHALLENGE comes from the server (the challenge's `created_at`). The
device sets its clock offset from it, so its signed timestamps stay within ±30 s even
without an RTC or network time. A wrong `time` cannot make the server accept anything:
the server checks every timestamp against its own clock.

### 7.3 Rules

- **Strictly one request in flight.** The device sends one line and waits for exactly
  one reply line (ignoring `#` lines) before sending the next request.
- **Device reply timeout: 8 s.** No reply → assume the link or gateway was lost and
  start again with HELLO.
- **Gateway line timeout: 2 s.** A line whose `\n` has not arrived 2 s after its first
  byte is discarded and answered with `ERROR` `for:"LINE"` `code:"GW_LINE_TIMEOUT"`.
- **Gateway HTTP timeout: 5 s** per server request (→ `GW_BACKEND_TIMEOUT`); server not
  reachable → `GW_BACKEND_UNREACHABLE`.
- **Login:** HELLO → CHALLENGE → EVIDENCE → SESSION. On SESSION the device stores
  `session_id` and resets its `seq` counter, so the next READING uses **seq = 1**.
- **Re-login** (new HELLO; seq restarts at 1; the device keeps the new `session_id` from
  the new SESSION) when any of these happens:
  - device reboot or reset (all RAM state is gone anyway);
  - reply timeout (8 s);
  - a READING answered with `ERR_SESSION_EXPIRED`, `ERR_SESSION_NOT_FOUND`,
    `ERR_SESSION_REVOKED`, `ERR_SESSION_BINDING_MISMATCH`, `ERR_MISSING_SESSION_TOKEN`,
    `ERR_SEQUENCE_REPLAYED` or `ERR_SEQUENCE_OUT_OF_ORDER` (the last two mean the device's
    seq counter is out of step);
  - proactively when the session is close to expiry (recommended: 240 s after SESSION;
    `expires_in` is 300 s);
  - any ERROR for HELLO or EVIDENCE (wait 5 s first).
- **Gateway on HELLO:** forgets any token it held for this serial port, then requests a
  new challenge. After a serial reconnect (port lost and reopened) or a gateway restart
  it also holds no token, so the device's next READING is forwarded **without** a token:
  the server rejects and logs it, the device gets `ERR_MISSING_SESSION_TOKEN` and logs in
  again. A READING sent before any login is handled the same way.
- **Gateway on READING:** forwards it exactly once and never retries on its own;
  `ERR_SEQUENCE_REPLAYED` / `ERR_SEQUENCE_OUT_OF_ORDER` come only from the server.
- **Error codes** in `ERROR.code` are either the server's reason code (`ERR_…`, sections
  1 and 6.2) or a gateway code:

  | Gateway code | Meaning |
  |---|---|
  | `GW_BAD_JSON` | line is not a single JSON object |
  | `GW_LINE_TOO_LONG` | more than 640 bytes before `\n` (the rest of the line is discarded) |
  | `GW_LINE_TIMEOUT` | no `\n` within 2 s of the line's first byte |
  | `GW_UNKNOWN_TYPE` | `type` missing or not HELLO / EVIDENCE / READING |
  | `GW_MALFORMED` | the server answered 422 (missing fields, wrong types, uppercase hex, …) |
  | `GW_BACKEND_TIMEOUT` / `GW_BACKEND_UNREACHABLE` | the server did not answer / could not be reached |
  | `GW_HTTP_<status>` | any other server error without a reason code |

- **Logging:** the gateway logs every line in both directions with a timestamp and the
  outcome. It never logs the session token (only its display prefix).

### 7.4 C sketch (device side)

```c
static char line[640];

/* READING: exactly the SENSOR_V2 fields, with "type" first */
int n = snprintf(line, sizeof line,
    "{\"type\":\"READING\",\"device_id\":\"%s\",\"protocol_version\":\"SENSOR_V2\","
    "\"session_id\":\"%s\",\"seq\":%lu,\"timestamp\":%lld,"
    "\"temperature_centi_c\":%ld,\"signature\":\"%s\"}\n",
    device_id, session_id, (unsigned long)seq, (long long)ts,
    (long)temp_centi_c, sig_hex128);
uart_write(line, n);

/* parsing a gateway reply */
if (strstr(rx, "\"type\":\"SESSION\"")) {
    const char *p = strstr(rx, "\"session_id\":\"");
    if (p) { memcpy(session_id, p + 14, 32); session_id[32] = '\0'; seq = 1; }
}
```

### 7.5 Example exchange

Demo values only, taken from the test vectors in sections 4 and 6.3 so every signature
below can be checked (a real server issues a random nonce and session_id). `>` is
device → gateway, `<` is gateway → device.

```uart-example
> # boot: SIM-DEV-ZED-001 fw demo, sensor ok
> {"type":"HELLO","device_id":"SIM-DEV-ZED-001","proto":"UART_V1"}
< {"type":"CHALLENGE","nonce":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","ttl":60,"time":1767225600}
> {"type":"EVIDENCE","device_id":"SIM-DEV-ZED-001","nonce":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","firmware_measurement":"c49735ac0c8f300574d21db0c115147cef40e67fcb67a757feeea5d0dee10eb12f1cfba54910d18817bf051283c36f68","measurement_alg":"SHA-384","protocol_version":"AUTH_V2","timestamp":1767225600,"signature":"0470befad5b10f89f293fe6bbd05236f80af3bc99d3fc5c9bee58ebe956b2abd062755a9a8fd6ccfb60ae4413782f24e5e143a84ac7b05769d330911094e690e"}
< {"type":"SESSION","session_id":"00112233445566778899aabbccddeeff","expires_in":300}
> {"type":"READING","device_id":"SIM-DEV-ZED-001","protocol_version":"SENSOR_V2","session_id":"00112233445566778899aabbccddeeff","seq":1,"timestamp":1767225630,"temperature_centi_c":2508,"signature":"1231e45f08f2233a13039acb6b24078f15df05f95eb284b95fcf284f3f0b74bf00bd7d04689831581bb4aaf9699610e8302afc9409eda2c36ccffd93ef7bae03"}
< {"type":"ACK","seq":1}
> # bme280 raw adc=0x7e1a0
> {"type":"READING","device_id":"SIM-DEV-ZED-001","protocol_version":"SENSOR_V2","session_id":"00112233445566778899aabbccddeeff","seq":2,"timestamp":1767225631,"temperature_centi_c":-512,"signature":"9ae48dd20f23e1dc163c09323b2f57b4170741f99b7695aa2ea8be8b4f236af13e9247f870fd0a692bb783174a319dac6081cf8054416cc8b6fcb1a89e154f01"}
< {"type":"ACK","seq":2}
> {"type":"READING","device_id":"SIM-DEV-ZED-001","protocol_version":"SENSOR_V2","session_id":"00112233445566778899aabbccddeeff","seq":2,"timestamp":1767225631,"temperature_centi_c":-512,"signature":"9ae48dd20f23e1dc163c09323b2f57b4170741f99b7695aa2ea8be8b4f236af13e9247f870fd0a692bb783174a319dac6081cf8054416cc8b6fcb1a89e154f01"}
< {"type":"ERROR","for":"READING","code":"ERR_SEQUENCE_REPLAYED","seq":2}
```

The last READING is an exact resend of seq 2: the gateway forwards it, the server
rejects and logs it, and the device is told why (and logs in again, per 7.3).

### 7.6 Operator replay test (gateway only; not a UART message)

To demonstrate replay protection on real-board traffic, the gateway keeps a copy of the
last READING it forwarded in the current session and can re-send it to the server
**unchanged** (same body, same signature, same session token):

- `r` + Enter in the gateway console, or `--replay-after N` (once, right after the Nth
  ACKed reading). The device emulator's in-process mode takes `--replay-after N` too.
- The gateway does not sign or modify anything; it only re-sends bytes it already forwarded.
- Nothing is sent to the device: the replay runs between requests, so the device's
  one-request-in-flight rule (7.3) is not affected.
- Expected result: the server rejects it with `ERR_SEQUENCE_REPLAYED` (409) and records a
  `TELEMETRY_REJECTED_REPLAY` event (CRITICAL), which appears in the dashboard's security
  event log. The server cannot tell an operator test from an attacker's replay: that is the
  point of the test.
- The gateway logs every step with the prefix `OPERATOR REPLAY TEST`, including the
  outcome; a replay that the server *accepted* is logged as an error.
- A HELLO (new session) or a serial reconnect forgets the stored reading; a replay request
  with nothing stored is logged as "nothing to replay" and sends nothing.

### 7.7 Operator tamper test (gateway only; not a UART message)

Demonstrates that a gateway (or anything else on the path) cannot change a reading
without the server noticing:

- `t` + Enter in the gateway console, or `--tamper-after N` (alters the reading that
  follows the Nth ACK). The device emulator's in-process mode takes `--tamper-after N` too.
- The gateway takes the **next** READING from the device, adds +1000 to
  `temperature_centi_c` (+10.00 C, e.g. 25.08 C → 35.08 C; −1000 instead if +1000 would
  leave the accepted range) and forwards it with the device's original signature. It does
  **not** re-sign: it holds no key and cannot sign.
- Expected result: `ERR_INVALID_TELEMETRY_SIGNATURE` (401), event
  `TELEMETRY_REJECTED_SIGNATURE` (CRITICAL); nothing is stored. The signature is checked
  before `seq`, so the rejected reading does not consume its `seq`.
- The device gets the normal `ERROR` for its READING and continues: this code is not in
  the re-login list (7.3), so its next READING (next `seq`) is accepted.
- Logged with the prefix `OPERATOR TAMPER TEST`, including before/after values and the
  server's answer; a tampered reading that the server *accepted* is logged as an error.
