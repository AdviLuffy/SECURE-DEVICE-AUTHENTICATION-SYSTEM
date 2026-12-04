# Demo Script: Secure Device Authentication System

This is the presentation sequence: one honest run, then six attacks, each rejected by the
server with a specific reason code that also appears in the dashboard.

**Be honest about what runs where:**

- **Track A, without the board (works today).** The device is the *device emulator*,
  which signs with the public demo key. The dashboard labels it **Simulated**.
- **Track B, the real ZedBoard (Planned).** This needs the Cortex-A9 firmware that
  implements UART_V1, AUTH_V2 and SENSOR_V2. That firmware is **Planned** and has not been
  run against this server yet. The gateway commands below are ready for it, and the
  dashboard labels the board **ZedBoard Prototype**.
- Wherever this script says "Simulated", the server-side simulator or the emulator
  signs with the demo key; no hardware is involved.
- This prototype does not use TLS, a hardware root of trust, or hardware-protected
  keys. Do not claim it does.

Reason codes and messages are defined in [`PROTOCOL.md`](PROTOCOL.md) (sections 1, 6 and 7).

---

## 0. Setup: four windows

All commands are for PowerShell, run from the repository root unless noted.

| Window | Purpose | Start with |
|---|---|---|
| **W1 BACKEND** | the server | `cd backend` then `python -m uvicorn app.main:app --host 127.0.0.1 --port 8000` |
| **W2 DASHBOARD** | the web UI | `cd frontend` then `npm run dev`; open http://localhost:5173 in the browser and click **Enter Command Center** |
| **W3 GATEWAY** | serial ↔ HTTP (Track B only) | `python -m gateway.uart_gateway --port COM5 --backend http://127.0.0.1:8000 --log gateway.log` (needs `pip install pyserial`; use the board's COM port) |
| **W4 ATTACKER** | emulator, impostor, scripts | the repository root |

The dashboard has two views that matter here:

- **Command Center:** device status, the live protocol strip, and the **SECURITY TESTS**
  panel of Simulated scenarios.
- **Security Events:** the dock button with the shield icon. It lists every security
  event with its severity and reason code.

Track B only: register the board once (W4). The admin key comes from your environment
and is never printed:

```powershell
$env:ADMIN_API_KEY = ((Get-Content backend\.env | Select-String '^ADMIN_API_KEY=').Line -split '=', 2)[1]
python -m gateway.register_zedboard --device-file zedboard_device.json --dry-run
python -m gateway.register_zedboard --device-file zedboard_device.json
```

Expected: the board appears as `ZEDBOARD_PROTOTYPE` and the dashboard's top bar reads
"ZedBoard Prototype: 1". The examples below assume the board's id is `ZED-PROTO-001`.

---

## 1. Honest path

**Track A (W4):**

```powershell
python -m gateway.device_emulator --backend http://127.0.0.1:8000 --readings 3
```

**Track B (Planned):** power on or reset the board; W3 shows the exchange.

**Expected:**

- Gateway log: `RX {"type":"HELLO",...}`, `TX {"type":"CHALLENGE",...}`, `RX {"type":"EVIDENCE",...}`,
  `TX {"type":"SESSION",...}`, then for every reading `RX {"type":"READING",...,"seq":N,...}`
  followed by `TX {"type":"ACK","seq":N}`. The session token appears only as a short prefix.
- Emulator output: `{'type': 'ACK', 'seq': 1}`, `{'type': 'ACK', 'seq': 2}`, `{'type': 'ACK', 'seq': 3}`.
- Dashboard, Security Events: `VERIFY_SUCCESS` (INFO, `AUTHENTICATION_VERIFIED`) and one
  `SENSOR_RECORDED` (INFO, `READING_ACCEPTED`) per reading. Command Center shows the
  latest temperature and seq.

## 2. Replay attack: resend a captured reading

**Track B (W3):** type `r` and press Enter. The gateway re-sends the last reading it
forwarded, byte for byte.

**Track A (W4):** the emulator's built-in gateway replays once, right after the 2nd ACK:

```powershell
python -m gateway.device_emulator --backend http://127.0.0.1:8000 --readings 3 --replay-after 2
```

**Expected:**

- Gateway log:
  ```
  OPERATOR REPLAY TEST: re-sending last READING seq 2 unchanged (same body and signature; the gateway does not sign)
  HTTP POST /api/sensor/readings -> 409
  OPERATOR REPLAY TEST: server answered 409 ERR_SEQUENCE_REPLAYED: rejected as expected
  ```
- Track A also prints `{'operator_replay_test': 'ERR_SEQUENCE_REPLAYED'}`, and all 3 readings are still ACKed.
- The device is not involved and keeps running normally.
- Dashboard: `TELEMETRY_REJECTED_REPLAY` (CRITICAL, `ERR_SEQUENCE_REPLAYED`).
- **Point to make:** the signature is valid, because these are the device's own bytes.
  The per-session sequence number is what stops the replay.

## 3. Tamper attack: change a reading in transit

**Track B (W3):** type `t` and press Enter. The **next** reading from the board is changed
by +10.00 C (e.g. 25.08 C → 35.08 C) **without re-signing**. The gateway has no key and
cannot sign.

**Track A (W4):** tamper with the reading that comes after the 1st ACK:

```powershell
python -m gateway.device_emulator --backend http://127.0.0.1:8000 --readings 3 --tamper-after 1
```

**Expected:**

- Gateway log:
  ```
  OPERATOR TAMPER TEST: READING seq 2 temperature_centi_c 2407 -> 3407 (24.07 C -> 34.07 C); signature left as the device made it (NOT re-signed; the gateway cannot sign)
  HTTP POST /api/sensor/readings -> 401
  OPERATOR TAMPER TEST: server answered ERR_INVALID_TELEMETRY_SIGNATURE: rejected as expected; the device gets the ERROR and continues
  ```
- Emulator output: `ACK seq 1`, then
  `{'type': 'ERROR', 'for': 'READING', 'code': 'ERR_INVALID_TELEMETRY_SIGNATURE', 'seq': 2}`, then `ACK seq 3`.
  The device carries on without logging in again.
- Dashboard: `TELEMETRY_REJECTED_SIGNATURE` (CRITICAL, `ERR_INVALID_TELEMETRY_SIGNATURE`).
  No 34.07 C / 35.08 C reading is stored.

## 4. Impostor: right device id, wrong key

**W4 (both tracks):** the emulator claims the board's id but signs with a freshly
generated random key:

```powershell
python -m gateway.device_emulator --backend http://127.0.0.1:8000 --impostor --device-id ZED-PROTO-001
```

**Expected:**

```
IMPOSTOR: claimed device_id ZED-PROTO-001
IMPOSTOR: signing with a freshly generated random key (public key ...), not the registered one
IMPOSTOR: login rejected: ERR_INVALID_SIGNATURE for EVIDENCE
```

- Dashboard: `VERIFY_FAILED_SIGNATURE` (CRITICAL, `ERR_INVALID_SIGNATURE`).
- If `ZED-PROTO-001` is not registered (for example in Track A), the result is
  `ERR_UNKNOWN_DEVICE for HELLO` and the event is `CHALLENGE_REQUEST_REJECTED` (WARNING,
  `ERR_UNKNOWN_DEVICE`). Use
  `--device-id SIM-DEV-ZED-001` to impersonate the simulated device instead.
- The impostor uses its own in-process gateway. It changes nothing in the device's
  registration, and the real device's session keeps working.

## 5. Malicious firmware

**Dashboard (Simulated):** in Command Center, click **Tampered Firmware** in the SECURITY
TESTS panel. The server-side simulator signs valid evidence that reports an
unapproved firmware measurement.

**Expected:**

- The action message reads "✗ Tampered Firmware Attack (Simulated): server rejected with ERR_FIRMWARE_MISMATCH."
- Dashboard: `VERIFY_FAILED_FIRMWARE` (CRITICAL, `ERR_FIRMWARE_MISMATCH`).

**Track B (Planned):** on the board, the firmware measures itself with the SHA-384
accelerator and sends the measurement in EVIDENCE. A modified firmware image gives a
different SHA-384 value and the same `ERR_FIRMWARE_MISMATCH`. This depends on the
in-progress accelerator and the planned firmware.

## 6. Unauthenticated client: reading with no session token

**W4:**

```powershell
python scripts/demo_unauthenticated_post.py --backend http://127.0.0.1:8000
```

**Expected:**

```
UNAUTHENTICATED POST: one well-formed SENSOR_V2 reading for SIM-DEV-ZED-001, no session token
UNAUTHENTICATED POST: server answered HTTP 401
UNAUTHENTICATED POST: reason code ERR_MISSING_SESSION_TOKEN (from the server audit log)
UNAUTHENTICATED POST: server message: Authentication required: missing 'X-Device-Session-Token' or 'Authorization: Bearer <token>' header.
```

- Dashboard: `SENSOR_UNAUTHORIZED` (CRITICAL, `ERR_MISSING_SESSION_TOKEN`). No reading is stored.
- The reading is well-formed and correctly signed, with a throw-away key, so the
  rejection is about the missing session, not the format (a format error would be 422).
- The 401 message has no reason code, so the script reads it back from the security
  event log. If the server requires credentials for that log (`REQUIRE_TELEMETRY_AUTH`
  or production), set `ADMIN_API_KEY` in W4 first, as in section 0.

## 7. Expired session

**Dashboard (Simulated):** in Command Center, click **Expired Session** in the SECURITY
TESTS panel. The simulator logs in, the session is forced past its expiry, and then a
reading is sent.

**Expected:**

- The action message reads "✗ Expired Session (Simulated): server rejected with ERR_SESSION_EXPIRED."
- Dashboard: `SIMULATOR_SESSION_FORCED_EXPIRY` (INFO, `SIMULATED_EXPIRY`), then
  `SENSOR_UNAUTHORIZED` (WARNING, `ERR_SESSION_EXPIRED`).

**Real device behaviour:** sessions last 300 s. Per PROTOCOL.md 7.3 the firmware logs in
again at about 240 s, so a well-behaved device never sends on an expired session. If it
does, it gets this error and logs in again, with seq restarting at 1.

---

## Summary

| # | Attack | Where | Expected reason code | Dashboard event |
|---|---|---|---|---|
| 1 | none (honest) | W4 / board | ACK | `VERIFY_SUCCESS`, `SENSOR_RECORDED` |
| 2 | replay reading | W3 `r` / W4 `--replay-after 2` | `ERR_SEQUENCE_REPLAYED` | `TELEMETRY_REJECTED_REPLAY` |
| 3 | tamper reading | W3 `t` / W4 `--tamper-after 1` | `ERR_INVALID_TELEMETRY_SIGNATURE` | `TELEMETRY_REJECTED_SIGNATURE` |
| 4 | impostor key | W4 `--impostor` | `ERR_INVALID_SIGNATURE` (`ERR_UNKNOWN_DEVICE` if unregistered) | `VERIFY_FAILED_SIGNATURE` (`CHALLENGE_REQUEST_REJECTED`) |
| 5 | malicious firmware | dashboard (Simulated) | `ERR_FIRMWARE_MISMATCH` | `VERIFY_FAILED_FIRMWARE` |
| 6 | no session token | W4 script | `ERR_MISSING_SESSION_TOKEN` | `SENSOR_UNAUTHORIZED` |
| 7 | expired session | dashboard (Simulated) | `ERR_SESSION_EXPIRED` | `SENSOR_UNAUTHORIZED` |
