# Demo Script: Secure Device Authentication System

This is the presentation sequence. One honest run with the real ZedBoard, then six
attacks, each rejected by the server with a specific reason code, then the Security
Events view as the summary.

> **Status: verified on the real board (Phase 2C, 2026-12-06).** The board firmware
> (`m7b_auth` honest, `m7e_malicious` +10 °C malicious build) ran on the ZedBoard against
> the backend. Results:
>
> - Login and signed readings accepted. Finger test: 27.4 → 32.0 °C.
> - Malicious firmware: 17 of 17 logins rejected with `ERR_FIRMWARE_MISMATCH`.
> - Replay (`r`): rejected with `ERR_SEQUENCE_REPLAYED`.
> - Tamper (`t`, 27.60 → 37.60 °C): rejected with `ERR_INVALID_TELEMETRY_SIGNATURE`, and the
>   altered value was not stored.
> - Link loss: the board logged in again by itself.
>
> Firmware measurements of the Phase 2C builds (verified run): honest `33ea1f43…a895`,
> malicious `33e23c52…42c30`. The older `abb35b35…` / `5e2a48d9…` values were the Phase 2B
> builds and no longer apply.
>
> **Current firmware sets** (`D:\DEMO_KIT\HASHES.txt`, section 0.0):
>
> - **NEW** (default): readings every **2 s** plus UART RX resync. Honest measurement
>   `2eae6060…3e20`, malicious `4fcbbf82…` (only this prefix is recorded, in
>   `D:\DEMO_KIT\OPERATOR_GUIDE.md`; the full value was not found in the build logs).
> - **FALLBACK**: the board-proven **10 s** build from the verified run above. Honest
>   measurement `33ea1f43…a895`, malicious `33e23c52…42c30`.
>
> Whichever set is active, the registered value must be that set's honest measurement.
>
> Board steps are marked **[board: verified 2026-12-06]**. Sample log lines
> below come from the rehearsals; nonces, ids, times and temperatures will differ.

**Sources:**

- The board steps follow the firmware repository's runbook:
  `C:\Caliptra_Research\CALIPTRA_SPRINT\M7_FIRMWARE\BOARD_DAY_RUNBOOK.md`.
  - Its Stage 0: jumpers, BME280 wiring (3.3 V only), cables, JTAG check, COM port.
  - Its Stage 1: M7a self-test.
  - Its Rollback section.
- The board is programmed with the xsdb scripts in `D:\vitis_ws\scripts\`. These are
  byte-identical copies of the firmware repository's `scripts\` folder:
  - `run_m7b_on_board.tcl`: honest build
  - `run_m7e_on_board.tcl`: malicious build
  - `run_on_board.tcl`: M7a self-test
- Reason codes are defined in [`PROTOCOL.md`](PROTOCOL.md), sections 1, 6 and 7.

**Be honest about what runs where:**

- **Board** = the ZedBoard running `m7b_auth` / `m7e_malicious`, labelled **ZedBoard
  Prototype** in the dashboard.
  - The firmware measurement is computed by the Caliptra-derived SHA-384 accelerator in
    the FPGA fabric. This is not a full Caliptra root of trust.
  - The board signs with a **compiled-in demo Ed25519 key**, which is not secret. The
    firmware itself prints `DEMO KEY ... NOT SECRET`.
  - There is no hardware-protected key, no TLS, and no measured boot chain.
- **Simulated** = the server-side simulator (dashboard buttons) or the device emulator
  (`gateway.device_emulator`). Both use the public demo key; no hardware is involved.
  These are the fallbacks if the board is not available.
- **Gateway operator tests** (`r`, `t`): the gateway on the PC re-sends or alters
  traffic. It never signs anything.

---

## 0. Setup

### 0.0 Main way to run the demo: `D:\DEMO_KIT\DEMO.bat`

Double-click `D:\DEMO_KIT\DEMO.bat`. Every menu option runs one script from
`D:\DEMO_KIT\scripts\`, and the operator steps are in `D:\DEMO_KIT\OPERATOR_GUIDE.md`.
According to `HASHES.txt`, every kit script checks the files it uses against that list
and refuses to run on a mismatch. The manual commands in the rest of this script are the
same steps, for when the kit is not available.

| Menu | Does | Section here |
|---|---|---|
| `0` | Check setup: files, hashes, active firmware set, JTAG, COM, server registration | 0.1 |
| `1` | Start server: backend and dashboard windows, opens the browser | 0.2 (W1, W2) |
| `2` | Start gateway in its own window; there `r` = replay, `t` = tamper | 0.2 (W3), 2, 3 |
| `3` | Load HONEST firmware (needs the gateway) | 1 |
| `4` | Load MALICIOUS firmware (attack; then press `3`) | 5 |
| `5` | Hardware self-test (stops the gateway) | 0.1 |
| `6` | Impostor attack | 4 |
| `7` | No-login attack | 6 |
| `8` | Reset demo: restart the gateway and reload the honest firmware | 0.2 (demo rule) |
| `9` | Stop everything and quit | Afterwards |
| `R` | Register the board (once per firmware change, needs the admin key) | 0.3 |
| `F` / `N` | Switch to the FALLBACK / NEW firmware set (re-registers, needs the admin key) | below |
| `B` | SHA-384 benchmark (extra; stops the gateway) | — |

`[1]` starts the backend from the repository's working tree, so the branch checked out
there is the one that runs.

**Firmware sets and SHA-256 of the kit files** (copied from `D:\DEMO_KIT\HASHES.txt`;
that file is the reference, and `[0]` checks it):

| Set | File | SHA-256 |
|---|---|---|
| both | `hw\system_wrapper.bit` | `85b0551ef0563a2884a425abd5d4968474b9e94fc0b64b09a737dbfdc1c723bc` |
| both | `hw\system_wrapper.xsa` | `3345ba4b811c2230dd31c44f6832baf9a1bb2535529095226c316900b0359247` |
| both | `hw\ps7_init.tcl` | `4e16ce88606617646cb02b9ae9cad5558b6b4db8fd037857dde62d30775631d9` |
| both | `fw\m7a_selftest_p2c.elf` | `ca02c1538d7d954479eed69e6c366c88d4ed87f91e9d9b370f945b9a0e3c3759` |
| both | `fw\m7d_bench_p2c.elf` | `a5ed5378884bd7e38d52aaf73ace7dfd993225bf6d82a3dd0735e8336cc77162` |
| NEW (2 s, measurement `2eae6060…3e20`) | `fw\m7b_auth_p2c.elf` | `460dce034505fc851634dea613138a46c91816be1d4197eb6e058f12d328cd4c` |
| NEW (malicious, measurement `4fcbbf82…`) | `fw\m7e_malicious_p2c.elf` | `7426232962186e7cd82464ab99c3b45ed741aa1d3d3417e9a0be42ead7597ceb` |
| NEW | `config\zedboard_device.json` | `40c48e673eb9011e957741d00054e0c7d066fbf7a86d56f6a5a6a5ba0e5a47cf` |
| FALLBACK (10 s, measurement `33ea1f43…a895`) | `fw\fallback\m7b_auth_p2c.elf` | `c3b85db00fe074815edac2e08702ba8cb6417f5ecba2097e446b77e4fda7c48c` |
| FALLBACK (malicious, measurement `33e23c52…42c30`) | `fw\fallback\m7e_malicious_p2c.elf` | `31891a4349014042a1007ba3aaa74cd0d2f99197a8199ccd063db145b346640f` |
| FALLBACK | `config\fallback\zedboard_device.json` | `2a6091b1e4253158c867b607bacfed4a423441a2a20776b2ce6aa6085a5901fd` |

Source (from `HASHES.txt`): Phase 2C bitstream and XSA. The FALLBACK ELFs were built by
`build_p2c.py` (commit `923bcd7`), and the NEW ELFs by `rebuild_m7f.py`. If a hash in
`HASHES.txt` changes, that file wins over this table.

### 0.1 Before the demo (once)

1. Runbook **Stage 0**: wiring, jumpers, cables, JTAG check, COM port (`COMx` below).
2. Runbook **Stage 1**: M7a self-test. Go on only after `M7A RESULT: PASS`.
3. Check the firmware files: `DEMO.bat` `[0]` checks them against
   `D:\DEMO_KIT\HASHES.txt` (table in 0.0). By hand:
   ```powershell
   Get-FileHash D:\DEMO_KIT\fw\m7b_auth_p2c.elf, D:\DEMO_KIT\fw\m7e_malicious_p2c.elf | Format-Table Hash, Path
   ```
   (The SHA-256 values this script listed before, `1CFDFE4F…CF2A` and `881F5DF9…55AC`,
   were the Phase 2B ELFs and no longer apply.)
4. `pyserial` is installed (the gateway needs it for the COM port): `pip install pyserial`.
5. Optional: back up `backend\secure_auth.db`, with the backend stopped. The demo adds rows
   to the real database (runbook, Rollback).

### 0.2 Windows

All commands are PowerShell, run from the repository root
`D:\Projectsss\Mini Server\SECURE-DEVICE-AUTHENTICATION-SYSTEM` unless noted.

| Window | Purpose | Start |
|---|---|---|
| **W1 BACKEND** | the server | `& .\run_backend.bat`. Expected: `Uvicorn running on http://127.0.0.1:8000`, `Application startup complete.` |
| **W2 DASHBOARD** | web UI | `& .\run_frontend.bat`, then open http://localhost:5173 and click **Enter Command Center** |
| **W3 GATEWAY** | serial ↔ HTTP; **you type `r` and `t` here** | `py -m gateway.uart_gateway --port COMx --backend http://127.0.0.1:8000 --log D:\vitis_ws\logs\gateway_board.log`. Expected: the console help line, then `serial COMx open (115200 8N1)` |
| **W4 BOARD** | programs the board over JTAG | `D:\2025.2\Vitis\bin\xsdb.bat <script>` (sections 1 and 5) |
| **W5 ATTACKER** | impostor, unauthenticated post | the repository root |

- Close any serial terminal (miniterm) on `COMx` before starting W3: the gateway needs
  the port exclusively.
- **Start W3 before running a tcl script in W4.** The board sends its boot lines (build,
  `pubkey`, `fw_measurement`) only once, at boot.
- **Demo rule: after restarting the gateway (W3), always reload the board firmware (W4,
  `run_m7b_on_board.tcl`).** Known firmware bug: after a gateway restart the board can get
  stuck on a garbled line and stop logging in.

### 0.3 Register the board (once per database)

In W5. The admin key is typed, not echoed, and removed from the window afterwards:

```powershell
$s = Read-Host "Admin API key" -AsSecureString; $env:ADMIN_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
```
```powershell
py -m gateway.register_zedboard --device-file D:\vitis_ws\device\zedboard_device.json --dry-run
```
```powershell
py -m gateway.register_zedboard --device-file D:\vitis_ws\device\zedboard_device.json
```
```powershell
Remove-Item Env:ADMIN_API_KEY
```

With the kit: `DEMO.bat` `[R]` (or `[N]` / `[F]`, which switch the set and re-register).

Expected: JSON with `"device_id": "ZED-PROTO-001"`, `"hardware_type": "ZEDBOARD_PROTOTYPE"`,
`"expected_firmware_hash"` = the active set's honest measurement (`2eae6060...3e20` NEW,
`33ea1f43...a895` FALLBACK), `"status": "REGISTERED"`. The dashboard top
bar shows "ZedBoard Prototype: 1".

The dashboard has two views that matter here:

- **Command Center:** device cards (the real board is selected by default), the live
  temperature with a 5-minute chart, the latest login (Nonce → Evidence → Verify → Session),
  firmware integrity (expected vs reported, MATCH/MISMATCH) and the threat counter. A red
  **BLOCKED** banner names each refusal in plain words as it happens. The Simulated buttons
  are in the collapsed **Simulator (lab tools)** section at the bottom: open it first.
- **Presentation mode:** the monitor icon in the dock, or http://localhost:5173/#present.
  Large type for a projector; **F** toggles full screen, **Esc** leaves. Click **Reset** on
  the threat counter at the start so it counts from zero.
- **Security Events:** the dock button with the shield icon. It lists every event with
  its severity, reason code and a plain-word label.

---

## 1. Honest path, with a finger on the BME280 [board: verified 2026-12-06]

**W4:**

```powershell
D:\2025.2\Vitis\bin\xsdb.bat D:\vitis_ws\scripts\run_m7b_on_board.tcl
```

**With the kit:** `DEMO.bat` `[3]`.

**Expected in W3** (from the M7c rehearsal with the FALLBACK 10 s build; nonce, ids,
signatures, times and temperature will differ, and the NEW build reads every 2 s and
reports `2eae6060...3e20`):

```
DEBUG # m7b_auth boot: ZED-PROTO-001 built ...
DEBUG # *** DEMO KEY - compiled-in Ed25519 seed, NOT SECRET, not for production ***
DEBUG # pubkey 6422e4a92e49cc565cb4c752c540dadf8c7a6be48a525f641af4ad7e59ce24d7
DEBUG # sha_probe OK (corrected wrapper)
DEBUG # BME280 OK: chip ID 0x60, 2412 centi-degC
DEBUG # fw_measurement SHA-384 33ea1f43...a895   (96 hex characters in the real log)
DEBUG # starting UART_V1 login; reading every 10 s
RX {"type":"HELLO","device_id":"ZED-PROTO-001","proto":"UART_V1"}
TX {"type":"CHALLENGE","nonce":"<64 hex>","ttl":60,"time":<unix>}
RX {"type":"EVIDENCE","device_id":"ZED-PROTO-001",...,"signature":"<128 hex>"}
HTTP POST /api/authentication/verify -> 200
SESSION stored: id <32 hex>, token dauth_xxxxxx...
TX {"type":"SESSION","session_id":"<32 hex>","expires_in":300}
RX {"type":"READING",...,"seq":1,...,"temperature_centi_c":2412,...}
HTTP POST /api/sensor/readings -> 200
TX {"type":"ACK","seq":1}
```

- **Point to make:** the `fw_measurement` line is computed on the board by the SHA-384
  accelerator, and it must equal the registered value (`2eae6060…3e20` NEW,
  `33ea1f43…a895` FALLBACK). That equality is
  why the server accepts the login.
- **Dashboard:**
  - `ZED-PROTO-001` (ZedBoard Prototype) is authenticated; firmware integrity shows MATCH.
  - Security Events shows `VERIFY_SUCCESS` (INFO, `AUTHENTICATION_VERIFIED`), then one
    `SENSOR_RECORDED` (INFO, `READING_ACCEPTED`) about every 2 s (NEW) or 10 s (FALLBACK).
- A new HELLO/SESSION every 240 s is normal: proactive renewal, with seq restarting at 1.
- **Link loss / gateway restart:** the board's next reading may be refused once with
  `ERR_MISSING_SESSION_TOKEN`, then it logs in again by itself. The dashboard banner shows
  this as "No session … — device re-authenticated". (After a gateway restart, reload the
  board firmware anyway: see the demo rule in 0.2.)

**Live moment: finger on the BME280.**

1. Once readings are flowing, put a fingertip on the BME280 for about 30 s.
2. The next readings (one every 2 s with NEW, 10 s with FALLBACK) show `temperature_centi_c` rising: in the W3 log
   lines and in the dashboard's live temperature and chart. On 2026-12-06 it rose from
   27.4 to 32.0 °C. How much depends on the breakout and the room; it is a gradual rise,
   not a jump.
3. Take the finger away; it falls back over the next minute.
4. **Point to make:** every one of those values was signed on the board and accepted with
   an increasing `seq`. The server stores exactly what the sensor measured.

**Fallback (Simulated, no board), W5:**

```powershell
py -m gateway.device_emulator --backend http://127.0.0.1:8000 --readings 3
```

Expected: `ACK` for seq 1, 2 and 3; device `SIM-DEV-ZED-001` (Simulated).

## 2. Replay attack: type `r` [board: verified 2026-12-06]

**W3:** after at least one `ACK` in the current session, type `r` and press Enter. The
gateway re-sends the last reading it forwarded, byte for byte.

**Expected in W3** (seq and timing vary):

```
OPERATOR REPLAY TEST: re-sending last READING seq 4 unchanged (same body and signature; the gateway does not sign)
HTTP POST /api/sensor/readings -> 409
OPERATOR REPLAY TEST: server answered 409 ERR_SEQUENCE_REPLAYED: rejected as expected
```

- The board is not involved: nothing is written to the UART, and its next reading is ACKed.
- Dashboard: banner "BLOCKED Replay"; event `TELEMETRY_REJECTED_REPLAY` (CRITICAL, `ERR_SEQUENCE_REPLAYED`).
- **Point to make:** the signature is valid, because these are the board's own bytes. The
  per-session sequence number is what stops the replay.
- If W3 logs `nothing to replay`, a session renewal (new HELLO) has just cleared the stored
  reading. Wait for the next ACK and type `r` again.

**Fallback (Simulated), W5:**

```powershell
py -m gateway.device_emulator --backend http://127.0.0.1:8000 --readings 3 --replay-after 2
```

Expected: the same three log lines for seq 2, plus `{'operator_replay_test': 'ERR_SEQUENCE_REPLAYED'}`.

## 3. Tamper attack in transit: type `t` [board: verified 2026-12-06]

**W3:** type `t` and press Enter. The **next** reading from the board, within one reading interval (2 s NEW, 10 s FALLBACK),
gets +1000 centi-degC (+10.00 °C) added by the gateway **after** the board signed it. The
gateway does not re-sign: it has no key and cannot sign.

**Expected in W3** (values vary; on 2026-12-06 it was 27.60 °C → 37.60 °C; the sample below is from a rehearsal):

```
OPERATOR TAMPER TEST: armed; the next READING from the device will be altered by +10.00 C before forwarding
RX {"type":"READING",...,"seq":6,...,"temperature_centi_c":2412,...}
OPERATOR TAMPER TEST: READING seq 6 temperature_centi_c 2412 -> 3412 (24.12 C -> 34.12 C); signature left as the device made it (NOT re-signed; the gateway cannot sign)
HTTP POST /api/sensor/readings -> 401
OPERATOR TAMPER TEST: server answered ERR_INVALID_TELEMETRY_SIGNATURE: rejected as expected; the device gets the ERROR and continues
TX {"type":"ERROR","for":"READING","code":"ERR_INVALID_TELEMETRY_SIGNATURE","seq":6}
DEBUG # READING seq 6 rejected: ERR_INVALID_TELEMETRY_SIGNATURE (reading dropped)
```

- The board then continues without logging in again: the next reading (seq 7) is ACKed.
- Dashboard: banner "BLOCKED Tampered reading"; event `TELEMETRY_REJECTED_SIGNATURE`
  (CRITICAL, `ERR_INVALID_TELEMETRY_SIGNATURE`). The +10 °C value is not stored, so the
  chart shows no spike.

**Fallback (Simulated), W5:**

```powershell
py -m gateway.device_emulator --backend http://127.0.0.1:8000 --readings 3 --tamper-after 1
```

Expected: `ACK` seq 1; `ERROR ... ERR_INVALID_TELEMETRY_SIGNATURE` for seq 2
(`2407 -> 3407 (24.07 C -> 34.07 C)`); `ACK` seq 3.

## 4. Impostor: right device id, wrong key

**W5** (the board keeps running in W3/W4):

```powershell
py -m gateway.device_emulator --backend http://127.0.0.1:8000 --impostor --device-id ZED-PROTO-001
```

**Expected:**

```
IMPOSTOR: claimed device_id ZED-PROTO-001
IMPOSTOR: signing with a freshly generated random key (public key ...), not the registered one
IMPOSTOR: login rejected: ERR_INVALID_SIGNATURE for EVIDENCE
```

- Dashboard: banner "BLOCKED Impostor"; event `VERIFY_FAILED_SIGNATURE` (CRITICAL,
  `ERR_INVALID_SIGNATURE`) for `ZED-PROTO-001`. The firmware panel does not show the
  impostor's claimed measurement, because its signature failed.
- The impostor uses its own in-process gateway. The board's registration is unchanged
  and its readings keep being ACKed in W3.
- If `ZED-PROTO-001` is not registered (for example without the board), the result is
  `ERR_UNKNOWN_DEVICE for HELLO` with event `CHALLENGE_REQUEST_REJECTED` (WARNING). Use
  `--device-id SIM-DEV-ZED-001` to impersonate the simulated device instead.

## 5. Malicious firmware [board: verified 2026-12-06]

**Primary: the real board running `m7e_malicious` (runbook Stage 2b).**

`m7e_malicious` is `m7b_auth` with two added lines:

- it adds **+1000 centi-degC (+10 °C) to every reading before signing**;
- it prints `# MALICIOUS BUILD`.

It uses the same demo key and device id, so its signatures are valid. **Only the firmware
measurement gives it away.** Do not re-register anything: the registered value stays
the honest measurement of the active set.

**With the kit:** `DEMO.bat` `[4]`, then `[3]` to restore. **By hand, W4** (leave W3
running; this resets the board and reloads the bitstream):

```powershell
D:\2025.2\Vitis\bin\xsdb.bat D:\vitis_ws\scripts\run_m7e_on_board.tcl
```

**Expected in W3** (the login is retried about every 5–8 s; on 2026-12-06, 17 of 17
attempts were rejected; these lines are from the FALLBACK build, the NEW malicious build
reports `4fcbbf82…` instead):

```
DEBUG # MALICIOUS BUILD (M7e demo): adds +1000 centi-degC to every reading before signing
DEBUG # m7b_auth boot: ZED-PROTO-001 built ...
DEBUG # fw_measurement SHA-384 33e23c52...42c30   (96 hex characters in the real log)
RX {"type":"HELLO","device_id":"ZED-PROTO-001","proto":"UART_V1"}
TX {"type":"CHALLENGE",...}
RX {"type":"EVIDENCE",...,"firmware_measurement":"33e23c52...42c30",...}
HTTP POST /api/authentication/verify -> 401
TX {"type":"ERROR","for":"EVIDENCE","code":"ERR_FIRMWARE_MISMATCH","seq":0}
DEBUG # login failed: ERROR for EVIDENCE code ERR_FIRMWARE_MISMATCH
```

**Dashboard:**

- banner "BLOCKED Malicious firmware"; firmware integrity shows **MISMATCH** with the
  reported measurement (`4fcbbf82…` NEW, `33e23c52…42c30` FALLBACK);
- the device card turns red: **"Firmware mismatch — device blocked"**. The signature was
  valid, so the server revoked every active session of `ZED-PROTO-001` at once
  (PROTOCOL.md section 1). The earlier honest session can no longer send readings;
- `VERIFY_FAILED_FIRMWARE` (CRITICAL, `ERR_FIRMWARE_MISMATCH`), one per attempt, each
  followed by `SESSIONS_REVOKED_FIRMWARE_MISMATCH` (CRITICAL);
- authentication history `REJECTED / ERR_FIRMWARE_MISMATCH`;
- **no session and no new readings** for `ZED-PROTO-001`. The +10 °C values never
  reach the server.

**Point to make:** compare with step 3. There, the data was changed **after** signing, so
the signature check failed. Here the firmware changes the data **before** signing, so the
signature is valid. The SHA-384 measurement of the firmware exposes it.

**Restore the honest firmware** (`DEMO.bat` `[3]`, or W4). Login and readings resume (a new
session, seq 1) and the card returns to Authenticated:

```powershell
D:\2025.2\Vitis\bin\xsdb.bat D:\vitis_ws\scripts\run_m7b_on_board.tcl
```

If the malicious login is **accepted**, stop the demo and report it. Either the wrong ELF
was loaded (the `# MALICIOUS BUILD` line must be present), or the device was re-registered
with the malicious hash. See the runbook's Stage 2b table.

**Fallback (Simulated):** in Command Center, open **Simulator (lab tools)** and click
**Tampered Firmware**. The server-side simulator sends valid evidence with an unapproved
measurement. Expected message: "✗ Tampered Firmware Attack (Simulated): server rejected
with ERR_FIRMWARE_MISMATCH." The event is `VERIFY_FAILED_FIRMWARE` (CRITICAL) for
`SIM-DEV-ZED-001`.

## 6. Unauthenticated client: reading with no session token

**W5:**

```powershell
py scripts\demo_unauthenticated_post.py --backend http://127.0.0.1:8000 --device-id ZED-PROTO-001
```

**Expected:**

```
UNAUTHENTICATED POST: one well-formed SENSOR_V2 reading for ZED-PROTO-001, no session token
UNAUTHENTICATED POST: server answered HTTP 401
UNAUTHENTICATED POST: reason code ERR_MISSING_SESSION_TOKEN (from the server audit log)
UNAUTHENTICATED POST: server message: Authentication required: missing 'X-Device-Session-Token' or 'Authorization: Bearer <token>' header.
```

- Dashboard: banner "BLOCKED No session"; event `SENSOR_UNAUTHORIZED` (CRITICAL,
  `ERR_MISSING_SESSION_TOKEN`). No reading is stored.
- The reading is well-formed and correctly signed (with a throw-away key). The rejection
  is about the missing session, not the format; a format error would be 422.
- The script reads the reason code back from the security event log. If the server
  requires credentials for that log (`REQUIRE_TELEMETRY_AUTH` or production), set
  `ADMIN_API_KEY` in W5 first, as in 0.3, and remove it afterwards.

## 7. Expired session (Simulated)

**Dashboard:** in Command Center, open **Simulator (lab tools)** and click **Expired
Session**. The simulator logs in, moves the session's expiry into the past, then sends a reading.

**Expected:**

- Message (inside the lab section): "✗ Expired Session (Simulated): server rejected with
  ERR_SESSION_EXPIRED." Banner: "BLOCKED Expired session" with a Simulated tag.
- Events: `SIMULATOR_SESSION_FORCED_EXPIRY` (INFO, `SIMULATED_EXPIRY`), then
  `SENSOR_UNAUTHORIZED` (WARNING, `ERR_SESSION_EXPIRED`).

**Why not on the board:** sessions last 300 s, and the board renews at 240 s (PROTOCOL.md
7.3), so it never sends on an expired session. If it did, it would get this error, log
in again and restart at seq 1.

## 8. Wrap-up: Security Events view

Open **Security Events** (shield icon in the dock). Newest first, it should show the
whole story. The threat counter above it sums the refusals since you pressed Reset:

| Step | Event | Severity | Reason code | Device |
|---|---|---|---|---|
| 1 honest | `VERIFY_SUCCESS`, `SENSOR_RECORDED` | INFO | `AUTHENTICATION_VERIFIED`, `READING_ACCEPTED` | ZED-PROTO-001 |
| 2 replay | `TELEMETRY_REJECTED_REPLAY` | CRITICAL | `ERR_SEQUENCE_REPLAYED` | ZED-PROTO-001 |
| 3 tamper | `TELEMETRY_REJECTED_SIGNATURE` | CRITICAL | `ERR_INVALID_TELEMETRY_SIGNATURE` | ZED-PROTO-001 |
| 4 impostor | `VERIFY_FAILED_SIGNATURE` | CRITICAL | `ERR_INVALID_SIGNATURE` | ZED-PROTO-001 |
| 5 malicious firmware | `VERIFY_FAILED_FIRMWARE` (one per attempt) | CRITICAL | `ERR_FIRMWARE_MISMATCH` | ZED-PROTO-001 (fallback: SIM-DEV-ZED-001) |
| 6 no session token | `SENSOR_UNAUTHORIZED` | CRITICAL | `ERR_MISSING_SESSION_TOKEN` | ZED-PROTO-001 |
| 7 expired session | `SENSOR_UNAUTHORIZED` | WARNING | `ERR_SESSION_EXPIRED` | SIM-DEV-ZED-001 (Simulated) |

The board keeps reading (every 2 s NEW, 10 s FALLBACK), so `SENSOR_RECORDED` rows continue in between. The
view shows the most recent 50 events; if older steps have scrolled out, mention it rather
than looking for them.

---

## Afterwards

- **Board:** power-cycle (SW8 off/on). Everything was loaded over JTAG into RAM and the
  PL only, so nothing persists. Restore your usual boot-mode jumpers (runbook, Rollback).
- **Database:** the `ZED-PROTO-001` registration and today's rows stay in
  `backend\secure_auth.db`. Restore your backup if you made one.
- **Logs to keep:** `D:\vitis_ws\logs\gateway_board.log` and dashboard screenshots.
