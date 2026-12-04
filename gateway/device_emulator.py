"""Device emulator speaking UART_V1 exactly like the ZedBoard firmware should.

It holds the (demo) Ed25519 key and does all signing itself, so the whole chain
device -> gateway -> server can be exercised without the board. It follows the rules
in docs/PROTOCOL.md section 7: one request in flight, 8 s reply timeout, clock offset
taken from CHALLENGE.time, seq reset to 1 on every SESSION, re-login on session/seq
errors.

Run the whole chain in one process (no board, no COM port, no pyserial needed):
    python -m gateway.device_emulator --backend http://127.0.0.1:8000 --readings 3
Same, plus one operator replay test right after the 2nd ACK:
    python -m gateway.device_emulator --backend http://127.0.0.1:8000 --readings 3 --replay-after 2
Talk to a gateway over a (virtual) serial port instead (needs pyserial):
    python -m gateway.device_emulator --port COM6 --readings 3
Impostor (claims a registered device_id but signs with a freshly generated random key;
login must be rejected; nothing is registered or changed):
    python -m gateway.device_emulator --backend http://127.0.0.1:8000 --impostor --device-id ZED-PROTO-001
"""

import argparse
import hashlib
import json
import logging
import sys
import threading
import time
from pathlib import Path
from typing import Optional

# app.crypto has no side effects (no config, no database); only it is imported.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
from app.crypto import (  # noqa: E402
    sign_evidence, sign_telemetry, PROTOCOL_VERSION, MEASUREMENT_ALG, TELEMETRY_PROTOCOL_VERSION,
)

# Public DEMO values (docs/PROTOCOL.md section 4). Never use them on a real device.
DEMO_SEED_HEX = "3031323334353637383961626364656630313233343536373839616263646566"
DEMO_DEVICE_ID = "SIM-DEV-ZED-001"
DEMO_FIRMWARE_INPUT = "ZEDBOARD-XC7Z020-BOOTROM-FW-V1.0.0-APPROVED"

REPLY_TIMEOUT_S = 8.0
RELOGIN_CODES = {
    "ERR_SESSION_EXPIRED", "ERR_SESSION_NOT_FOUND", "ERR_SESSION_REVOKED",
    "ERR_SESSION_BINDING_MISMATCH", "ERR_MISSING_SESSION_TOKEN",
    "ERR_SEQUENCE_REPLAYED", "ERR_SEQUENCE_OUT_OF_ORDER",
}

log = logging.getLogger("device_emulator")


class ReplyTimeout(Exception):
    pass


class DeviceEmulator:
    def __init__(self, port, device_id: str = DEMO_DEVICE_ID, seed_hex: str = DEMO_SEED_HEX,
                 firmware_input: str = DEMO_FIRMWARE_INPUT, reply_timeout: float = REPLY_TIMEOUT_S,
                 impostor: bool = False):
        self.port = port
        self.device_id = device_id
        self.impostor = impostor
        if impostor:
            # Fresh random key, generated here and never stored: it is not the key the
            # server has registered for device_id, so the evidence signature must fail.
            self._key = ed25519.Ed25519PrivateKey.generate()
            self.label = "IMPOSTOR"
        else:
            self._key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
            self.label = "Simulated"
        self.measurement = hashlib.sha384(firmware_input.encode("ascii")).hexdigest()
        self.reply_timeout = reply_timeout
        self.session_id: Optional[str] = None
        self.seq = 1
        self.clock_offset = 0.0
        self._rx = bytearray()
        self.sent_lines = []
        self.received_lines = []

    # -- link ------------------------------------------------------------------------------
    def now(self) -> int:
        return int(time.time() + self.clock_offset)

    def send_line(self, line: str) -> None:
        self.sent_lines.append(line)
        self.port.write((line + "\n").encode("ascii"))

    def debug(self, text: str) -> None:
        self.send_line("# " + text)

    def wait_reply(self) -> dict:
        deadline = time.monotonic() + self.reply_timeout
        while time.monotonic() < deadline:
            nl = self._rx.find(b"\n")
            if nl >= 0:
                raw, self._rx = bytes(self._rx[:nl]), self._rx[nl + 1:]
                text = raw.decode("ascii").rstrip("\r")
                if not text or text.startswith("#"):
                    continue
                self.received_lines.append(text)
                return json.loads(text)
            self._rx.extend(self.port.read(256))
        raise ReplyTimeout("no reply within %.1f s" % self.reply_timeout)

    def request(self, line: str) -> dict:
        self.send_line(line)
        return self.wait_reply()

    # -- protocol --------------------------------------------------------------------------
    def login(self) -> dict:
        """HELLO -> CHALLENGE -> EVIDENCE -> SESSION. Returns the final reply."""
        self.session_id = None
        hello = self.request(json.dumps({"type": "HELLO", "device_id": self.device_id, "proto": "UART_V1"},
                                        separators=(",", ":")))
        if hello.get("type") != "CHALLENGE":
            return hello
        self.clock_offset = hello["time"] - time.time()
        ts = self.now()
        sig = sign_evidence(self._key, self.device_id, hello["nonce"], self.measurement, PROTOCOL_VERSION, ts)
        reply = self.request(json.dumps({
            "type": "EVIDENCE", "device_id": self.device_id, "nonce": hello["nonce"],
            "firmware_measurement": self.measurement, "measurement_alg": MEASUREMENT_ALG,
            "protocol_version": PROTOCOL_VERSION, "timestamp": ts, "signature": sig,
        }, separators=(",", ":")))
        if reply.get("type") == "SESSION":
            self.session_id = reply["session_id"]
            self.seq = 1
        return reply

    def reading_line(self, temp_centi: int, seq: Optional[int] = None, session_id: Optional[str] = None,
                     corrupt_signature: bool = False) -> str:
        sid = session_id or self.session_id or "0" * 32
        if seq is None:
            seq, self.seq = self.seq, self.seq + 1
        ts = self.now()
        sig = sign_telemetry(self._key, self.device_id, sid, seq, ts, temp_centi)
        if corrupt_signature:
            sig = ("00" if sig[:2] != "00" else "ff") + sig[2:]
        return json.dumps({
            "type": "READING", "device_id": self.device_id, "protocol_version": TELEMETRY_PROTOCOL_VERSION,
            "session_id": sid, "seq": seq, "timestamp": ts, "temperature_centi_c": temp_centi,
            "signature": sig,
        }, separators=(",", ":"))

    def send_reading(self, temp_centi: int, **kwargs) -> dict:
        return self.request(self.reading_line(temp_centi, **kwargs))

    def run(self, temps_centi, max_logins: int = 3) -> list:
        """Firmware-like loop: log in, send each reading, re-login on the errors in 7.3."""
        results = []
        logins = 0
        pending = list(temps_centi)
        while pending:
            if self.session_id is None:
                if logins >= max_logins:
                    raise RuntimeError("could not log in")
                logins += 1
                reply = self.login()
                if reply.get("type") != "SESSION":
                    results.append(reply)
                    continue
            reply = self.send_reading(pending[0])
            results.append(reply)
            if reply.get("type") == "ACK":
                pending.pop(0)
            elif reply.get("code") in RELOGIN_CODES:
                self.session_id = None
            else:
                pending.pop(0)
        return results


def impostor_report(emu: DeviceEmulator, reply: dict) -> list:
    """Human-readable result of an impostor login, every line labelled IMPOSTOR."""
    pub = emu._key.public_key().public_bytes_raw().hex()
    lines = [
        "IMPOSTOR: claimed device_id %s" % emu.device_id,
        "IMPOSTOR: signing with a freshly generated random key (public key %s...), not the registered one"
        % pub[:16],
    ]
    if reply.get("type") == "SESSION":
        lines.append("IMPOSTOR: UNEXPECTED: login ACCEPTED (session %s)" % reply.get("session_id"))
    else:
        lines.append("IMPOSTOR: login rejected: %s for %s" % (reply.get("code"), reply.get("for")))
    return lines


def main() -> None:  # pragma: no cover
    ap = argparse.ArgumentParser(description="UART_V1 device emulator (demo key; Simulated).")
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--backend", help="run gateway + emulator in-process over a pipe against this server")
    group.add_argument("--port", help="talk to a gateway over this serial port (needs pyserial)")
    ap.add_argument("--readings", type=int, default=3)
    ap.add_argument("--device-id", default=DEMO_DEVICE_ID, help="device_id to claim (default: the demo device)")
    ap.add_argument("--impostor", action="store_true",
                    help="IMPOSTOR: sign with a freshly generated random key; only attempts login")
    ap.add_argument("--tamper-after", type=int, metavar="N",
                    help="with --backend: the in-process gateway alters the reading after the Nth ACK "
                         "by +10.00 C (OPERATOR TAMPER TEST)")
    ap.add_argument("--replay-after", type=int, metavar="N",
                    help="with --backend: the in-process gateway runs one OPERATOR REPLAY TEST "
                         "right after the Nth ACK")
    args = ap.parse_args()
    for name in ("replay_after", "tamper_after"):
        value = getattr(args, name)
        if value is not None and (args.port or value < 1):
            ap.error("--%s needs --backend and N >= 1 (with --port, use the gateway's own option)"
                     % name.replace("_", "-"))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")

    temps = [2400 + 7 * i for i in range(args.readings)]
    if args.port:
        from gateway.transport import open_serial
        port = open_serial(args.port)
        emu = DeviceEmulator(port, device_id=args.device_id, impostor=args.impostor)
        if args.impostor:
            print("\n".join(impostor_report(emu, emu.login())))
        else:
            print(json.dumps(emu.run(temps), indent=1))
        return

    from gateway.transport import pipe_pair
    from gateway.uart_gateway import Gateway, make_http_client
    dev_end, gw_end = pipe_pair()
    stop = threading.Event()
    with make_http_client() as http:
        gw = Gateway(http, args.backend, replay_after=args.replay_after, tamper_after=args.tamper_after)
        t = threading.Thread(target=gw.serve, args=(gw_end, stop), daemon=True)
        t.start()
        emu = DeviceEmulator(dev_end, device_id=args.device_id, impostor=args.impostor)
        try:
            if args.impostor:
                emu.debug("emulator boot (IMPOSTOR: random key)")
                print("\n".join(impostor_report(emu, emu.login())))
                return
            emu.debug("emulator boot (Simulated device, demo key)")
            for line in emu.run(temps):
                print(line)
            if args.replay_after is not None:
                deadline = time.monotonic() + 10
                while gw.last_replay_result is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                print({"operator_replay_test": gw.last_replay_result})
        finally:
            stop.set()
            t.join(timeout=2)


if __name__ == "__main__":  # pragma: no cover
    main()
