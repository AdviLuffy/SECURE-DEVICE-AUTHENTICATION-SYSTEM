"""UART_V1 gateway: device serial line <-> server HTTP (docs/PROTOCOL.md section 7).

The gateway only forwards. It never signs, never holds a device key, and keeps the
session token to itself (the token never crosses the UART and is never logged; only
its display prefix is).

Usage (real port; needs pyserial):
    python -m gateway.uart_gateway --port COM5 --backend http://127.0.0.1:8000

Operator replay test (docs/PROTOCOL.md 7.6): type "r" + Enter in the gateway console, or
pass --replay-after N, to re-send the last forwarded READING unchanged. The server must
reject it with ERR_SEQUENCE_REPLAYED; the gateway logs it as "OPERATOR REPLAY TEST".

Operator tamper test (docs/PROTOCOL.md 7.7): type "t" + Enter, or pass --tamper-after N,
to add +10.00 C to the NEXT reading from the device without re-signing it. The server
must reject it with ERR_INVALID_TELEMETRY_SIGNATURE; logged as "OPERATOR TAMPER TEST".
"""

import argparse
import copy
import json
import logging
import re
import threading
import time
from typing import Callable, List, Optional, Tuple

import httpx

MAX_LINE_BYTES = 640           # including the trailing "\n"
LINE_TIMEOUT_S = 2.0           # a line must complete within this time of its first byte
HTTP_TIMEOUT_S = 5.0
RECONNECT_DELAY_S = 2.0
TAMPER_DELTA_CENTI = 1000      # operator tamper test: +10.00 C
TEMP_CENTI_MAX = 15000         # server's accepted range (keeps the tampered value well-formed)
PROTO = "UART_V1"

_REASON_RE = re.compile(r"\b(ERR_[A-Z_]+)\b")

log = logging.getLogger("uart_gateway")


class LineAssembler:
    """Turns a byte stream into complete lines, enforcing the length and time limits."""

    def __init__(self, max_bytes: int = MAX_LINE_BYTES, timeout: float = LINE_TIMEOUT_S,
                 clock: Callable[[], float] = time.monotonic):
        self.max_content = max_bytes - 1  # the "\n" counts towards the limit
        self.timeout = timeout
        self.clock = clock
        self._buf = bytearray()
        self._started = 0.0
        self._discarding = False

    def feed(self, data: bytes) -> List[Tuple[str, str]]:
        """Returns events: ("line", text) or ("error", gateway_code)."""
        events: List[Tuple[str, str]] = []
        for byte in data:
            if self._discarding:
                if byte == 0x0A:
                    self._discarding = False
                continue
            if byte == 0x0A:
                raw = bytes(self._buf)
                self._buf.clear()
                if raw.endswith(b"\r"):
                    raw = raw[:-1]
                try:
                    events.append(("line", raw.decode("ascii")))
                except UnicodeDecodeError:
                    events.append(("error", "GW_BAD_JSON"))
                continue
            if not self._buf:
                self._started = self.clock()
            self._buf.append(byte)
            if len(self._buf) > self.max_content:
                self._buf.clear()
                self._discarding = True
                events.append(("error", "GW_LINE_TOO_LONG"))
        return events

    def check_timeout(self) -> List[Tuple[str, str]]:
        if self._buf and self.clock() - self._started > self.timeout:
            self._buf.clear()
            return [("error", "GW_LINE_TIMEOUT")]
        return []


def _line(**fields) -> str:
    """Gateway -> device line: fixed key order (insertion order), no whitespace."""
    return json.dumps(fields, separators=(",", ":"))


def error_line(for_: str, code: str, seq: int = 0) -> str:
    return _line(type="ERROR", **{"for": for_}, code=code, seq=seq)


class Gateway:
    """Protocol logic for one serial port (one device). Thread-confined: use from one thread."""

    def __init__(self, http: httpx.Client, base_url: str = "", logger: Optional[logging.Logger] = None,
                 replay_after: Optional[int] = None, tamper_after: Optional[int] = None):
        """`http` should be created with timeout=HTTP_TIMEOUT_S (see make_http_client).
        `replay_after=N`: run one operator replay test right after the Nth ACKed reading.
        `tamper_after=N`: tamper with the reading that follows the Nth ACKed reading."""
        self.http = http
        self.base_url = base_url.rstrip("/")
        self.log = logger or log
        self._token: Optional[str] = None   # bearer token: never sent over UART, never logged
        self._session_id: Optional[str] = None
        # Operator replay test (docs/PROTOCOL.md 7.6): a copy of the last READING body
        # forwarded in the current session, re-sent unchanged on demand. Never re-signed.
        self._last_reading: Optional[dict] = None
        self._replay_requested = threading.Event()  # set from the console thread
        self.replay_after = replay_after
        self._acks = 0
        self.last_replay_result: Optional[str] = None
        # Operator tamper test (docs/PROTOCOL.md 7.7): alters the NEXT device reading.
        self._tamper_armed = threading.Event()  # set from the console thread
        self.tamper_after = tamper_after
        self.last_tamper_result: Optional[str] = None

    # -- session state -----------------------------------------------------------------
    def reset_session(self, reason: str) -> None:
        if self._token:
            self.log.info("SESSION dropped (%s); token %s...", reason, self._token[:12])
        self._token = None
        self._session_id = None
        self._last_reading = None

    @property
    def has_session(self) -> bool:
        return self._token is not None

    # -- HTTP --------------------------------------------------------------------------
    def _post(self, path: str, body: dict, token: Optional[str] = None):
        headers = {"X-Device-Session-Token": token} if token else {}
        try:
            resp = self.http.post(self.base_url + path, json=body, headers=headers)
        except httpx.TimeoutException:
            self.log.warning("HTTP POST %s -> timeout", path)
            return None, "GW_BACKEND_TIMEOUT"
        except httpx.TransportError as exc:
            self.log.warning("HTTP POST %s -> unreachable (%s)", path, type(exc).__name__)
            return None, "GW_BACKEND_UNREACHABLE"
        self.log.info("HTTP POST %s -> %s", path, resp.status_code)
        return resp, None

    @staticmethod
    def _reason(resp) -> str:
        if resp.status_code == 422:
            return "GW_MALFORMED"
        try:
            body = resp.json()
        except ValueError:
            body = {}
        if isinstance(body, dict):
            if isinstance(body.get("reason_code"), str):
                return body["reason_code"]
            match = _REASON_RE.search(str(body.get("detail", "")))
            if match:
                return match.group(1)
        return f"GW_HTTP_{resp.status_code}"

    # -- one line in, at most one line out ------------------------------------------------
    def handle_line(self, text: str) -> Optional[str]:
        if not text.strip():
            return None
        if text.startswith("#"):
            self.log.info("DEBUG %s", text)
            return None
        self.log.info("RX %s", text)
        try:
            msg = json.loads(text)
        except ValueError:
            return self._tx(error_line("LINE", "GW_BAD_JSON"))
        if not isinstance(msg, dict):
            return self._tx(error_line("LINE", "GW_BAD_JSON"))

        kind = msg.get("type")
        body = {k: v for k, v in msg.items() if k != "type"}
        if kind == "HELLO":
            return self._tx(self._hello(body))
        if kind == "EVIDENCE":
            return self._tx(self._evidence(body))
        if kind == "READING":
            return self._tx(self._reading(body))
        return self._tx(error_line("LINE", "GW_UNKNOWN_TYPE"))

    def _tx(self, line: str) -> str:
        self.log.info("TX %s", line)
        return line

    def _hello(self, body: dict) -> str:
        self.reset_session("HELLO")
        if body.get("proto") not in (None, PROTO):
            self.log.warning("HELLO with unexpected proto %r", body.get("proto"))
        resp, err = self._post("/api/authentication/challenge", {"device_id": body.get("device_id")})
        if err:
            return error_line("HELLO", err)
        if resp.status_code != 200:
            # /challenge answers 404 / 403 with a plain message (no reason code).
            known = {404: "ERR_UNKNOWN_DEVICE", 403: "ERR_DEVICE_REVOKED"}
            return error_line("HELLO", known.get(resp.status_code) or self._reason(resp))
        ch = resp.json()
        return _line(type="CHALLENGE", nonce=ch["nonce"], ttl=int(ch["ttl_seconds"]), time=int(ch["created_at"]))

    def _evidence(self, body: dict) -> str:
        resp, err = self._post("/api/authentication/verify", body)
        if err:
            return error_line("EVIDENCE", err)
        data = resp.json() if resp.status_code in (200, 401) else {}
        if resp.status_code == 200 and data.get("authenticated") and data.get("session_id"):
            self._token = data["session_token"]
            self._session_id = data["session_id"]
            expires_in = max(0, int(round(data["session_expires_at"] - time.time())))
            self.log.info("SESSION stored: id %s, token %s...", self._session_id, self._token[:12])
            return _line(type="SESSION", session_id=self._session_id, expires_in=expires_in)
        return error_line("EVIDENCE", self._reason(resp))

    def _reading(self, body: dict) -> str:
        seq = body.get("seq") if isinstance(body.get("seq"), int) and not isinstance(body.get("seq"), bool) else 0
        token = self._token
        tampered = False
        if self._tamper_armed.is_set():
            self._tamper_armed.clear()
            body, tampered = self._apply_tamper(body, seq)
        self._last_reading = copy.deepcopy(body)
        resp, err = self._post("/api/sensor/readings", body, token=token)
        if err:
            result, reply = err, error_line("READING", err, seq)
        elif resp.status_code == 200:
            self._acks += 1
            if self.replay_after is not None and self._acks == self.replay_after:
                self._replay_requested.set()  # runs after the ACK has been written
            if self.tamper_after is not None and self._acks == self.tamper_after:
                self._tamper_armed.set()      # applies to the device's next reading
            result, reply = "ACCEPTED", _line(type="ACK", seq=seq)
        elif resp.status_code == 401 and token is None:
            # Forwarded without a token (no login yet, or gateway restarted): the server
            # rejected and logged it; tell the device which rule applies.
            result = "ERR_MISSING_SESSION_TOKEN"
            reply = error_line("READING", result, seq)
        else:
            result = self._reason(resp)
            reply = error_line("READING", result, seq)
        if tampered:
            self._log_tamper_result(result)
        return reply

    # -- operator tamper test -----------------------------------------------------------
    def request_tamper(self) -> None:
        """Thread-safe: alter the NEXT reading from the device (once)."""
        self._tamper_armed.set()
        self.log.warning("OPERATOR TAMPER TEST: armed; the next READING from the device will be "
                         "altered by +%.2f C before forwarding", TAMPER_DELTA_CENTI / 100)

    def _apply_tamper(self, body: dict, seq: int):
        """Change temperature_centi_c WITHOUT re-signing (the gateway holds no key)."""
        before = body.get("temperature_centi_c")
        if not isinstance(before, int) or isinstance(before, bool):
            self.log.warning("OPERATOR TAMPER TEST: READING seq %s has no integer temperature_centi_c; "
                             "forwarded unchanged", seq)
            return body, False
        after = before + TAMPER_DELTA_CENTI
        if after > TEMP_CENTI_MAX:  # stay inside the accepted range so the body is still well-formed
            after = before - TAMPER_DELTA_CENTI
        altered = dict(body)
        altered["temperature_centi_c"] = after
        self.log.warning("OPERATOR TAMPER TEST: READING seq %s temperature_centi_c %d -> %d "
                         "(%.2f C -> %.2f C); signature left as the device made it (NOT re-signed; "
                         "the gateway cannot sign)", seq, before, after, before / 100, after / 100)
        return altered, True

    def _log_tamper_result(self, result: str) -> None:
        self.last_tamper_result = result
        if result == "ERR_INVALID_TELEMETRY_SIGNATURE":
            self.log.warning("OPERATOR TAMPER TEST: server answered %s: rejected as expected; "
                             "the device gets the ERROR and continues", result)
        elif result == "ACCEPTED":
            self.log.error("OPERATOR TAMPER TEST: UNEXPECTED: server ACCEPTED the tampered reading")
        else:
            self.log.warning("OPERATOR TAMPER TEST: rejected with %s (expected ERR_INVALID_TELEMETRY_SIGNATURE)",
                             result)

    # -- operator replay test ----------------------------------------------------------
    def request_replay(self) -> None:
        """Thread-safe: ask the serve loop to run one operator replay test."""
        self._replay_requested.set()

    def operator_replay(self) -> Optional[str]:
        """Re-send the last forwarded READING body, unchanged, to the server.

        Demonstrates the server's replay protection on real-board traffic. The gateway
        does not sign or modify anything; it re-sends the exact body it forwarded before.
        Nothing is written to the device. Returns the server's reason code, "ACCEPTED",
        a gateway error code, or None when there was nothing to replay.
        """
        body = self._last_reading
        if body is None:
            self.log.warning("OPERATOR REPLAY TEST: nothing to replay "
                             "(no READING forwarded in the current session)")
            return None
        self.log.warning("OPERATOR REPLAY TEST: re-sending last READING seq %s unchanged "
                         "(same body and signature; the gateway does not sign)", body.get("seq"))
        resp, err = self._post("/api/sensor/readings", copy.deepcopy(body), token=self._token)
        if err:
            result = err
        elif resp.status_code == 200:
            result = "ACCEPTED"
        else:
            result = self._reason(resp)
        self.last_replay_result = result
        if result == "ERR_SEQUENCE_REPLAYED":
            self.log.warning("OPERATOR REPLAY TEST: server answered %s %s: rejected as expected",
                             resp.status_code, result)
        elif result == "ACCEPTED":
            self.log.error("OPERATOR REPLAY TEST: UNEXPECTED: server ACCEPTED the replayed reading")
        else:
            self.log.warning("OPERATOR REPLAY TEST: rejected with %s (expected ERR_SEQUENCE_REPLAYED)",
                             result)
        return result

    # -- byte-stream loop -------------------------------------------------------------
    def serve(self, port, stop: threading.Event, assembler: Optional[LineAssembler] = None) -> None:
        """Read lines from `port` and answer them until `stop` is set or the port fails."""
        asm = assembler or LineAssembler()
        while not stop.is_set():
            data = port.read(256)
            events = asm.feed(data) + asm.check_timeout()
            for kind, value in events:
                if kind == "line":
                    reply = self.handle_line(value)
                else:
                    self.log.warning("LINE dropped: %s", value)
                    reply = self._tx(error_line("LINE", value))
                if reply is not None:
                    port.write((reply + "\n").encode("ascii"))
            # Between requests only, on this thread: the device never sees the replay.
            if self._replay_requested.is_set():
                self._replay_requested.clear()
                self.operator_replay()


CONSOLE_HELP = ("gateway console: r + Enter = OPERATOR REPLAY TEST (re-send the last READING); "
                "t + Enter = OPERATOR TAMPER TEST (alter the next READING by +10.00 C, not re-signed)")


def console_loop(gw: "Gateway", stream=None, out=None) -> None:
    """Operator console on stdin: "r" + Enter requests a replay test, "t" + Enter a tamper test."""
    import sys
    stream = stream or sys.stdin
    out = out or sys.stdout
    print(CONSOLE_HELP, file=out, flush=True)
    for raw in stream:
        cmd = raw.strip().lower()
        if cmd == "r":
            gw.request_replay()
        elif cmd == "t":
            gw.request_tamper()
        elif cmd:
            print(CONSOLE_HELP, file=out, flush=True)


def make_http_client() -> httpx.Client:
    return httpx.Client(timeout=HTTP_TIMEOUT_S)


def run_serial(port_name: str, backend: str, stop: Optional[threading.Event] = None,
               replay_after: Optional[int] = None, console: bool = True,
               tamper_after: Optional[int] = None) -> None:  # pragma: no cover
    """Real-port loop with reconnect: on any port error, wait 2 s and reopen.
    A reopened port starts with no session (the device may have rebooted)."""
    from gateway.transport import open_serial
    stop = stop or threading.Event()
    with make_http_client() as http:
        gw = Gateway(http, backend, replay_after=replay_after, tamper_after=tamper_after)
        if console:
            threading.Thread(target=console_loop, args=(gw,), daemon=True).start()
        while not stop.is_set():
            try:
                port = open_serial(port_name)
            except RuntimeError:
                raise
            except Exception as exc:  # serial.SerialException and OS errors
                log.warning("cannot open %s (%s); retrying in %.0f s", port_name, exc, RECONNECT_DELAY_S)
                stop.wait(RECONNECT_DELAY_S)
                continue
            log.info("serial %s open (115200 8N1)", port_name)
            gw.reset_session("port opened")
            try:
                gw.serve(port, stop)
            except Exception as exc:
                log.warning("serial %s lost (%s); reconnecting", port_name, exc)
            finally:
                try:
                    port.close()
                except Exception:
                    pass
            stop.wait(RECONNECT_DELAY_S)


def main() -> None:  # pragma: no cover
    ap = argparse.ArgumentParser(description="UART_V1 gateway (serial <-> HTTP). Forwards only; never signs.")
    ap.add_argument("--port", required=True, help="serial port, e.g. COM5 or /dev/ttyUSB0")
    ap.add_argument("--backend", default="http://127.0.0.1:8000")
    ap.add_argument("--log", default="gateway.log", help="log file (every exchange; token never logged)")
    ap.add_argument("--replay-after", type=int, metavar="N",
                    help="OPERATOR REPLAY TEST: re-send the Nth ACKed reading once, right after its ACK")
    ap.add_argument("--tamper-after", type=int, metavar="N",
                    help="OPERATOR TAMPER TEST: alter the reading after the Nth ACK by +10.00 C (not re-signed)")
    ap.add_argument("--no-console", action="store_true", help="do not read operator commands from stdin")
    args = ap.parse_args()
    for name in ("replay_after", "tamper_after"):
        if getattr(args, name) is not None and getattr(args, name) < 1:
            ap.error("--%s must be >= 1" % name.replace("_", "-"))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.FileHandler(args.log), logging.StreamHandler()])
    try:
        run_serial(args.port, args.backend, replay_after=args.replay_after, console=not args.no_console,
                   tamper_after=args.tamper_after)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":  # pragma: no cover
    main()
