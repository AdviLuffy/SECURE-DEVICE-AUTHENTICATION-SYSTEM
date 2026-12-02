"""Byte transports for the UART_V1 link.

A "port" is anything with serial-like methods:
    read(size) -> bytes   (returns b"" when nothing arrived within the port's timeout)
    write(data: bytes) -> None
    close() -> None
pyserial's Serial (opened with a read timeout) already satisfies this. PipePort gives an
in-process, full-duplex pair with the same semantics, so the whole device <-> gateway
chain can run and be tested without a board, a COM port or pyserial.
"""

import queue
import threading


class PipePort:
    """One end of an in-process full-duplex byte pipe."""

    def __init__(self, rx: "queue.Queue[bytes]", tx: "queue.Queue[bytes]", timeout: float = 0.05):
        self._rx = rx
        self._tx = tx
        self._buf = bytearray()
        self.timeout = timeout
        self._closed = threading.Event()
        self.written = bytearray()  # everything this end has written (for tests/inspection)

    def read(self, size: int = 1) -> bytes:
        if not self._buf:
            try:
                self._buf.extend(self._rx.get(timeout=self.timeout))
            except queue.Empty:
                return b""
        while len(self._buf) < size:
            try:
                self._buf.extend(self._rx.get_nowait())
            except queue.Empty:
                break
        out, self._buf = bytes(self._buf[:size]), self._buf[size:]
        return out

    def write(self, data: bytes) -> None:
        if self._closed.is_set():
            raise OSError("port closed")
        self.written.extend(data)
        self._tx.put(bytes(data))

    def close(self) -> None:
        self._closed.set()


def pipe_pair(timeout: float = 0.05):
    """Return (device_end, gateway_end) connected back to back."""
    a_to_b: "queue.Queue[bytes]" = queue.Queue()
    b_to_a: "queue.Queue[bytes]" = queue.Queue()
    return PipePort(b_to_a, a_to_b, timeout), PipePort(a_to_b, b_to_a, timeout)


def open_serial(port_name: str, baudrate: int = 115200, timeout: float = 0.1):
    """Open a real serial port (115200 8N1, no flow control). Needs pyserial."""
    try:
        import serial  # imported lazily: only real COM ports need pyserial
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise RuntimeError(
            "pyserial is not installed; it is only needed for a real serial port "
            "(pip install pyserial). The in-process pipe needs nothing extra."
        ) from exc
    return serial.Serial(port_name, baudrate=baudrate, bytesize=8, parity="N", stopbits=1,
                         timeout=timeout, xonxoff=False, rtscts=False, dsrdtr=False)
