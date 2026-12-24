"""Unit tests for the F2 flasher-chain fixes in tools/owner_reflash.py.

No device, no cloud account, no network: everything here is pure functions,
a tmp_path container built by build_m3_openbeken_image, and a fake in-memory
socket. Nothing here calls socket.create_connection against a real address.
"""
import json
import socket
import struct
from types import SimpleNamespace

import pytest

import build_m3_openbeken_image as bm
import lpv35
import owner_reflash


def _build_valid_container(tmp_path, app=None):
    app = app if app is not None else bytes([i % 251 for i in range(2048)])
    blob = bm.build_container(app)
    path = tmp_path / "image.bin"
    path.write_bytes(blob)
    return path, app


def _base_run_args(tmp_path):
    path, _ = _build_valid_container(tmp_path)
    return SimpleNamespace(
        host="10.0.0.5", port=owner_reflash.DEFAULT_PORT, localkey="00" * 16,
        localkey_file=None, image=str(path), version="1.0.0", channel="0",
        patch_magic=False, mode="gcm", start_seq=1, serve=None, dry_run=False,
        timeout=8.0, wait=300.0, max_chunks=None, confirm_max_chunks_risk=False,
        yes=True, filehmac="ab" * 32, auto_hmac=None,
    )


# --------------------------------------------------------------------------
# R15: warn_xz_params must parse the block header's size fields, not assume
# the filter list starts right after the two block-header bytes.
# --------------------------------------------------------------------------

def _xz_vli(value):
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _build_xz_slice(dict_props_byte, with_size_fields):
    """A syntactically-plausible xz stream (stream header + one block header)
    carrying one LZMA2 filter, optionally preceded by Compressed-Size /
    Uncompressed-Size VLI fields the way a multi-threaded `xz -T N` writes
    them. warn_xz_params() never looks past the block header, so the
    block/index/footer that would make this byte-for-byte spec-complete are
    not needed.
    """
    stream_header = owner_reflash.XZ_MAGIC + b"\x00\x01" + b"\x00" * 4  # check=CRC32
    assert len(stream_header) == owner_reflash.XZ_STREAM_HEADER_LEN

    flags = 0x00  # 1 filter
    fields = b""
    if with_size_fields:
        flags |= 0x40 | 0x80
        fields = _xz_vli(12345) + _xz_vli(23456)
    filt = _xz_vli(owner_reflash.XZ_FILTER_LZMA2) + _xz_vli(1) + bytes([dict_props_byte])

    content = bytes([flags]) + fields + filt
    raw_len = 1 + len(content) + 4  # size byte + content + crc32
    pad = (-raw_len) % 4
    total = raw_len + pad
    size_byte = total // 4 - 1
    block_header = bytes([size_byte]) + content + b"\x00" * pad + b"\x00\x00\x00\x00"
    return stream_header + block_header


def test_warn_xz_params_accepts_known_good_shape_with_size_fields():
    xz = _build_xz_slice(dict_props_byte=0, with_size_fields=True)  # dict_size 4096
    data = b"\x00" * owner_reflash.XZ_OFFSET + xz
    assert owner_reflash.warn_xz_params(data) == []


def test_warn_xz_params_flags_oversized_dict_behind_size_fields():
    # dict_props_byte 28 -> 64 MiB (see _lzma2_dict_size). Reproduces R15: a
    # multi-threaded xz writes the Compressed-/Uncompressed-Size VLI fields
    # before the filter list; the pre-fix parser assumed the filter list
    # started right after the two block-header bytes, misread these VLI
    # fields as the filter id/props, found no LZMA2 filter at all, and
    # silently reported zero problems for a 64 MiB dictionary nowhere near
    # the device's 4 KiB ring buffer.
    xz = _build_xz_slice(dict_props_byte=28, with_size_fields=True)
    data = b"\x00" * owner_reflash.XZ_OFFSET + xz
    problems = owner_reflash.warn_xz_params(data)
    assert problems, "a 64 MiB dict_size behind size fields must be flagged"
    assert any("dict_size" in p for p in problems)


def test_warn_xz_params_flags_missing_lzma2_filter():
    # A filter list with no LZMA2 filter at all must be flagged, not silently
    # passed just because nothing matched 0x21.
    xz = bytearray(_build_xz_slice(dict_props_byte=0, with_size_fields=False))
    # Overwrite the filter id (right after the one flags byte) with something
    # that is not LZMA2 (0x03 == FILTER_DELTA).
    flags_off = owner_reflash.XZ_STREAM_HEADER_LEN + 1
    xz[flags_off + 1] = 0x03
    data = b"\x00" * owner_reflash.XZ_OFFSET + bytes(xz)
    problems = owner_reflash.warn_xz_params(data)
    assert any("LZMA2" in p for p in problems)


# --------------------------------------------------------------------------
# R5 / R4-shared: validate_container, shared with ota_flash.py's preflight.
# --------------------------------------------------------------------------

def test_validate_container_accepts_a_real_container(tmp_path):
    _, app = _build_valid_container(tmp_path)
    blob = bm.build_container(app)
    got = owner_reflash.validate_container(blob)
    assert got == app


def test_validate_container_rejects_bad_bin_start_addr(tmp_path):
    _, app = _build_valid_container(tmp_path)
    blob = bytearray(bm.build_container(app))
    struct.pack_into("<I", blob, 0x1C, 0x41)  # not 0x40
    with pytest.raises(SystemExit):
        owner_reflash.validate_container(bytes(blob))


def test_validate_container_rejects_oversized_dict(tmp_path, monkeypatch):
    # Force build_container to use a 64 MiB LZMA2 dictionary instead of the
    # device-proven 4096, and confirm validate_container refuses it rather
    # than sending it (this is the same bug warn_xz_params is tested against
    # above, exercised end-to-end through the real container builder).
    app = bytes([i % 251 for i in range(512)])
    bad_filters = [{"id": __import__("lzma").FILTER_LZMA2, "dict_size": 64 * 1024 * 1024}]
    monkeypatch.setattr(bm, "BARE_XZ_FILTERS", bad_filters)
    blob = bm.build_container(app)
    with pytest.raises(SystemExit):
        owner_reflash.validate_container(blob)


# --------------------------------------------------------------------------
# R16: FrameReceiver must buffer across recv() calls, not treat each recv()
# as exactly one frame.
# --------------------------------------------------------------------------

class _QueueSocket:
    """A fake socket whose recv() returns pre-queued byte strings, raising
    socket.timeout once the queue is empty."""

    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.sent = []

    def settimeout(self, t):
        pass

    def recv(self, n):
        if not self.chunks:
            raise socket.timeout()
        return self.chunks.pop(0)

    def sendall(self, data):
        self.sent.append(data)

    def close(self):
        pass


def test_frame_receiver_splits_two_frames_in_one_recv():
    f1 = lpv35.build_frame(lpv35.CMD_HEARTBEAT, b"one", seq=1, mode=lpv35.MODE_PLAIN)
    f2 = lpv35.build_frame(lpv35.CMD_HEARTBEAT, b"two", seq=2, mode=lpv35.MODE_PLAIN)
    sock = _QueueSocket([f1 + f2])
    recv = owner_reflash.FrameReceiver(sock)
    assert recv.recv_frame(1.0) == f1
    assert recv.recv_frame(1.0) == f2


def test_frame_receiver_reassembles_a_frame_split_across_two_recvs():
    f1 = lpv35.build_frame(lpv35.CMD_HEARTBEAT, b"hello world", seq=1, mode=lpv35.MODE_PLAIN)
    mid = len(f1) // 2
    sock = _QueueSocket([f1[:mid], f1[mid:]])
    recv = owner_reflash.FrameReceiver(sock)
    assert recv.recv_frame(1.0) == f1


def test_frame_receiver_returns_none_on_timeout_with_no_data():
    sock = _QueueSocket([])
    recv = owner_reflash.FrameReceiver(sock)
    assert recv.recv_frame(0.01) is None


def test_frame_receiver_raises_on_close():
    sock = _QueueSocket([b""])  # recv() returning b"" == socket closed
    recv = owner_reflash.FrameReceiver(sock)
    with pytest.raises(OSError):
        recv.recv_frame(1.0)


# --------------------------------------------------------------------------
# R6: answer_ota_data's timeout must be an IDLE timeout, reset per chunk
# request, not one fixed deadline for the whole transfer.
# --------------------------------------------------------------------------

def test_idle_timeout_resets_on_progress(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(owner_reflash.time, "time", lambda: clock[0])

    image = b"A" * 512
    session_key = b"\x11" * 16

    def req_frame(offset, seq):
        # peek()/strip_retcode() always eats a leading 4-byte field (the
        # same shape a device reply carries) before handing back `body` --
        # true for a real 0x1B chunk request too, which is why
        # answer_ota_data() reads `info["body"]` rather than the raw
        # payload. Match that shape here.
        body = b"\x00\x00\x00\x00" + json.dumps(
            {"file_offset": offset, "data_block_len": 256}).encode()
        return lpv35.build_frame(lpv35.CMD_OTA_DATA, body, seq=seq, key=session_key, mode="gcm")

    frames = [req_frame(0, 10), req_frame(256, 11)]

    class SlowSocket:
        def __init__(self):
            self.frames = list(frames)
            self.sent = []

        def settimeout(self, t):
            pass

        def recv(self, n):
            if self.frames:
                clock[0] += 5.0  # 5s of simulated gap before each request "arrives"
                return self.frames.pop(0)
            clock[0] += 9.0  # then go idle past the 8s idle timeout
            raise socket.timeout()

        def sendall(self, data):
            self.sent.append(data)

    sock = SlowSocket()
    status, _seq = owner_reflash.answer_ota_data(
        sock, session_key, image, "gcm", seq=1, idle_timeout=8.0, max_chunks=None)

    assert status == "timeout"
    # Both requests were answered despite >10s having elapsed in total --
    # a single FIXED 8s deadline for the whole transfer could not have
    # covered that, but each individual gap (5s) is under the 8s idle
    # timeout, so progress keeps it alive. This is the truncation R6 exists
    # to prevent.
    assert len(sock.sent) == 2


# --------------------------------------------------------------------------
# R2: --max-chunks on a live run must refuse without the risk-confirm flag.
# R5: --yes, the --wait floor, and a real fileHmac are required on a live run.
# R20: localKey must be resolvable without a CLI argument.
# --------------------------------------------------------------------------

def test_cmd_run_refuses_live_without_yes(tmp_path):
    a = _base_run_args(tmp_path)
    a.yes = False
    with pytest.raises(SystemExit):
        owner_reflash.cmd_run(a)


def test_cmd_run_refuses_short_wait(tmp_path):
    a = _base_run_args(tmp_path)
    a.wait = 10.0
    with pytest.raises(SystemExit):
        owner_reflash.cmd_run(a)


def test_cmd_run_refuses_max_chunks_without_confirm(tmp_path):
    a = _base_run_args(tmp_path)
    a.max_chunks = 1
    a.confirm_max_chunks_risk = False
    with pytest.raises(SystemExit):
        owner_reflash.cmd_run(a)


def test_cmd_run_allows_max_chunks_with_confirm_in_dry_run(tmp_path):
    # --max-chunks is never gated in a dry run (nothing is sent either way);
    # confirming that here pins down that the gate is about a LIVE run, not
    # about --max-chunks itself.
    a = _base_run_args(tmp_path)
    a.dry_run = True
    a.max_chunks = 1
    a.confirm_max_chunks_risk = False
    assert owner_reflash.cmd_run(a) == 0


def test_cmd_run_refuses_placeholder_hmac_on_live_run(tmp_path):
    a = _base_run_args(tmp_path)
    a.filehmac = None
    a.auto_hmac = None
    with pytest.raises(SystemExit):
        owner_reflash.cmd_run(a)


def test_cmd_run_refuses_missing_localkey(tmp_path, monkeypatch):
    monkeypatch.delenv("OBK_LOCALKEY", raising=False)
    a = _base_run_args(tmp_path)
    a.localkey = None
    with pytest.raises(SystemExit):
        owner_reflash.cmd_run(a)


def test_cmd_run_resolves_localkey_from_env(tmp_path, monkeypatch):
    # Reaches the (mocked-out) network step, proving OBK_LOCALKEY alone was
    # enough -- no --localkey argument needed.
    monkeypatch.setenv("OBK_LOCALKEY", "11" * 16)
    a = _base_run_args(tmp_path)
    a.localkey = None
    a.dry_run = True
    assert owner_reflash.cmd_run(a) == 0


# --------------------------------------------------------------------------
# R32: a refused 0x1A reply must stop the run, not fall through to waiting
# out the whole --wait budget for chunk requests that will never come.
# --------------------------------------------------------------------------

def test_cmd_run_aborts_on_refused_ota_start(tmp_path, monkeypatch):
    a = _base_run_args(tmp_path)
    session_key = b"\x22" * 16

    monkeypatch.setattr(
        owner_reflash, "lan_handshake",
        lambda sock, localkey, mode=None, start_seq=None, receiver=None: session_key)

    refusal_payload = struct.pack(">I", 5) + b"refused"
    refusal_frame = lpv35.build_frame(lpv35.CMD_OTA_START, refusal_payload, seq=1,
                                      key=session_key, mode="gcm")
    fake_sock = _QueueSocket([refusal_frame])

    monkeypatch.setattr(owner_reflash.socket, "create_connection",
                        lambda *args, **kwargs: fake_sock)

    def _must_not_run(*args, **kwargs):
        raise AssertionError("must not reach answer_ota_data after a refused OTA start")

    monkeypatch.setattr(owner_reflash, "answer_ota_data", _must_not_run)

    rc = owner_reflash.cmd_run(a)
    assert rc == 1
    # Only the 0x1A request itself was sent -- no chunk replies were ever
    # attempted.
    assert len(fake_sock.sent) == 1


# --------------------------------------------------------------------------
# R17: log() must swallow a write failure once the transfer is live, but not
# before (a broken pipe before any device contact is just a broken pipe).
# --------------------------------------------------------------------------

def test_log_swallows_errors_once_transfer_is_live(monkeypatch):
    def _broken_write(*_a, **_k):
        raise OSError("broken pipe")

    monkeypatch.setattr(owner_reflash.sys.stderr, "write", _broken_write)
    owner_reflash._TRANSFER_LIVE[0] = False
    try:
        with pytest.raises(OSError):
            owner_reflash.log("before the run starts")

        owner_reflash._TRANSFER_LIVE[0] = True
        owner_reflash.log("mid-transfer -- must not raise")  # no exception
    finally:
        owner_reflash._TRANSFER_LIVE[0] = False
