"""Wire codec for the loopback UDP echo reachability probes.

A probe is a small self-describing datagram, unrelated to DHCP:

    magic "LBE1" | type | flags | probe_id(16) | nfields | TLV fields...

Every *attempt* (including an immediate retry after timeout) gets a fresh
random ``probe_id``: a late echo reply for the previous attempt can therefore
never complete the new one, because replies are matched by ``probe_id``.

Reply datagrams carry the answering network's marker so the terminal can prove
which network's echo sample answered (the two remote samples share one test IP).
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

MAGIC = b"LBE1"
ECHO_REQUEST = 1
ECHO_REPLY = 2

TAG_TARGET_IP = 1
TAG_MARKER = 2
TAG_NETWORK = 3

_HEADER = struct.Struct("!4sBB16s")  # magic, type, flags, probe_id
PROBE_ID_LEN = 16


class ProbeCodecError(ValueError):
    """Raised when a probe datagram cannot be parsed."""


@dataclass
class ProbeDatagram:
    ptype: int
    probe_id: bytes
    target_ip: str = ""
    marker: str = ""
    net_id: str = ""


def _encode_fields(fields: list[tuple[int, bytes]]) -> bytes:
    out = [bytes([len(fields)])]
    for tag, value in fields:
        if len(value) > 255:
            raise ProbeCodecError(f"probe field {tag} too long")
        out.append(bytes([tag, len(value)]))
        out.append(value)
    return b"".join(out)


def _decode_fields(data: bytes) -> dict[int, bytes]:
    if not data:
        return {}
    nfields = data[0]
    i = 1
    fields: dict[int, bytes] = {}
    for _ in range(nfields):
        if i + 2 > len(data):
            raise ProbeCodecError("truncated probe field header")
        tag, length = data[i], data[i + 1]
        i += 2
        if i + length > len(data):
            raise ProbeCodecError("truncated probe field value")
        fields[tag] = data[i : i + length]
        i += length
    if i != len(data):
        raise ProbeCodecError("trailing bytes after probe fields")
    return fields


def encode_request(probe_id: bytes, target_ip: str) -> bytes:
    if len(probe_id) != PROBE_ID_LEN:
        raise ProbeCodecError("probe_id must be 16 bytes")
    # Validate the address early; every hop treats target_ip as an IPv4 literal.
    ip = ipaddress.IPv4Address(target_ip).packed
    header = _HEADER.pack(MAGIC, ECHO_REQUEST, 0, probe_id)
    return header + _encode_fields([(TAG_TARGET_IP, ip)])


def encode_reply(probe_id: bytes, target_ip: str, marker: str, net_id: str) -> bytes:
    if len(probe_id) != PROBE_ID_LEN:
        raise ProbeCodecError("probe_id must be 16 bytes")
    ip = ipaddress.IPv4Address(target_ip).packed
    marker_b = marker.encode("utf-8")
    net_b = net_id.encode("utf-8")
    header = _HEADER.pack(MAGIC, ECHO_REPLY, 0, probe_id)
    return header + _encode_fields(
        [
            (TAG_TARGET_IP, ip),
            (TAG_MARKER, marker_b),
            (TAG_NETWORK, net_b),
        ]
    )


def decode(data: bytes) -> ProbeDatagram:
    if len(data) < _HEADER.size + 1:
        raise ProbeCodecError("probe datagram too short")
    magic, ptype, _flags, probe_id = _HEADER.unpack_from(data, 0)
    if magic != MAGIC:
        raise ProbeCodecError("bad probe magic cookie")
    if ptype not in (ECHO_REQUEST, ECHO_REPLY):
        raise ProbeCodecError(f"unknown probe type {ptype}")
    fields = _decode_fields(data[_HEADER.size :])
    raw_ip = fields.get(TAG_TARGET_IP)
    if raw_ip is None or len(raw_ip) != 4:
        raise ProbeCodecError("probe missing target_ip")
    target_ip = str(ipaddress.IPv4Address(raw_ip))
    marker = fields.get(TAG_MARKER, b"").decode("utf-8", errors="replace")
    net_id = fields.get(TAG_NETWORK, b"").decode("utf-8", errors="replace")
    return ProbeDatagram(
        ptype=ptype,
        probe_id=probe_id,
        target_ip=target_ip,
        marker=marker,
        net_id=net_id,
    )
