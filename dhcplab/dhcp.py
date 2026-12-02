"""Minimal DHCPv4 wire codec (RFC 2131 / 2132 subset).

Only DHCPDISCOVER and DHCPOFFER are encoded/decoded: enough to carry BOOTP
headers, the magic cookie and the options this lab needs.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

BOOTP_MAGIC = b"\x63\x82\x53\x63"
BOOTREQUEST = 1
BOOTREPLY = 2

DHCPDISCOVER = 1
DHCPOFFER = 2

# DHCP option codes
OPT_PAD = 0
OPT_SUBNET_MASK = 1
OPT_ROUTER = 3
OPT_DOMAIN_NAME_SERVER = 6
OPT_REQUESTED_IP = 50
OPT_LEASE_TIME = 51
OPT_DHCP_MESSAGE_TYPE = 53
OPT_SERVER_IDENTIFIER = 54
OPT_RENEWAL_TIME = 58
OPT_CLIENT_IDENTIFIER = 61
OPT_END = 255

# BOOTP flag: broadcast the reply to all clients.
BROADCAST_FLAG = 0x8000

HEADER = struct.Struct("!BBBBIHHIIII16s64s128s")


class DHCPCodecError(ValueError):
    """Raised when a packet cannot be parsed as a DHCPv4 message."""


@dataclass
class DHCPMessage:
    op: int
    xid: int
    secs: int = 0
    flags: int = 0
    ciaddr: str = "0.0.0.0"
    yiaddr: str = "0.0.0.0"
    siaddr: str = "0.0.0.0"
    giaddr: str = "0.0.0.0"
    chaddr: bytes = b""
    sname: bytes = b""
    file: bytes = b""
    options: dict[int, bytes] = field(default_factory=dict)
    raw: bytes = b""

    @property
    def message_type(self) -> int | None:
        raw = self.options.get(OPT_DHCP_MESSAGE_TYPE)
        if not raw or len(raw) != 1:
            return None
        return raw[0]

    @property
    def client_identifier(self) -> bytes | None:
        return self.options.get(OPT_CLIENT_IDENTIFIER)

    def option_ip(self, code: int) -> str | None:
        raw = self.options.get(code)
        if not raw or len(raw) != 4:
            return None
        return str(ipaddress.IPv4Address(raw))


def _ip_bytes(value: str) -> bytes:
    return ipaddress.IPv4Address(value).packed


def _ip_str(value: bytes) -> str:
    return str(ipaddress.IPv4Address(value))


def _ip_int(value: str) -> int:
    return int(ipaddress.IPv4Address(value))


@dataclass
class LeaseGrant:
    """The nine-or-so fields an OFFER carries for a request."""

    yiaddr: str
    subnet_mask: str
    routers: list[str]
    dns: list[str]
    lease_time: int
    renewal_time: int
    server_id: str


def _merge_options(data: bytes) -> dict[int, bytes]:
    if not data:
        return {}
    options: dict[int, bytes] = {}
    i = 0
    while i < len(data):
        code = data[i]
        i += 1
        if code == OPT_PAD:
            continue
        if code == OPT_END:
            break
        if i >= len(data):
            raise DHCPCodecError("truncated option length")
        length = data[i]
        i += 1
        if i + length > len(data):
            raise DHCPCodecError(f"truncated option {code}")
        options[code] = data[i : i + length]
        i += length
    return options


def encode_option(code: int, value: bytes) -> bytes:
    # DHCP option payloads are single-byte length; the encodings used here
    # (message type, addresses, ASCII ids) all fit.
    if len(value) > 255:
        raise DHCPCodecError(f"option {code} too long")
    return bytes([code, len(value)]) + value


def decode_packet(data: bytes) -> DHCPMessage:
    """Decode a BOOTP-framed DHCPv4 packet (8-byte UDP payload starts here)."""
    if len(data) < HEADER.size:
        raise DHCPCodecError("packet shorter than BOOTP header")
    (
        op,
        htype,
        hlen,
        hops,
        xid,
        secs,
        flags,
        ciaddr,
        yiaddr,
        siaddr,
        giaddr,
        chaddr,
        sname,
        file,
    ) = HEADER.unpack_from(data, 0)
    if htype != 1 or hlen not in (0, 6, 16):
        raise DHCPCodecError(f"unsupported htype/hlen {htype}/{hlen}")
    tail = data[HEADER.size:]
    if tail.startswith(BOOTP_MAGIC):
        tail = tail[len(BOOTP_MAGIC):]
    elif tail.startswith(b"\x00\x00\x00\x00"):
        # Pre-RFC 2131 BOOTP vendor payload; no DHCP options.
        tail = b""
    else:
        raise DHCPCodecError("missing DHCP magic cookie")
    return DHCPMessage(
        op=op,
        xid=xid,
        secs=secs,
        flags=flags,
        ciaddr=_ip_str(ciaddr),
        yiaddr=_ip_str(yiaddr),
        siaddr=_ip_str(siaddr),
        giaddr=_ip_str(giaddr),
        chaddr=chaddr[:hlen] if hlen else b"",
        sname=sname,
        file=file,
        options=_merge_options(tail),
        raw=data,
    )


def encode_discover(
    *,
    xid: int,
    chaddr: bytes,
    client_id: bytes,
    requested_ip: str | None = None,
    broadcast: bool = True,
    giaddr: str = "0.0.0.0",
) -> bytes:
    if len(chaddr) != 6:
        raise DHCPCodecError("lab only emits Ethernet (6-byte) chaddr")
    flags = BROADCAST_FLAG if broadcast else 0
    header = HEADER.pack(
        BOOTREQUEST,
        1,
        6,
        0,
        xid,
        0,
        flags,
        0,
        0,
        0,
        _ip_int(giaddr),
        chaddr,
        b"",
        b"",
    )
    options: dict[int, bytes] = {
        OPT_DHCP_MESSAGE_TYPE: bytes([DHCPDISCOVER]),
        OPT_CLIENT_IDENTIFIER: client_id,
    }
    if requested_ip is not None:
        options[OPT_REQUESTED_IP] = _ip_bytes(requested_ip)
    return _build(header, options)


def _build(header: bytes, options: dict[int, bytes]) -> bytes:
    parts = [header, BOOTP_MAGIC]
    for code, value in options.items():
        parts.append(encode_option(code, value))
    parts.append(bytes([OPT_END]))
    return b"".join(parts)


def encode_offer(
    *,
    xid: int,
    chaddr: bytes,
    client_id: bytes,
    grant: LeaseGrant,
    giaddr: str = "0.0.0.0",
) -> bytes:
    if len(chaddr) != 6:
        raise DHCPCodecError("lab only emits Ethernet (6-byte) chaddr")
    header = HEADER.pack(
        BOOTREPLY,
        1,
        6,
        0,
        xid,
        0,
        BROADCAST_FLAG,
        0,
        _ip_int(grant.yiaddr),
        _ip_int(grant.server_id),
        _ip_int(giaddr),
        chaddr,
        b"",
        b"",
    )
    options: dict[int, bytes] = {
        OPT_DHCP_MESSAGE_TYPE: bytes([DHCPOFFER]),
        OPT_SERVER_IDENTIFIER: _ip_bytes(grant.server_id),
        OPT_LEASE_TIME: struct.pack("!I", grant.lease_time),
        OPT_SUBNET_MASK: _ip_bytes(grant.subnet_mask),
    }
    if grant.routers:
        options[OPT_ROUTER] = b"".join(_ip_bytes(r) for r in grant.routers)
    if grant.dns:
        options[OPT_DOMAIN_NAME_SERVER] = b"".join(_ip_bytes(d) for d in grant.dns)
    if grant.renewal_time:
        options[OPT_RENEWAL_TIME] = struct.pack("!I", grant.renewal_time)
    if client_id:
        options[OPT_CLIENT_IDENTIFIER] = client_id
    return _build(header, options)
