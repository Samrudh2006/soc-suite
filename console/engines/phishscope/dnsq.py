"""Tiny DNS client for live SPF/DMARC/MX checks (stdlib only).

Used only when ``--dns`` is passed. Builds raw queries over UDP and parses the
answer section just far enough to read TXT, MX and A records. If the resolver
is unreachable the check reports ``None`` instead of guessing.
"""

from __future__ import annotations

import random
import socket
import struct

QTYPES = {"A": 1, "MX": 15, "TXT": 16, "NS": 2, "CNAME": 5}


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        if not label:
            continue
        out += bytes([len(label)]) + label.encode("idna", errors="ignore")
    return out + b"\x00"


def _build_query(name: str, qtype: int, txid: int) -> bytes:
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    return header + _encode_name(name) + struct.pack(">HH", qtype, 1)


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels = []
    jumps = 0
    while True:
        if offset >= len(data):
            break
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack(">H", data[offset:offset + 2])[0] & 0x3FFF
            if jumps > 5:
                break
            sub, _ = _read_name(data, pointer)
            labels.append(sub)
            offset += 2
            jumps += 1
            break
        labels.append(data[offset + 1:offset + 1 + length].decode("latin-1"))
        offset += 1 + length
    return ".".join(labels), offset


def _parse_answers(data: bytes, qtype: int) -> list:
    try:
        _txid, _flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    except struct.error:
        return []
    offset = 12
    for _ in range(qdcount):
        _, offset = _read_name(data, offset)
        offset += 4
    answers = []
    for _ in range(ancount):
        _name, offset = _read_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        offset += rdlength
        if rtype != qtype:
            continue
        if rtype == 16:  # TXT
            parts, pos = [], 0
            while pos < len(rdata):
                ln = rdata[pos]
                parts.append(rdata[pos + 1:pos + 1 + ln].decode("latin-1"))
                pos += 1 + ln
            answers.append("".join(parts))
        elif rtype == 15:  # MX
            if len(rdata) > 2:
                pref = struct.unpack(">H", rdata[:2])[0]
                host, _ = _read_name(data, offset - rdlength + 2)
                answers.append((pref, host))
        elif rtype == 1:  # A
            if len(rdata) == 4:
                answers.append(socket.inet_ntoa(rdata))
    return answers


def query(name: str, qtype: str, timeout: float = 3.0) -> list | None:
    """Resolve one record type. Returns None when the lookup itself failed."""
    try:
        txid = random.randint(0, 0xFFFF)
        packet = _build_query(name, QTYPES[qtype], txid)
    except Exception:
        return None
    servers = []
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.strip().startswith("nameserver"):
                    servers.append(line.split()[1])
    except OSError:
        pass
    servers = servers or ["8.8.8.8", "1.1.1.1"]
    for server in servers[:3]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(4096)
        except OSError:
            continue
        finally:
            sock.close()
        answers = _parse_answers(data, QTYPES[qtype])
        return answers
    return None


def domain_auth_records(domain: str) -> dict:
    """SPF, DMARC and MX facts for a domain, with None meaning 'lookup failed'."""
    out: dict = {"domain": domain, "spf_record": None, "dmarc_record": None, "mx": None, "resolved": None}
    txt = query(domain, "TXT")
    if txt is not None:
        spf = [r for r in txt if r.lower().startswith("v=spf1")]
        out["spf_record"] = spf[0] if spf else ""
    dmarc = query("_dmarc." + domain, "TXT")
    if dmarc is not None:
        recs = [r for r in dmarc if r.lower().startswith("v=dmarc1")]
        out["dmarc_record"] = recs[0] if recs else ""
    mx = query(domain, "MX")
    if mx is not None:
        out["mx"] = [host for _pref, host in mx if isinstance(mx, list)]
    a = query(domain, "A")
    out["resolved"] = bool(a)
    return out
