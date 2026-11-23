#!/usr/bin/env python3
"""Write a tiny MaxMind-format country database for koru's tests.

usage: make-test-mmdb.py OUT [CIDR=CC ...]
Default networks are documentation ranges: 203.0.113.0/24=TR, 198.51.100.0/24=DE,
192.0.2.0/24=US, 2001:db8::/32=NL.
"""
import ipaddress, struct, sys

def field(kind, size):
    """A control byte (and extended type byte) for a data field."""
    assert size < 29
    return bytes([(kind << 5) | size]) if kind <= 7 else bytes([size, kind - 7])

def text(s):
    b = s.encode()
    return field(2, len(b)) + b

def uint(kind, n, width):
    b = n.to_bytes(width, "big").lstrip(b"\0")
    return field(kind, len(b)) + b

def mapping(pairs):
    return field(7, len(pairs)) + b"".join(text(k) + v for k, v in pairs)

def build(networks):
    data, offsets = b"", {}
    for code in sorted(set(networks.values())):
        offsets[code] = len(data)
        data += mapping([("country", mapping([("iso_code", text(code))]))])
    nodes = [[None, None]]
    for cidr, code in networks.items():
        net = ipaddress.ip_network(cidr)
        # IPv4 lives under ::/96 in a database that also holds IPv6.
        bits = int(net.network_address)
        length = net.prefixlen + (96 if net.version == 4 else 0)
        node = 0
        for i in range(length):
            bit = (bits >> (127 - i)) & 1
            if i == length - 1:
                nodes[node][bit] = ("data", offsets[code])
            else:
                if nodes[node][bit] is None:
                    nodes.append([None, None])
                    nodes[node][bit] = ("node", len(nodes) - 1)
                node = nodes[node][bit][1]
    count = len(nodes)
    def record(r):
        if r is None:
            return count
        return r[1] if r[0] == "node" else count + 16 + r[1]
    tree = b"".join(record(l).to_bytes(3, "big") + record(r).to_bytes(3, "big") for l, r in nodes)
    meta = mapping([
        ("binary_format_major_version", uint(5, 2, 2)),
        ("binary_format_minor_version", uint(5, 0, 2)),
        ("build_epoch", uint(9, 1_795_000_000, 8)),
        ("database_type", text("koru-test-Country")),
        ("description", mapping([("en", text("koru test data"))])),
        ("ip_version", uint(5, 6, 2)),
        ("languages", field(11, 1) + text("en")),
        ("node_count", uint(6, count, 4)),
        ("record_size", uint(5, 24, 2)),
    ])
    return tree + b"\0" * 16 + data + b"\xab\xcd\xefMaxMind.com" + meta

if __name__ == "__main__":
    nets = {"203.0.113.0/24": "TR", "198.51.100.0/24": "DE", "192.0.2.0/24": "US", "2001:db8::/32": "NL"}
    for arg in sys.argv[2:]:
        cidr, code = arg.split("=")
        nets[cidr] = code
    open(sys.argv[1], "wb").write(build(nets))
