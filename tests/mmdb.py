"""A MaxMind DB file for the tests (from infrahackers/magpie)."""

import ipaddress


def mmdb_value(value):
    """A value in the MaxMind DB data format: maps, strings, booleans (an extended type) and uint32."""

    def control(kind, size):
        return bytes([kind << 5 | size]) if kind < 8 else bytes([size, kind - 7])

    if isinstance(value, bool):
        return control(14, int(value))
    if isinstance(value, int):
        data = value.to_bytes(4)
        return control(6, len(data)) + data
    if isinstance(value, str):
        return control(2, len(value.encode())) + value.encode()
    if isinstance(value, bytes):  # already encoded, such as a pointer
        return value
    return control(7, len(value)) + b"".join(mmdb_value(k) + mmdb_value(v) for k, v in value.items())


def write_mmdb(path, networks, record_size=24, ip_version=6):
    """A MaxMind DB file with the countries of these networks ({"192.0.2.0/24": "NL"}). The first country's
    map is written once and pointed to, as real databases do."""
    nodes = [[None, None]]
    for network, code in networks.items():
        net = ipaddress.ip_network(network)
        bits, length = int(net.network_address), net.prefixlen
        if net.version == 4 and ip_version == 6:
            length += 96  # ::a.b.c.d
        width = 128 if ip_version == 6 else 32
        node = 0
        for i in range(length):
            bit = (bits >> (width - 1 - i)) & 1
            if i == length - 1:
                nodes[node][bit] = ("data", code)
            else:
                if not isinstance(nodes[node][bit], int):
                    nodes.append([None, None])
                    nodes[node][bit] = len(nodes) - 1
                node = nodes[node][bit]
    shared = mmdb_value({"iso_code": next(iter(networks.values())), "is_in_european_union": True})
    data, offsets = shared, {}
    for code in dict.fromkeys(networks.values()):
        inner = bytes([1 << 5 | 0, 0]) if not offsets else mmdb_value({"iso_code": code})  # pointer to 0
        offsets[code] = len(data)
        data += mmdb_value({"continent": {"code": "EU"}, "country": inner})
    count = len(nodes)

    def value(record):
        if record is None:
            return count
        return record if isinstance(record, int) else count + 16 + offsets[record[1]]

    tree = b""
    for left, right in nodes:
        left, right = value(left), value(right)
        if record_size == 24:
            tree += left.to_bytes(3) + right.to_bytes(3)
        elif record_size == 28:
            middle = bytes([(left >> 24) << 4 | right >> 24])
            tree += (left & 0xFFFFFF).to_bytes(3) + middle + (right & 0xFFFFFF).to_bytes(3)
        else:
            tree += left.to_bytes(4) + right.to_bytes(4)
    metadata = {"node_count": count, "record_size": record_size, "ip_version": ip_version, "database_type": "test"}
    with open(path, "wb") as f:
        f.write(tree + bytes(16) + data + b"\xab\xcd\xefMaxMind.com" + mmdb_value(metadata))
