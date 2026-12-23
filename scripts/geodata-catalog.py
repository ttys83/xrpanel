"""Build the catalog from the two Loyalsoldier DAT assets and their checksum files."""

import argparse
import hashlib
import json
import re
from pathlib import Path


def varint(data, pos):
    value = 0
    for shift in range(0, 64, 7):
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError("Invalid protobuf varint")


def string_fields(data, wanted):
    pos = 0
    while pos < len(data):
        tag, pos = varint(data, pos)
        wire_type = tag & 7
        if wire_type == 2:
            length, pos = varint(data, pos)
            end = pos + length
            if end > len(data):
                raise ValueError("Truncated protobuf field")
            if tag >> 3 == wanted:
                yield data[pos:end]
            pos = end
        elif wire_type == 0:
            _, pos = varint(data, pos)
        elif wire_type in (1, 5):
            pos += 8 if wire_type == 1 else 4
        else:
            raise ValueError("Unsupported protobuf wire type")


def catalog(directory, version, kind):
    filename = kind + ".dat"
    content = (directory / filename).read_bytes()
    expected = (directory / (filename + ".sha256sum")).read_text().split()[0]
    if hashlib.sha256(content).hexdigest() != expected:
        raise ValueError("Checksum mismatch for " + filename)
    # GeoIPList and GeoSiteList both use field 1 for entries, each with a country_code in field 1.
    codes = {next(string_fields(entry, 1)).tobytes().decode("ascii").lower()
             for entry in string_fields(memoryview(content), 1)}
    if not codes or any(not re.fullmatch(r"[a-z0-9][a-z0-9_.!-]*", code) for code in codes):
        raise ValueError("Invalid category in " + filename)
    return {
        "url": f"https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/{version}/{filename}",
        "sha256": expected,
        "categories": sorted(codes),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]{12}", args.version):
        parser.error("Expected a Loyalsoldier release tag in YYYYMMDDHHMM format")
    print(json.dumps({"version": args.version, **{
        name: catalog(args.directory, args.version, name) for name in ("geosite", "geoip")
    }}, indent=2))
