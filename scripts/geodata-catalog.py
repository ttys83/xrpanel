"""Verify a GeoData release offline, and emit the catalog of that exact pair.
For an immutable mirror release include the exact verified dat files, their
sha256sum files, and this generated manifest as release assets.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path


def varint(data, pos):
    value = 0
    for shift in range(0, 64, 7):
        if pos >= len(data):
            raise ValueError("Truncated protobuf varint")
        byte = data[pos]
        pos += 1
        if shift == 63 and byte > 1:
            raise ValueError("Overflowing protobuf varint")
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError("Invalid protobuf varint")


def fields(data):
    pos = 0
    while pos < len(data):
        tag, pos = varint(data, pos)
        field, wire = tag >> 3, tag & 7
        if not field or field > 536870911:
            raise ValueError("Invalid protobuf tag")
        if wire == 2:
            length, pos = varint(data, pos)
            end = pos + length
            if end > len(data):
                raise ValueError("Truncated protobuf field")
            value = data[pos:end]
            pos = end
        elif wire == 0:
            value, pos = varint(data, pos)
        elif wire in (1, 5):
            end = pos + (8 if wire == 1 else 4)
            if end > len(data):
                raise ValueError("Truncated protobuf fixed field")
            value, pos = data[pos:end], end
        else:
            raise ValueError("Unsupported protobuf wire type")
        yield field, wire, value


def single(values, field, wire, default=None):
    hits = [(w, v) for n, w, v in values if n == field]
    if len(hits) > 1 or (hits and hits[0][0] != wire):
        raise ValueError("Ambiguous protobuf field")
    return hits[0][1] if hits else default


def domain(data):
    values = list(fields(data))
    kind = single(values, 1, 0, 0)
    value = single(values, 2, 2)
    if kind not in range(4) or value is None or not value.tobytes().decode("utf-8"):
        raise ValueError("Invalid GeoSite domain")
    for n, w, attr in values:
        if n == 3:
            if w != 2:
                raise ValueError("Invalid GeoSite attribute")
            attrs = list(fields(attr))
            key = single(attrs, 1, 2)
            if key is None or not key.tobytes().decode("utf-8"):
                raise ValueError("Invalid GeoSite attribute")
            single(attrs, 2, 0)
            single(attrs, 3, 0)


def cidr(data):
    values = list(fields(data))
    address = single(values, 1, 2)
    prefix = single(values, 2, 0, 0)
    if address is None or len(address) not in (4, 16) or prefix > len(address) * 8:
        raise ValueError("Invalid GeoIP CIDR")


def catalog(directory, version, kind, mirror=False):
    filename = kind + ".dat"
    content = (directory / filename).read_bytes()
    checksums = (directory / (filename + ".sha256sum")).read_text().split()
    if not checksums or not re.fullmatch(r"[a-fA-F0-9]{64}", checksums[0]):
        raise ValueError("Invalid checksum for " + filename)
    expected = checksums[0].lower()
    if len(checksums) > 2 or (len(checksums) == 2 and checksums[1].lstrip("*") != filename):
        raise ValueError("Checksum must name the same data file")
    if hashlib.sha256(content).hexdigest() != expected:
        raise ValueError("Checksum mismatch for " + filename)
    # GeoIPList and GeoSiteList use field 1 for entries, each with a code
    # and repeated CIDR/domain objects. Walk the complete structure, not
    # merely the first category string (which could hide malformed entries).
    codes = set()
    for n, w, entry in fields(memoryview(content)):
        if n != 1 or w != 2:
            raise ValueError("Invalid GeoData list")
        values = list(fields(entry))
        raw_code = single(values, 1, 2)
        code = raw_code.tobytes().decode("ascii").lower() if raw_code is not None else ""
        if code in codes or not re.fullmatch(r"[a-z0-9][a-z0-9_.!-]{0,99}", code):
            raise ValueError("Invalid or duplicate GeoData category")
        codes.add(code)
        for f, wire, value in values:
            if f == 2:
                if wire != 2:
                    raise ValueError("Invalid GeoData record")
                (domain if kind == "geosite" else cidr)(value)
        if kind == "geoip":
            single(values, 3, 0)
    if not codes:
        raise ValueError("Empty GeoData catalog")
    repo, tag = ("ttys83/xrpanel", "geodata-" + version) if mirror else ("Loyalsoldier/v2ray-rules-dat", version)
    return {
        "url": f"https://github.com/{repo}/releases/download/{tag}/{filename}",
        "sha256": expected,
        "categories": sorted(codes),
    }


def required_categories(catalogue, path):
    categories = {"geosite": set(), "geoip": set()}
    if path:
        uses = json.loads(path.read_text())
        if not isinstance(uses, list):
            raise ValueError("Expected an array of route sets")
        for item in uses:
            for kind in categories:
                requested = item[kind]
                if not isinstance(requested, list) or not all(isinstance(s, str) for s in requested):
                    raise ValueError("Invalid requested categories")
                categories[kind].update(requested)
    for kind, requested in categories.items():
        missing = requested.difference(catalogue[kind]["categories"])
        if missing:
            raise ValueError("Used GeoData categories missing in " + kind + ": " + ", ".join(sorted(missing)))
    return categories


def test_with_xray(binary, directory, catalogue, requested):
    # Load at least one category of each file and every used category in the
    # actual Xray parser. No listening sockets or network requests are needed.
    cats = {kind: sorted(values) or catalogue[kind]["categories"][:1] for kind, values in requested.items()}
    config = {"outbounds": [{"protocol": "freedom", "tag": "direct"}], "routing": {"rules": [
        {"type": "field", "domain": ["geosite:" + name for name in cats["geosite"]], "outboundTag": "direct"},
        {"type": "field", "ip": ["geoip:" + name for name in cats["geoip"]], "outboundTag": "direct"},
    ]}}
    with tempfile.TemporaryDirectory() as temp:
        config_path = Path(temp) / "check.json"
        config_path.write_text(json.dumps(config))
        env = dict(os.environ, XRAY_LOCATION_ASSET=str(directory.resolve()))
        proc = subprocess.run([binary, "run", "-test", "-config", str(config_path)],
                              env=env, capture_output=True, timeout=120)
        if proc.returncode:
            raise ValueError("Xray could not load checked GeoData categories")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--mirror", action="store_true", help="Render URLs for the immutable xrpanel geodata release")
    parser.add_argument("--required-json", type=Path, help="JSON array of route sets with geoip and geosite fields")
    parser.add_argument("--xray", help="Optional verified Xray binary; validate the checked assets with it")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]{12}", args.version):
        parser.error("Expected a Loyalsoldier release tag in YYYYMMDDHHMM format")
    try:
        manifest = {"version": args.version, **{
            name: catalog(args.directory, args.version, name, args.mirror) for name in ("geosite", "geoip")
        }}
        requested = required_categories(manifest, args.required_json)
        if args.xray:
            test_with_xray(args.xray, args.directory, manifest, requested)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, "GeoData verification failed: " + str(error) + "\n")
    print(json.dumps(manifest, indent=2))
