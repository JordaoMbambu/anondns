#!/usr/bin/env python3
"""
anondns - AD Integrated DNS enumeration via anonymous LDAP bind
Dumps DNS records that adidnsdump misses without credentials.
"""

import argparse
import socket
import struct
import sys

from ldap3 import Server, Connection, ALL, LEVEL

RECORD_TYPES = {
    0: "ZERO", 1: "A", 2: "NS", 5: "CNAME", 6: "SOA",
    12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
}


def attr_str(val):
    if isinstance(val, list):
        return val[0] if val else None
    return val


def domain_to_dn(domain):
    return ",".join(f"DC={p}" for p in domain.split("."))


def decode_dns_name(data):
    if len(data) < 2:
        return "?"
    length, label_count = data[0], data[1]
    raw = data[2 : 2 + length]
    labels, offset = [], 0
    for _ in range(label_count):
        if offset >= len(raw):
            break
        llen = raw[offset]
        labels.append(raw[offset + 1 : offset + 1 + llen].decode("utf-8", errors="replace"))
        offset += llen + 1
    return ".".join(labels) if labels else "?"


def decode_record(blob):
    if len(blob) < 24:
        return None
    rtype = struct.unpack("<H", blob[2:4])[0]
    rname = RECORD_TYPES.get(rtype, f"TYPE{rtype}")
    d = blob[24:]

    if rtype == 1 and len(d) >= 4:
        return rname, socket.inet_ntoa(d[:4])
    if rtype == 28 and len(d) >= 16:
        return rname, socket.inet_ntop(socket.AF_INET6, d[:16])
    if rtype in (2, 5, 12) and d:
        return rname, decode_dns_name(d)
    if rtype == 6 and len(d) > 20:
        return rname, decode_dns_name(d[20:])
    if rtype == 33 and len(d) >= 6:
        port = struct.unpack(">H", d[4:6])[0]
        target = decode_dns_name(d[6:]) if len(d) > 6 else "?"
        return rname, f"{target}:{port}"
    return rname, None


def find_zones(conn, dnsroot):
    conn.search(dnsroot, "(objectClass=dnsZone)", search_scope=LEVEL, attributes=["dc"])
    zones = []
    for e in conn.response:
        if e["type"] != "searchResEntry":
            continue
        dc = attr_str(e["attributes"]["dc"])
        if dc:
            zones.append(dc)
    return zones


def dump_zone(conn, zone, dnsroot):
    base = f"DC={zone},{dnsroot}"
    conn.search(base, "(objectClass=*)", search_scope=LEVEL, attributes=["name", "dnsRecord"])

    records = []
    for entry in conn.response:
        if entry["type"] != "searchResEntry":
            continue

        name = attr_str(entry["attributes"].get("name"))
        if not name:
            dn = entry["dn"]
            name = dn[3 : dn.index(",")] if dn.startswith("DC=") else "?"

        raw_list = entry.get("raw_attributes", {}).get("dnsRecord", [])
        if not raw_list:
            records.append((name, "?", "?"))
            continue

        for raw in raw_list:
            result = decode_record(raw)
            if result:
                rtype, value = result
                records.append((name, rtype, value or "(binary)"))

    return records


def main():
    parser = argparse.ArgumentParser(description="AD DNS enum via anonymous LDAP bind")
    parser.add_argument("target", help="DC IP address")
    parser.add_argument("domain", help="Domain (e.g. darkness.htb)")
    parser.add_argument("--forest", action="store_true", help="Search ForestDnsZones")
    parser.add_argument("--legacy", action="store_true", help="Search System partition")
    parser.add_argument("--zone", help="Dump a specific zone only")
    parser.add_argument("--zones-only", action="store_true", help="List zones and exit")
    parser.add_argument("-o", "--output", help="Save CSV to file")
    args = parser.parse_args()

    dn = domain_to_dn(args.domain)

    if args.forest:
        dnsroot = f"CN=MicrosoftDNS,DC=ForestDnsZones,{dn}"
    elif args.legacy:
        dnsroot = f"CN=MicrosoftDNS,CN=System,{dn}"
    else:
        dnsroot = f"CN=MicrosoftDNS,DC=DomainDnsZones,{dn}"

    server = Server(f"ldap://{args.target}", get_info=ALL)
    conn = Connection(server, auto_referrals=False)

    if not conn.bind():
        print("[!] Anonymous bind failed", file=sys.stderr)
        sys.exit(1)
    print("[+] Anonymous bind OK")

    zones = find_zones(conn, dnsroot)
    if not zones:
        print("[!] No DNS zones found")
        sys.exit(1)

    print(f"[*] {len(zones)} zone(s): {', '.join(zones)}")
    if args.zones_only:
        return

    target_zones = [args.zone] if args.zone else zones
    all_records = []

    for zone in target_zones:
        records = dump_zone(conn, zone, dnsroot)
        all_records.extend((zone, *r) for r in records)

        if not records:
            print(f"\n[{zone}] empty")
            continue

        nw = max(len(r[0]) for r in records)
        tw = max(len(r[1]) for r in records)
        print(f"\n[{zone}] {len(records)} record(s)")
        for name, rtype, value in records:
            print(f"  {name:<{nw}}  {rtype:<{tw}}  {value}")

    if args.output and all_records:
        with open(args.output, "w") as f:
            f.write("zone,name,type,value\n")
            for zone, name, rtype, value in all_records:
                f.write(f"{zone},{name},{rtype},{value}\n")
        print(f"\n[+] Saved to {args.output}")

    conn.unbind()


if __name__ == "__main__":
    main()
