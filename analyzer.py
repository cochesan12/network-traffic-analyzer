#!/usr/bin/env python3
"""Analiza capturas .pcap (Ethernet/IPv4): protocolos, direcciones y volumen."""
import argparse, socket, struct
from collections import Counter

PORTS = {20: "FTP", 21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 123: "NTP", 443: "HTTPS"}

def packets(path):
    with open(path, "rb") as f:
        head = f.read(24)
        magic = head[:4]
        if len(head) < 24 or magic not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            raise ValueError("no es un archivo pcap (pcapng no está soportado)")
        end = "<" if magic[0] in (0xd4, 0x4d) else ">"
        if struct.unpack(end + "I", head[20:24])[0] != 1:
            raise ValueError("solo se soportan capturas Ethernet")
        while len(h := f.read(16)) == 16:
            _, _, size, original = struct.unpack(end + "IIII", h)
            yield f.read(size), original

def classify(data):
    if len(data) < 14:
        return "OTRO", None, None
    kind = data[12:14]
    if kind != b"\x08\x00" or len(data) < 34:
        return {b"\x08\x06": "ARP", b"\x86\xdd": "IPv6"}.get(kind, "OTRO"), None, None
    ip = data[14:]
    ihl, proto = (ip[0] & 15) * 4, ip[9]
    src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
    name = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(proto, f"IP-{proto}")
    if proto in (6, 17) and len(ip) >= ihl + 4:
        sp, dp = struct.unpack("!HH", ip[ihl:ihl + 4])
        name = PORTS.get(dp) or PORTS.get(sp) or name
    return name, src, dst

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pcap")
    ap.add_argument("--top", type=int, default=10)
    args = ap.parse_args()
    protos, volume, talks = Counter(), Counter(), Counter()
    try:
        for data, size in packets(args.pcap):
            name, src, dst = classify(data)
            protos[name] += 1
            volume[name] += size
            if src:
                talks[f"{src} -> {dst}"] += size
    except (OSError, ValueError) as e:
        ap.exit(1, f"Error: {e}\n")
    print(f"Paquetes: {sum(protos.values())} | Bytes: {sum(volume.values())}\n\nPROTOCOLO   PAQUETES      BYTES")
    for name, n in protos.most_common():
        print(f"{name:<10}{n:>10}{volume[name]:>11}")
    print("\nCOMUNICACIONES PRINCIPALES")
    for pair, size in talks.most_common(args.top):
        print(f"{size:>10} B  {pair}")

if __name__ == "__main__":
    main()
