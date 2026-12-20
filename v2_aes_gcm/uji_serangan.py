#!/usr/bin/env python3
"""
Alat uji di lab sendiri: mengambil frame dari berkas .pcapng hasil capture
lalu mengirim ulang (replay) atau mengubahnya (tamper) ke server uji.
Hanya untuk data dummy di jaringan lab kelompok.

Contoh:
  python3 uji_serangan.py replay capture.pcapng 192.168.10.10 5051
  python3 uji_serangan.py tamper capture.pcapng 192.168.10.10 5051
"""
import socket
import sys

from scapy.all import rdpcap, TCP, Raw


def ambil_payload_client(pcap, dport):
    """Ambil data aplikasi pertama dari client ke server pada port tujuan."""
    for p in rdpcap(pcap):
        if p.haslayer(TCP) and p.haslayer(Raw) and p[TCP].dport == dport:
            return bytes(p[Raw].load)
    raise SystemExit("payload client tidak ditemukan di pcap")


def kirim(host, port, data):
    with socket.create_connection((host, port), timeout=5) as s:
        s.sendall(data)
        return s.recv(64).decode().strip()


def main():
    if len(sys.argv) != 5 or sys.argv[1] not in ("replay", "tamper"):
        raise SystemExit(__doc__)
    mode, pcap, host, port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
    data = bytearray(ambil_payload_client(pcap, port))
    if mode == "tamper":
        data[-20] ^= 0x01        # balik satu bit di bagian ciphertext
    print(f"Mode {mode}: mengirim {len(data)} byte ke {host}:{port}")
    print("Balasan server:", kirim(host, port, bytes(data)))


if __name__ == "__main__":
    main()
