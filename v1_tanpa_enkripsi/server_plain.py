#!/usr/bin/env python3
"""
Server OTP versi awal (TANPA enkripsi).
Menerima pesan JSON (satu baris) lewat TCP, lalu menampilkan isi pesan
beserta IP/port client dan waktu penerimaan.

Jalankan : python3 server_plain.py --host 0.0.0.0 --port 5050
"""
import argparse
import json
import socket
import threading
from datetime import datetime


def waktu_sekarang():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def layani_client(conn, addr, logfile):
    ip, port = addr
    try:
        data = b""
        # baca sampai ketemu newline (batas satu pesan)
        while not data.endswith(b"\n"):
            potongan = conn.recv(1024)
            if not potongan:
                break
            data += potongan
            if len(data) > 4096:      # batas ukuran supaya tidak membebani server
                break
        teks = data.decode("utf-8", errors="replace").strip()
        t_terima = waktu_sekarang()
        try:
            pesan = json.loads(teks)
            baris = (f"[{t_terima}] dari {ip}:{port} | user={pesan.get('user')} "
                     f"| OTP={pesan.get('otp')} | dikirim={pesan.get('timestamp')}")
            balasan = b"OK\n"
        except json.JSONDecodeError:
            baris = f"[{t_terima}] dari {ip}:{port} | format pesan tidak valid: {teks[:60]!r}"
            balasan = b"ERROR format\n"
        print(baris, flush=True)
        with open(logfile, "a", encoding="utf-8") as f:
            f.write(baris + "\n")
        conn.sendall(balasan)
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser(description="Server OTP tanpa enkripsi")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5050)
    ap.add_argument("--log", default="server_plain.log")
    args = ap.parse_args()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(5)
    print(f"[{waktu_sekarang()}] Server (tanpa enkripsi) mendengarkan di {args.host}:{args.port}",
          flush=True)
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=layani_client, args=(conn, addr, args.log),
                             daemon=True).start()
    except KeyboardInterrupt:
        print("\nServer dihentikan.")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
