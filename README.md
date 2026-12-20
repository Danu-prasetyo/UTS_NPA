# Aplikasi OTP Client-Server (versi awal dan AES-128-GCM)

Kebutuhan: Python 3.10+, `pip install cryptography scapy` (scapy hanya untuk uji_serangan.py).
Seluruh uji memakai data dummy di jaringan lab sendiri.

## Versi awal (tanpa enkripsi, TCP 5050)
    python3 v1_tanpa_enkripsi/server_plain.py --port 5050
    python3 v1_tanpa_enkripsi/client_plain.py --host <IP-server> --port 5050 --user mhs001 --otp 482913

## Versi aman (AES-128-GCM + anti-replay, TCP 5051)
    python3 v2_aes_gcm/gen_key.py secret.key          # sekali saja, jangan dibagikan
    python3 v2_aes_gcm/server_secure.py --port 5051 --keyfile secret.key
    python3 v2_aes_gcm/client_secure.py --host <IP-server> --port 5051 --id 1 --keyfile secret.key

Kunci juga dapat diberikan lewat variabel lingkungan `OTP_AES_KEY` (32 karakter hex).

## Uji serangan (lab sendiri)
    python3 v2_aes_gcm/uji_serangan.py replay <berkas.pcapng> <IP-server> 5051
    python3 v2_aes_gcm/uji_serangan.py tamper <berkas.pcapng> <IP-server> 5051
    python3 v2_aes_gcm/client_secure.py ... --skew -120   # timestamp kedaluwarsa

## Lab virtual (Linux, root)
    sudo ./lab_setup.sh   # server 192.168.10.10, client .20 dan .30 pada satu bridge
    sudo ./lab_run.sh     # menjalankan skenario dan menyimpan pcapng + keluaran di ./hasil
