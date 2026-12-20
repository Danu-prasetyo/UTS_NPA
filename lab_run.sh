#!/bin/bash
# Skenario pengujian lengkap di lab virtual (jalankan setelah lab_setup.sh, sebagai root)
# Hasil: pcapng + keluaran konsol di folder $OUT
SRC=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:-$SRC/hasil}
mkdir -p "$OUT"; cd "$OUT"
SRV=192.168.10.10
KEY=$OUT/.kunci_uji.key
[ -f "$KEY" ] || python3 $SRC/v2_aes_gcm/gen_key.py "$KEY" >/dev/null
BAD=$OUT/.kunci_salah.key; rm -f "$BAD"; python3 $SRC/v2_aes_gcm/gen_key.py "$BAD" >/dev/null
rm -f client_seq.json *.log

mulai_capture() { tshark -q -i br-lab -f "tcp" -w "$1" 2>/dev/null & CAP=$!; sleep 2; }
henti_capture() { sleep 1; kill $CAP; wait $CAP 2>/dev/null; }

############ A. VERSI AWAL (tanpa enkripsi) ############
mulai_capture 01_versi_awal_tanpa_enkripsi.pcapng
ip netns exec srv python3 $SRC/v1_tanpa_enkripsi/server_plain.py --port 5050 --log server_plain.log > A_server.txt 2>&1 & S=$!
sleep 1
{
 ip netns exec cli  python3 $SRC/v1_tanpa_enkripsi/client_plain.py --host $SRV --port 5050 --user mhs001 --otp 482913
 ip netns exec cli  python3 $SRC/v1_tanpa_enkripsi/client_plain.py --host $SRV --port 5050 --user staf017 --otp 205871
 ip netns exec wifi python3 $SRC/v1_tanpa_enkripsi/client_plain.py --host $SRV --port 5050 --user mhs042 --otp 730164
} > A_client.txt 2>&1
sleep 1

sleep 1; kill $S; henti_capture
# replay dilakukan dari berkas pcap yang sudah selesai ditulis, lalu direkam terpisah
mulai_capture 02_versi_awal_replay.pcapng
ip netns exec srv python3 $SRC/v1_tanpa_enkripsi/server_plain.py --port 5050 --log server_plain.log > A_server_replay.txt 2>&1 & S=$!
sleep 1
ip netns exec wifi python3 $SRC/v2_aes_gcm/uji_serangan.py replay 01_versi_awal_tanpa_enkripsi.pcapng $SRV 5050 > A_replay.txt 2>&1
sleep 1; kill $S; henti_capture

############ B. VERSI PERBAIKAN (AES-128-GCM) ############
mulai_capture 03_versi_aman_aes_gcm.pcapng
ip netns exec srv python3 $SRC/v2_aes_gcm/server_secure.py --port 5051 --keyfile $KEY --log server_secure.log > B_server.txt 2>&1 & S=$!
sleep 1
{
 ip netns exec cli  python3 $SRC/v2_aes_gcm/client_secure.py --host $SRV --port 5051 --id 1 --user mhs001  --otp 482913 --keyfile $KEY
 ip netns exec cli  python3 $SRC/v2_aes_gcm/client_secure.py --host $SRV --port 5051 --id 1 --user mhs001  --otp 590127 --keyfile $KEY
 ip netns exec wifi python3 $SRC/v2_aes_gcm/client_secure.py --host $SRV --port 5051 --id 2 --user mhs042  --otp 730164 --keyfile $KEY
} > B_client.txt 2>&1
sleep 1; henti_capture

# uji serangan: dipakai pcap 03 sebagai sumber paket; server tetap hidup (state seq masih ada)
mulai_capture 04_uji_replay_tamper_aes_gcm.pcapng
{
 echo "### 1. REPLAY: paket yang sama dikirim ulang"
 ip netns exec wifi python3 $SRC/v2_aes_gcm/uji_serangan.py replay 03_versi_aman_aes_gcm.pcapng $SRV 5051
 echo; echo "### 2. TAMPER: satu bit ciphertext diubah"
 ip netns exec wifi python3 $SRC/v2_aes_gcm/uji_serangan.py tamper 03_versi_aman_aes_gcm.pcapng $SRV 5051
 echo; echo "### 3. KEDALUWARSA: timestamp digeser -120 detik (client sah)"
 ip netns exec cli  python3 $SRC/v2_aes_gcm/client_secure.py --host $SRV --port 5051 --id 1 --user mhs001 --otp 111222 --keyfile $KEY --skew -120
 echo; echo "### 4. IMPERSONASI: client memakai kunci yang salah"
 ip netns exec wifi python3 $SRC/v2_aes_gcm/client_secure.py --host $SRV --port 5051 --id 9 --user penyusup --otp 000000 --keyfile $BAD --state $OUT/.seq_bad.json
 echo; echo "### 5. Client sah setelah serangan: tetap diterima"
 ip netns exec cli  python3 $SRC/v2_aes_gcm/client_secure.py --host $SRV --port 5051 --id 1 --user mhs001 --otp 318846 --keyfile $KEY
} > B_serangan.txt 2>&1
sleep 1; kill $S; henti_capture
rm -f .seq_bad.json
echo selesai
