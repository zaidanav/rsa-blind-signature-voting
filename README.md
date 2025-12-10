# RSA Blind Signature Voting Simulation

Simulasi e-voting berbasis RSA Blind Signature dengan blockchain sederhana (append-only + proof-of-work ringan) menggunakan Python dan fokus pada transparansi matematika (tidak memakai library RSA high-level).

## Struktur
- `secure-voting-system/crypto_lib.py` — keygen RSA, blinding, unblinding, verifikasi.
- `secure-voting-system/blockchain.py` — blockchain minimal dengan PoW dan verifikasi tanda tangan.
- `secure-voting-system/utils.py` — hashing, modular inverse, prime generation (Miller–Rabin), utilitas waktu/serialize.
- `secure-voting-system/main.py` — skenario demo end-to-end, multi-voter, forged-signature rejection, tampering test.
- `secure-voting-system/tests/test_system.py` — pytest untuk roundtrip blind signature, valid/forged vote, deteksi tamper.

## Menjalankan demo
```bash
python secure-voting-system/main.py
```
Output akan menampilkan tahapan blinding, signing, unblinding, pencatatan ke blockchain, uji multi-voter, penolakan tanda tangan palsu, dan deteksi tamper.

## Menjalankan test
```bash
pip install -r requirements.txt
pytest secure-voting-system/tests/test_system.py
```
Tes mencakup:
- Roundtrip RSA blind signature (validasi S^e mod n == m).
- Pencatatan vote sah ke blockchain (valid chain).
- Penolakan signature palsu.
- Deteksi perubahan blok (chain menjadi tidak valid).

