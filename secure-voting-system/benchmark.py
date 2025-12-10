"""
Advanced Benchmark untuk Makalah Kriptografi.
Membandingkan dampak Key Size terhadap waktu eksekusi.
"""
import time
import matplotlib.pyplot as plt
from blockchain import Blockchain
from crypto_lib import RSAAuthority, BlindSignatureClient
from utils import sha256_hex

def run_scenario(n_votes, key_size, difficulty=1):
    print(f"  -> Running: {n_votes} votes | RSA-{key_size} | Diff-{difficulty}...")
    
    # Inisialisasi ulang untuk setiap skenario
    authority = RSAAuthority(bits=key_size)
    client = BlindSignatureClient()
    chain = Blockchain(difficulty=difficulty)
    
    start_time = time.time()
    
    for i in range(n_votes):
        msg = f"Vote-{i}"
        # 1. Blinding
        blinded, r = client.blind_message(msg, authority.public_key)
        # 2. Signing
        blinded_sig = authority.sign_blinded_message(blinded)
        # 3. Unblinding
        sig = client.unblind_signature(blinded_sig, r, authority.public_key)
        # 4. Record
        payload = {"vote_hash": sha256_hex(msg), "signature": sig}
        chain.add_vote(payload, authority.public_key)
        
    duration = time.time() - start_time
    return duration

def main():
    # Parameter Eksperimen
    vote_counts = [10, 20, 30, 40, 50]
    key_sizes = [1024, 2048] # Tambahkan 4096 jika laptop kuat (bisa lama)
    
    results = {} # Simpan hasil: {1024: [t1, t2...], 2048: [t1, t2...]}

    print("=== MULAI ADVANCED BENCHMARK ===")
    
    for size in key_sizes:
        times = []
        for v in vote_counts:
            t = run_scenario(v, key_size=size)
            times.append(t)
        results[size] = times

    # Plotting Multi-Line Graph
    plt.figure(figsize=(10, 6))
    
    colors = ['blue', 'red', 'green']
    for i, size in enumerate(key_sizes):
        plt.plot(vote_counts, results[size], 
                 marker='o', 
                 linestyle='-', 
                 color=colors[i % len(colors)],
                 label=f'RSA Key Size: {size} bits')

    plt.title('Analisis Dampak Panjang Kunci RSA terhadap Latensi E-Voting')
    plt.xlabel('Jumlah Suara (Votes)')
    plt.ylabel('Waktu Eksekusi Total (Detik)')
    plt.legend()
    plt.grid(True)
    
    filename = 'grafik_perbandingan_rsa.png'
    plt.savefig(filename)
    print(f"\nGrafik berhasil disimpan sebagai {filename}")
    print("Selesai! Masukkan grafik ini ke Bab IV makalah Anda.")

if __name__ == "__main__":
    main()