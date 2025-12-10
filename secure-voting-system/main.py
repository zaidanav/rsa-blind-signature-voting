"""Simulate an e-voting flow with RSA blind signatures and a toy blockchain."""
from __future__ import annotations

from blockchain import Blockchain
from crypto_lib import BlindSignatureClient, RSAAuthority
from utils import sha256_hex


def describe_block(block) -> str:
    return (
        f"Block(index={block.index}, hash={block.hash[:12]}..., nonce={block.nonce}, "
        f"prev={block.previous_hash[:12]}...)"
    )


def record_vote(chain: Blockchain, authority: RSAAuthority, message: str) -> None:
    """Perform blind-signature flow for a single message and record it."""
    client = BlindSignatureClient()
    blinded_msg, r = client.blind_message(message, authority.public_key)
    blinded_signature = authority.sign_blinded_message(blinded_msg)
    signature = client.unblind_signature(blinded_signature, r, authority.public_key)
    if not client.verify_signature(message, signature, authority.public_key):
        raise SystemExit("Signature failed verification; aborting")
    vote_payload = {"vote_hash": sha256_hex(message), "signature": signature}
    mined_block = chain.add_vote(vote_payload, authority.public_key)
    print(f"Recorded vote '{message}' -> {describe_block(mined_block)}")


def run_multi_voter_demo(chain: Blockchain, authority: RSAAuthority) -> None:
    print("\n=== Extra: Multiple voters ===")
    votes = ["Kandidat 01", "Kandidat 02", "Kandidat 03"]
    for msg in votes:
        record_vote(chain, authority, msg)
    print("Chain valid after multi-voter add:", chain.is_chain_valid())


def run_invalid_signature_demo(chain: Blockchain, authority: RSAAuthority) -> None:
    print("\n=== Extra: Invalid signature rejection ===")
    forged_vote = {"vote_hash": sha256_hex("Kandidat 99"), "signature": 1}
    try:
        chain.add_vote(forged_vote, authority.public_key)
    except ValueError as exc:
        print("Expected rejection:", exc)
    else:
        raise AssertionError("Forged vote should have been rejected")


def run_simulation() -> None:
    print("=== Setup ===")
    authority = RSAAuthority(bits=1024)
    client = BlindSignatureClient()
    chain = Blockchain(difficulty=2)
    print(f"Public key (e, n): ({authority.e}, {authority.n})")

    vote_message = "Kandidat 01"
    print(f"\nVote message: {vote_message}")

    print("\n=== Phase 1: Blinding ===")
    blinded_msg, r = client.blind_message(vote_message, authority.public_key)
    print(f"Blinded message: {blinded_msg}")

    print("\n=== Phase 2: Authority signs blinded message ===")
    blinded_signature = authority.sign_blinded_message(blinded_msg)
    print(f"Blinded signature: {blinded_signature}")

    print("\n=== Phase 3: Unblinding ===")
    signature = client.unblind_signature(blinded_signature, r, authority.public_key)
    print(f"Unblinded signature: {signature}")

    print("\n=== Phase 4: Verify and record on blockchain ===")
    is_valid = client.verify_signature(vote_message, signature, authority.public_key)
    print(f"Signature valid: {is_valid}")
    if not is_valid:
        raise SystemExit("Signature failed verification; aborting")

    vote_payload = {"vote_hash": sha256_hex(vote_message), "signature": signature}
    mined_block = chain.add_vote(vote_payload, authority.public_key)
    print("Mined block:", describe_block(mined_block))
    print("Chain valid after mining:", chain.is_chain_valid())

    run_multi_voter_demo(chain, authority)
    run_invalid_signature_demo(chain, authority)

    print("\n=== Phase 5: Tampering test ===")
    # Attempt to tamper with the last block's data to demonstrate detection.
    chain.chain[-1].vote_data["vote_hash"] = "0" * 64
    tamper_check = chain.is_chain_valid()
    print("Chain valid after tamper:", tamper_check)


if __name__ == "__main__":
    run_simulation()
