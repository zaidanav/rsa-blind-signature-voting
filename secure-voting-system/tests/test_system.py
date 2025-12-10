"""Basic tests for RSA blind signatures and blockchain flow."""
from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from blockchain import Blockchain
from crypto_lib import BlindSignatureClient, RSAAuthority
from utils import sha256_hex


def test_blind_signature_roundtrip():
    authority = RSAAuthority(bits=512)
    client = BlindSignatureClient()
    message = "test-vote"

    blinded, r = client.blind_message(message, authority.public_key)
    blinded_sig = authority.sign_blinded_message(blinded)
    sig = client.unblind_signature(blinded_sig, r, authority.public_key)

    assert client.verify_signature(message, sig, authority.public_key)


def test_blockchain_accepts_valid_vote():
    authority = RSAAuthority(bits=512)
    client = BlindSignatureClient()
    chain = Blockchain(difficulty=1)

    message = "candidate-01"
    blinded, r = client.blind_message(message, authority.public_key)
    blinded_sig = authority.sign_blinded_message(blinded)
    sig = client.unblind_signature(blinded_sig, r, authority.public_key)

    payload = {"vote_hash": sha256_hex(message), "signature": sig}
    block = chain.add_vote(payload, authority.public_key)

    assert block.index == 1
    assert chain.is_chain_valid()


def test_blockchain_rejects_invalid_signature():
    authority = RSAAuthority(bits=512)
    chain = Blockchain(difficulty=1)

    forged_vote = {"vote_hash": sha256_hex("fake"), "signature": 1}
    try:
        chain.add_vote(forged_vote, authority.public_key)
    except ValueError as exc:
        assert "Invalid signature" in str(exc)
    else:
        raise AssertionError("Forged vote should have been rejected")


def test_chain_detects_tamper():
    authority = RSAAuthority(bits=512)
    client = BlindSignatureClient()
    chain = Blockchain(difficulty=1)

    message = "candidate-02"
    blinded, r = client.blind_message(message, authority.public_key)
    sig = authority.sign_blinded_message(blinded)
    unblinded = client.unblind_signature(sig, r, authority.public_key)

    payload = {"vote_hash": sha256_hex(message), "signature": unblinded}
    chain.add_vote(payload, authority.public_key)
    assert chain.is_chain_valid()

    chain.chain[-1].vote_data["vote_hash"] = "0" * 64
    assert not chain.is_chain_valid()
