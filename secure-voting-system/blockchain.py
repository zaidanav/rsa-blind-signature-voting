"""Minimal append-only blockchain to record blind-signed votes."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from utils import serialize_block_payload, sha256_hex, timestamp


@dataclass
class Block:
    index: int
    timestamp: float
    vote_data: dict
    previous_hash: str
    nonce: int = field(default=0)
    hash: str = field(default="", init=False)

    def compute_hash(self) -> str:
        payload = {
            "index": self.index,
            "timestamp": self.timestamp,
            "vote_data": self.vote_data,
            "previous_hash": self.previous_hash,
            "nonce": self.nonce,
        }
        serialized = serialize_block_payload(payload)
        return sha256_hex(serialized)


class Blockchain:
    def __init__(self, difficulty: int = 2) -> None:
        if difficulty < 1:
            raise ValueError("Difficulty must be at least 1")
        self.chain: List[Block] = []
        self.difficulty = difficulty
        self.create_genesis_block()

    def create_genesis_block(self) -> None:
        genesis = Block(
            index=0,
            timestamp=timestamp(),
            vote_data={"vote_hash": "GENESIS", "signature": 0},
            previous_hash="0" * 64,
        )
        genesis.hash = genesis.compute_hash()
        self.chain.append(genesis)

    def _mine(self, block: Block) -> Block:
        prefix = "0" * self.difficulty
        while True:
            block.hash = block.compute_hash()
            if block.hash.startswith(prefix):
                return block
            block.nonce += 1

    def add_vote(self, vote_data: dict, public_key: tuple[int, int]) -> Block:
        e, n = public_key
        vote_hash = vote_data.get("vote_hash")
        signature = vote_data.get("signature")
        if not isinstance(vote_hash, str) or not isinstance(signature, int):
            raise ValueError("vote_data must contain 'vote_hash' (str) and 'signature' (int)")
        try:
            m_int = int(vote_hash, 16) % n
        except ValueError as exc:
            raise ValueError("vote_hash must be hexadecimal") from exc
        if pow(signature, e, n) != m_int:
            raise ValueError("Invalid signature for vote")

        new_block = Block(
            index=len(self.chain),
            timestamp=timestamp(),
            vote_data=vote_data,
            previous_hash=self.chain[-1].hash,
        )
        mined = self._mine(new_block)
        self.chain.append(mined)
        return mined

    def is_chain_valid(self) -> bool:
        prefix = "0" * self.difficulty
        for idx in range(1, len(self.chain)):
            current = self.chain[idx]
            previous = self.chain[idx - 1]
            if current.previous_hash != previous.hash:
                return False
            recomputed = current.compute_hash()
            if current.hash != recomputed:
                return False
            if not current.hash.startswith(prefix):
                return False
        return True
