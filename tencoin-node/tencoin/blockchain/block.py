"""
Block and BlockHeader classes
"""

import struct
from typing import List, Optional, Tuple
from ..utils.crypto import sha256d
from ..transaction.tx import Transaction
from ..transaction.serialization import parse_tx_from_bytes, decode_varint, encode_varint


class BlockHeader:
    """Block header structure (80 bytes)"""
    
    def __init__(self, version: int, prev_block_hash: str, merkle_root: str, 
                 timestamp: int, bits: int, nonce: int):
        self.version = version
        self.prev_block_hash = prev_block_hash
        self.merkle_root = merkle_root
        self.timestamp = timestamp
        self.bits = bits
        self.nonce = nonce
    
    def serialize(self) -> bytes:
        """Serialize header to bytes"""
        b = struct.pack("<I", self.version)
        b += bytes.fromhex(self.prev_block_hash)[::-1]
        b += bytes.fromhex(self.merkle_root)[::-1]
        b += struct.pack("<I", self.timestamp)
        b += struct.pack("<I", self.bits)
        b += struct.pack("<I", self.nonce)
        return b
    
    def hash_bytes(self) -> bytes:
        """Double SHA256 of serialized header"""
        return sha256d(self.serialize())
    
    def hash(self) -> str:
        """Block hash (little-endian hex string)"""
        return self.hash_bytes()[::-1].hex()
    
    def is_valid(self, target: int) -> bool:
        """Check if block hash meets difficulty target"""
        block_hash_int = int(self.hash(), 16)
        return block_hash_int <= target
    
    @classmethod
    def parse(cls, data: bytes, offset: int = 0) -> Tuple['BlockHeader', int]:
        """Parse header from bytes"""
        if offset + 80 > len(data):
            raise ValueError("Block header truncated")
        
        version = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        prev_hash = data[offset:offset+32][::-1].hex()
        offset += 32
        merkle = data[offset:offset+32][::-1].hex()
        offset += 32
        timestamp = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        bits = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        nonce = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        
        return cls(version, prev_hash, merkle, timestamp, bits, nonce), offset


class Block:
    """Full block containing header and transactions"""
    
    def __init__(self, header: BlockHeader, transactions: List[Transaction]):
        self.header = header
        self.transactions = transactions
    
    def hash(self) -> str:
        """Block hash"""
        return self.header.hash()
    
    def serialize(self) -> bytes:
        """Serialize full block"""
        b = self.header.serialize()
        b += encode_varint(len(self.transactions))
        for tx in self.transactions:
            b += tx.serialize()
        return b
    
    def get_transaction_count(self) -> int:
        """Number of transactions in block"""
        return len(self.transactions)
    
    def get_coinbase_transaction(self) -> Optional[Transaction]:
        """Return coinbase transaction (first tx in block)"""
        return self.transactions[0] if self.transactions else None
    
    def is_coinbase_only(self) -> bool:
        """Check if block only contains coinbase transaction"""
        return len(self.transactions) == 1
    
    @classmethod
    def parse(cls, data: bytes, offset: int = 0) -> Tuple['Block', int]:
        """Parse block from bytes"""
        header, offset = BlockHeader.parse(data, offset)
        
        # Fix: Import decode_varint here to avoid circular import
        from ..transaction.serialization import decode_varint
        
        tx_count, offset = decode_varint(data, offset)
        transactions = []
        
        for _ in range(tx_count):
            tx, offset = parse_tx_from_bytes(data, offset)
            transactions.append(tx)
        
        return cls(header, transactions), offset