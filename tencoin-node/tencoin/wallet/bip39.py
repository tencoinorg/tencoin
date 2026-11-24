"""
BIP-39 mnemonic generation, ported directly from the official tencoinlib
(tencoinlib/keys/bip39.py, tencoinlib 0.3.0) so the full node does not need
to depend on the tencoinlib package itself. Logic is unchanged from the
official source -- only the import of the wordlist was adjusted to this
package's layout.
"""

import hashlib
import secrets

from .bip39_wordlist import BIP39_ENGLISH_WORDS


class BIP39Error(Exception):
    """BIP-39 related errors"""
    pass


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def generate_entropy(bits: int = 256) -> bytes:
    """
    Generate cryptographically secure entropy.

    Args:
        bits: 128, 160, 192, 224, or 256

    Returns:
        Entropy bytes
    """
    if bits not in [128, 160, 192, 224, 256]:
        raise BIP39Error(f"Invalid entropy size: {bits}")

    byte_count = bits // 8
    return secrets.token_bytes(byte_count)


def entropy_to_mnemonic(entropy: bytes) -> str:
    """
    Convert entropy to mnemonic words.

    Args:
        entropy: 16-32 bytes

    Returns:
        Space-separated mnemonic words
    """
    if len(entropy) not in [16, 20, 24, 28, 32]:
        raise BIP39Error(f"Invalid entropy length: {len(entropy)}")

    checksum_length_bits = len(entropy) // 4  # bits
    hash_bytes = _sha256(entropy)

    hash_bits = int.from_bytes(hash_bytes, 'big')
    checksum = (hash_bits >> (256 - checksum_length_bits)) & ((1 << checksum_length_bits) - 1)

    entropy_bits = int.from_bytes(entropy, 'big')
    combined_bits = (entropy_bits << checksum_length_bits) | checksum

    word_count = (len(entropy) * 8 + checksum_length_bits) // 11
    words = []

    for i in range(word_count):
        index = (combined_bits >> ((word_count - i - 1) * 11)) & 0x7FF
        words.append(BIP39_ENGLISH_WORDS[index])

    return " ".join(words)


def mnemonic_to_entropy(mnemonic: str) -> bytes:
    """
    Convert mnemonic words back to entropy.

    Args:
        mnemonic: Space-separated words

    Returns:
        Entropy bytes
    """
    words = mnemonic.strip().split()

    if len(words) not in [12, 15, 18, 21, 24]:
        raise BIP39Error(f"Invalid word count: {len(words)}")

    indices = []
    for word in words:
        try:
            index = BIP39_ENGLISH_WORDS.index(word)
            indices.append(index)
        except ValueError:
            raise BIP39Error(f"Invalid word: {word}")

    combined_bits = 0
    for index in indices:
        combined_bits = (combined_bits << 11) | index

    checksum_length_bits = len(words) // 3  # bits
    entropy_length_bits = len(words) * 11 - checksum_length_bits
    entropy_bits = combined_bits >> checksum_length_bits

    entropy_bytes = entropy_bits.to_bytes(entropy_length_bits // 8, 'big')

    hash_bytes = _sha256(entropy_bytes)
    hash_bits = int.from_bytes(hash_bytes, 'big')
    calculated_checksum = (hash_bits >> (256 - checksum_length_bits)) & ((1 << checksum_length_bits) - 1)
    extracted_checksum = combined_bits & ((1 << checksum_length_bits) - 1)

    if calculated_checksum != extracted_checksum:
        raise BIP39Error("Invalid checksum")

    return entropy_bytes


def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """
    Convert mnemonic to seed using PBKDF2.

    Args:
        mnemonic: Space-separated words
        passphrase: Optional passphrase

    Returns:
        64-byte seed
    """
    salt = f"mnemonic{passphrase}".encode('utf-8')

    seed = hashlib.pbkdf2_hmac(
        'sha512',
        mnemonic.encode('utf-8'),
        salt,
        iterations=2048,
        dklen=64
    )

    return seed


def validate_mnemonic(mnemonic: str) -> bool:
    """
    Validate mnemonic words and checksum.

    Args:
        mnemonic: Space-separated words

    Returns:
        True if valid
    """
    try:
        mnemonic_to_entropy(mnemonic)
        return True
    except BIP39Error:
        return False


def generate_mnemonic(strength: int = 256) -> str:
    """
    Generate a new mnemonic phrase.

    Args:
        strength: 128, 160, 192, 224, or 256 bits (256 -> 24 words)

    Returns:
        Mnemonic phrase
    """
    entropy = generate_entropy(strength)
    return entropy_to_mnemonic(entropy)
