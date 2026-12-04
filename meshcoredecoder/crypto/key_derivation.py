"""
MeshCore key derivation (orlp/ed25519 key format).

A MeshCore private key is 64 bytes: a clamped scalar (32) followed by the
nonce prefix (32), as produced by orlp's ed25519_create_keypair. The public
key is scalar * B.
"""

from ..utils.hex import bytes_to_hex, hex_to_bytes


def derive_public_key(private_key_hex: str) -> str:
    """Public key (uppercase hex) for a 64-byte MeshCore private key."""
    from nacl.bindings import crypto_scalarmult_ed25519_base_noclamp

    private_key = hex_to_bytes(private_key_hex)
    if len(private_key) != 64:
        raise ValueError(f'Invalid private key length: expected 64 bytes, got {len(private_key)}')
    return bytes_to_hex(crypto_scalarmult_ed25519_base_noclamp(private_key[:32]))


def validate_key_pair(private_key_hex: str, public_key_hex: str) -> bool:
    """True if the public key belongs to the 64-byte MeshCore private key."""
    try:
        return derive_public_key(private_key_hex) == bytes_to_hex(hex_to_bytes(public_key_hex))
    except ValueError:
        return False
