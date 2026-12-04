"""
Candidate ECDH shared secrets for peer-to-peer payloads (REQ / RESPONSE / TXT_MSG / PATH).

These payloads start with dest_hash(1) + src_hash(1): the first byte of each node's
public key. ECDH is symmetric, so a packet between "me" and a peer can be decrypted
whichever direction it went:
  - received: my key matches dest_hash, peer matches src_hash
  - sent:     my key matches src_hash,  peer matches dest_hash

Only key pairs that match the packet's hashes are tried. Trying every combination
would risk false positives: the MAC is just 2 bytes, so each wrong key has about a
1-in-65536 chance of "verifying".
"""

from typing import Iterator, List, Tuple

from ...crypto.channel_crypto import ChannelCrypto
from ...utils.hex import hex_to_bytes


def _first_byte(hex_key: str) -> int:
    try:
        data = hex_to_bytes(hex_key)
    except ValueError:
        return -1
    return data[0] if data else -1


def candidate_shared_secrets(key_store, destination_hash: str, source_hash: str) -> Iterator[bytes]:
    """Yield each distinct candidate shared secret once, most likely first."""
    dest = int(destination_hash, 16)
    src = int(source_hash, 16)
    seen = set()

    def fresh(secret) -> bool:
        if not secret or len(secret) < 32 or secret in seen:
            return False
        seen.add(secret)
        return True

    # 1. Explicit shared secrets: peers matching the packet first, then the rest
    #    (users supply these deliberately, and there are only a few).
    shared = list((getattr(key_store, 'shared_secrets', None) or {}).items())
    shared.sort(key=lambda item: 0 if _first_byte(item[0]) in (dest, src) else 1)
    for _peer, secret_hex in shared:
        try:
            secret = hex_to_bytes(secret_hex)
        except ValueError:
            continue
        if fresh(secret):
            yield secret

    # 2. ECDH from my node keys and known peer public keys, both directions.
    node_keys = getattr(key_store, 'node_keys', None) or {}
    peers = list(getattr(key_store, 'peer_public_keys', None) or [])
    pairs: List[Tuple[str, str]] = []
    for my_pub, my_priv in node_keys.items():
        mine = _first_byte(my_pub)
        for peer in peers:
            theirs = _first_byte(peer)
            if (mine == dest and theirs == src) or (mine == src and theirs == dest):
                pairs.append((my_priv, peer))

    for my_priv, peer in pairs:
        secret = ChannelCrypto.calculate_shared_secret(peer, my_priv)
        if fresh(secret):
            yield secret
