"""
Transport scope / region matching for auto (hashtag-style) regions.

Mirrors MeshCore ``TransportKeyStore::getAutoKeyFor`` and
``TransportKey::calcTransportCode`` (see ``src/helpers/TransportKeyStore.cpp``).

The wire ``transport_code_1`` depends on both the region key (from the scope
name) and this packet's payload type + raw payload bytes. Private ``$…``
regions use separate keys from the device keystore and are not derivable from
the name alone; entries starting with ``$`` are skipped here.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import List


def normalize_auto_region_name(scope: str) -> str:
    """MeshCore implicit regions use ``#`` + name; stored ``#foo`` is hashed as-is."""
    s = scope.strip()
    if not s:
        return s
    if s.startswith('#'):
        return s
    return '#' + s


def derive_transport_key_auto_region(scope: str) -> bytes:
    """16-byte key: first 16 bytes of SHA256(region string)."""
    name = normalize_auto_region_name(scope)
    return hashlib.sha256(name.encode('utf-8')).digest()[:16]


def compute_transport_code(key16: bytes, payload_type: int, payload: bytes) -> int:
    """First transport code for this key and on-air payload (uint16, little-endian wire)."""
    pt = payload_type & 0x0F
    msg = bytes([pt]) + payload
    digest = hmac.new(key16, msg, hashlib.sha256).digest()
    code = digest[0] | (digest[1] << 8)
    if code == 0:
        return 1
    if code == 0xFFFF:
        return 0xFFFE
    return code


def match_transport_scopes(
    observed_code: int,
    payload_type: int,
    payload: bytes,
    scope_names: List[str],
) -> List[str]:
    """
    Return every provided scope name whose derived transport code equals ``observed_code``.

    Names are matched using the same string you would use in firmware for a
    public / hashtag-style region (with or without a leading ``#``).
    """
    matches: List[str] = []
    for raw in scope_names:
        label = raw.strip()
        if not label or label.startswith('$'):
            continue
        key = derive_transport_key_auto_region(label)
        if compute_transport_code(key, payload_type, payload) == (observed_code & 0xFFFF):
            matches.append(label)
    return matches
