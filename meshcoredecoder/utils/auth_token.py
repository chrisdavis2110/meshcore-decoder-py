"""
Copyright (c) 2025 Michael Hart: https://github.com/michaelhart/meshcore-decoder
MIT License

Authentication token utilities (JWT-style)
"""

import base64
import hashlib
import json
import time
from typing import Dict, Optional, Any
from .hex import bytes_to_hex, hex_to_bytes

# Ed25519 group order
_L = 2**252 + 27742317777372353535851937790883648493


def sign_with_expanded_key(message: bytes, private_key: bytes, public_key: bytes) -> bytes:
    """
    Ed25519 signature using a MeshCore / orlp-ed25519 64-byte private key
    (clamped scalar || nonce prefix), matching orlp's ed25519_sign().
    """
    from nacl.bindings import crypto_scalarmult_ed25519_base_noclamp

    if len(private_key) != 64:
        raise ValueError(f'Invalid private key length: expected 64 bytes, got {len(private_key)}')
    if len(public_key) != 32:
        raise ValueError(f'Invalid public key length: expected 32 bytes, got {len(public_key)}')

    scalar, prefix = private_key[:32], private_key[32:]
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), 'little') % _L
    R = crypto_scalarmult_ed25519_base_noclamp(r.to_bytes(32, 'little'))
    k = int.from_bytes(hashlib.sha512(R + public_key + message).digest(), 'little') % _L
    s = (r + k * int.from_bytes(scalar, 'little')) % _L
    return R + s.to_bytes(32, 'little')


def verify_signature(signature: bytes, message: bytes, public_key: bytes) -> bool:
    """Standard Ed25519 verification (works for signatures from any Ed25519 signer)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519

    if len(signature) != 64 or len(public_key) != 32:
        return False
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


class AuthTokenPayload:
    """JWT-style token payload for MeshCore authentication"""
    def __init__(
        self,
        public_key: str,
        iat: int,
        exp: Optional[int] = None,
        aud: Optional[str] = None,
        **kwargs
    ):
        self.public_key = public_key
        self.iat = iat
        self.exp = exp
        self.aud = aud
        # Add any custom claims
        for key, value in kwargs.items():
            setattr(self, key, value)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        result = {
            'publicKey': self.public_key,
            'iat': self.iat
        }
        if self.exp is not None:
            result['exp'] = self.exp
        if self.aud:
            result['aud'] = self.aud
        # Add custom claims
        for key in dir(self):
            if not key.startswith('_') and key not in ['public_key', 'iat', 'exp', 'aud', 'to_dict']:
                value = getattr(self, key)
                if not callable(value):
                    result[key] = value
        return result


class AuthToken:
    """Encoded auth token structure"""
    def __init__(self, header: str, payload: str, signature: str):
        self.header = header
        self.payload = payload
        self.signature = signature

    def __str__(self) -> str:
        return f"{self.header}.{self.payload}.{self.signature}"


def base64url_encode(data: bytes) -> str:
    """Base64url encode (URL-safe base64 without padding)"""
    base64_str = base64.b64encode(data).decode('utf-8')
    return base64_str.replace('+', '-').replace('/', '_').rstrip('=')


def base64url_decode(str_data: str) -> bytes:
    """Base64url decode"""
    # Add padding back
    base64_str = str_data.replace('-', '+').replace('_', '/')
    while len(base64_str) % 4:
        base64_str += '='
    return base64.b64decode(base64_str)


async def create_auth_token(
    payload_dict: Dict[str, Any],
    private_key_hex: str,
    public_key_hex: str
) -> str:
    """
    Create a signed authentication token

    Args:
        payload_dict: Token payload containing claims
        private_key_hex: 64-byte private key in hex format
        public_key_hex: 32-byte public key in hex format

    Returns:
        JWT-style token string in format: header.payload.signature
    """
    # Create header
    header = {
        'alg': 'Ed25519',
        'typ': 'JWT'
    }

    # Work on a copy; ensure publicKey is present (normalized to uppercase)
    payload_dict = dict(payload_dict)
    payload_dict['publicKey'] = (payload_dict.get('publicKey') or public_key_hex).upper()

    # Ensure iat is set
    if not payload_dict.get('iat'):
        payload_dict['iat'] = int(time.time())

    # Encode header and payload (compact JSON, same as the upstream TypeScript decoder)
    header_encoded = base64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))
    payload_encoded = base64url_encode(json.dumps(payload_dict, separators=(',', ':')).encode('utf-8'))

    # Sign "header.payload"; the signature is uppercase hex (not base64url), as in MeshCore tools
    signing_input = f"{header_encoded}.{payload_encoded}".encode('utf-8')
    signature = sign_with_expanded_key(
        signing_input, hex_to_bytes(private_key_hex), hex_to_bytes(payload_dict['publicKey'])
    )
    return f"{header_encoded}.{payload_encoded}.{bytes_to_hex(signature)}"


async def verify_auth_token(
    token: str,
    expected_public_key_hex: Optional[str] = None
) -> Optional[AuthTokenPayload]:
    """
    Verify and decode an authentication token

    Args:
        token: JWT-style token string
        expected_public_key_hex: Expected public key in hex format (optional)

    Returns:
        Decoded payload if valid, None if invalid
    """
    try:
        # Parse token
        parts = token.split('.')
        if len(parts) != 3:
            return None

        header_encoded, payload_encoded, signature_hex = parts

        # Decode header and payload
        header_bytes = base64url_decode(header_encoded)
        payload_bytes = base64url_decode(payload_encoded)

        header_json = header_bytes.decode('utf-8')
        payload_json = payload_bytes.decode('utf-8')

        header = json.loads(header_json)
        payload = json.loads(payload_json)

        # Validate header
        if header.get('alg') != 'Ed25519' or header.get('typ') != 'JWT':
            return None

        # Validate payload has required fields
        if not payload.get('publicKey') or not payload.get('iat'):
            return None

        # Check if expected public key matches
        if expected_public_key_hex and payload['publicKey'].upper() != expected_public_key_hex.upper():
            return None

        # Check expiration if present
        if payload.get('exp') and int(time.time()) > payload['exp']:
            return None  # Token expired

        # Verify the Ed25519 signature over "header.payload"
        signing_input = f"{header_encoded}.{payload_encoded}".encode('utf-8')
        if not verify_signature(hex_to_bytes(signature_hex), signing_input, hex_to_bytes(payload['publicKey'])):
            return None

        claims = dict(payload)
        return AuthTokenPayload(
            public_key=claims.pop('publicKey'),
            iat=claims.pop('iat'),
            exp=claims.pop('exp', None),
            aud=claims.pop('aud', None),
            **claims
        )
    except Exception:
        return None


def parse_auth_token(token: str) -> Optional[AuthToken]:
    """
    Parse a token without verifying (useful for debugging)

    Args:
        token: JWT-style token string

    Returns:
        Parsed token structure or None if invalid format
    """
    try:
        parts = token.split('.')
        if len(parts) != 3:
            return None

        return AuthToken(header=parts[0], payload=parts[1], signature=parts[2])
    except Exception:
        return None


def decode_auth_token_payload(token: str) -> Optional[Dict[str, Any]]:
    """
    Decode token payload without verification (useful for debugging)

    Args:
        token: JWT-style token string

    Returns:
        Decoded payload or None if invalid format
    """
    try:
        parts = token.split('.')
        if len(parts) != 3:
            return None

        payload_bytes = base64url_decode(parts[1])
        payload_json = payload_bytes.decode('utf-8')
        return json.loads(payload_json)
    except Exception:
        return None
