"""
Copyright (c) 2025 Michael Hart: https://github.com/michaelhart/meshcore-decoder
MIT License

Ed25519 signature verification for MeshCore packets
"""

import logging
from typing import Optional
from ..utils.hex import hex_to_bytes, bytes_to_hex

try:
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.backends import default_backend
    CRYPTOGRAPHY_AVAILABLE = True
    ED25519_MODULE_AVAILABLE = False
except ImportError:
    try:
        import ed25519 as ed25519_module
        CRYPTOGRAPHY_AVAILABLE = False
        ED25519_MODULE_AVAILABLE = True
    except ImportError:
        CRYPTOGRAPHY_AVAILABLE = False
        ED25519_MODULE_AVAILABLE = False

logger = logging.getLogger(__name__)

if not CRYPTOGRAPHY_AVAILABLE and not ED25519_MODULE_AVAILABLE:
    logger.warning("No Ed25519 library available. Signature verification disabled.")


class Ed25519SignatureVerifier:
    """Ed25519 signature verification for MeshCore advertisement packets"""

    @staticmethod
    def verify_advertisement_signature(
        public_key_hex: str,
        signature_hex: str,
        timestamp: int,
        app_data_hex: str
    ) -> bool:
        """
        Verify an Ed25519 signature for MeshCore advertisement packets.

        Signed message is public_key + timestamp + app_data (docs/payloads.md).
        We also try timestamp + public_key + app_data in case firmware varies.
        """
        try:
            public_key = hex_to_bytes(public_key_hex)
            signature = hex_to_bytes(signature_hex)
            app_data = hex_to_bytes(app_data_hex)
            timestamp_bytes = timestamp.to_bytes(4, byteorder='little')

            # Primary: public_key + timestamp (LE) + app_data (per payloads.md)
            message_pk_first = public_key + timestamp_bytes + app_data
            if Ed25519SignatureVerifier._verify_signature(signature, message_pk_first, public_key):
                return True

            # Alternative: timestamp + public_key + app_data (in case firmware uses this order)
            message_ts_first = timestamp_bytes + public_key + app_data
            if Ed25519SignatureVerifier._verify_signature(signature, message_ts_first, public_key):
                return True

            return False
        except Exception as error:
            logger.debug('Ed25519 signature verification failed: %s', error)
            return False

    @staticmethod
    def _construct_advert_signed_message(
        public_key_hex: str,
        timestamp: int,
        app_data: bytes
    ) -> bytes:
        """
        Construct the signed message for MeshCore advertisements
        According to MeshCore source (Mesh.cpp lines 242-248):
        Format: public_key (32 bytes) + timestamp (4 bytes LE) + app_data (variable length)
        """
        public_key = hex_to_bytes(public_key_hex)

        # Timestamp (4 bytes, little-endian)
        timestamp_bytes = timestamp.to_bytes(4, byteorder='little')

        # Concatenate: public_key + timestamp + app_data
        message = public_key + timestamp_bytes + app_data

        return message

    @staticmethod
    def _verify_signature(signature: bytes, message: bytes, public_key: bytes) -> bool:
        """Verify Ed25519 signature using available library"""
        if CRYPTOGRAPHY_AVAILABLE:
            return Ed25519SignatureVerifier._verify_with_cryptography(signature, message, public_key)
        elif ED25519_MODULE_AVAILABLE:
            return Ed25519SignatureVerifier._verify_with_ed25519_module(signature, message, public_key)
        else:
            logger.warning("No Ed25519 library available for verification")
            return False

    @staticmethod
    def _verify_with_cryptography(signature: bytes, message: bytes, public_key: bytes) -> bool:
        """Verify using cryptography library"""
        try:
            public_key_obj = ed25519.Ed25519PublicKey.from_public_bytes(public_key)
            public_key_obj.verify(signature, message)
            return True
        except Exception as e:
            logger.debug('Cryptography library verification error: %r', e)
            return False

    @staticmethod
    def _verify_with_ed25519_module(signature: bytes, message: bytes, public_key: bytes) -> bool:
        """Verify using ed25519 module"""
        try:
            # Create public key object
            public_key_obj = ed25519_module.VerifyingKey(public_key)
            public_key_obj.verify(signature, message)
            return True
        except Exception as e:
            logger.debug('Ed25519 module verification error: %r', e)
            return False

    @staticmethod
    def get_signed_message_description(
        public_key_hex: str,
        timestamp: int,
        app_data_hex: str
    ) -> str:
        """Get a human-readable description of what was signed"""
        from datetime import datetime
        ts_str = datetime.fromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S')
        return f"Public Key: {public_key_hex} + Timestamp: {timestamp} ({ts_str}) + App Data: {app_data_hex}"

    @staticmethod
    def get_signed_message_hex(
        public_key_hex: str,
        timestamp: int,
        app_data_hex: str
    ) -> str:
        """Get the hex representation of the signed message for debugging"""
        app_data = hex_to_bytes(app_data_hex)
        message = Ed25519SignatureVerifier._construct_advert_signed_message(
            public_key_hex, timestamp, app_data
        )
        return bytes_to_hex(message)
