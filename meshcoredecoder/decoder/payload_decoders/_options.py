"""
Shared option handling for payload decoders.

Payload decoders accept either:
  - a ``DecryptionOptions`` object (keys only, no segment output), or
  - a dict with ``include_segments`` / ``segment_offset`` and, optionally,
    ``decryption_options`` (a ``DecryptionOptions``) or the legacy flat keys
    ``key_store`` / ``attempt_decryption`` / ``include_raw_ciphertext``.

The caller's object is never modified.
"""

from typing import Any, Optional, Tuple

from ...types.crypto import DecryptionOptions


def split_options(options: Any) -> Tuple[Optional[DecryptionOptions], bool, int]:
    """Return ``(decryption_options, include_segments, segment_offset)``."""
    if options is None:
        return None, False, 0

    if isinstance(options, DecryptionOptions):
        return options, False, 0

    if isinstance(options, dict):
        decryption_options = options.get('decryption_options')
        if decryption_options is None and options.get('key_store') is not None:
            decryption_options = DecryptionOptions(
                key_store=options.get('key_store'),
                attempt_decryption=options.get('attempt_decryption', True),
                include_raw_ciphertext=options.get('include_raw_ciphertext', True),
            )
        return (
            decryption_options,
            bool(options.get('include_segments', False)),
            int(options.get('segment_offset', 0) or 0),
        )

    return None, False, 0


def can_decrypt(decryption_options: Optional[DecryptionOptions]) -> bool:
    """True when a key store is present and decryption is enabled."""
    return bool(
        decryption_options
        and decryption_options.key_store
        and decryption_options.attempt_decryption
    )
