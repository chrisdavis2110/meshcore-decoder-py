"""
Copyright (c) 2025 Michael Hart: https://github.com/michaelhart/meshcore-decoder
MIT License

Path payload decoder with decryption support
"""

from typing import Optional, Dict, Any, List
from ...types.payloads import PathPayload
from ...types.packet import PayloadSegment
from ...types.enums import PayloadType, PayloadVersion
from ...types.crypto import DecryptionOptions
from ._options import split_options, can_decrypt
from ._peer_secrets import candidate_shared_secrets
from ...utils.hex import byte_to_hex, bytes_to_hex, hex_to_bytes
from ...crypto.channel_crypto import ChannelCrypto


class PathPayloadDecoder:
    @staticmethod
    def decode(
        payload: bytes,
        options: Optional[Dict[str, Any]] = None
    ) -> Optional[PathPayload]:
        """Decode a Path payload with optional decryption"""
        decryption_options, include_segments, segment_offset = split_options(options)
        options = {'include_segments': include_segments, 'segment_offset': segment_offset}

        try:
            # docs/payloads.md: Path = dest_hash(1) + source_hash(1) + cipher MAC(2) + ciphertext.
            # Ciphertext plaintext: path_length(1), path(bytes), extra_type(1), extra(rest).
            # Encrypted format:
            # - destination_hash (1 byte)
            # - source_hash (1 byte)
            # - cipher_mac (2 bytes)
            # - ciphertext (rest of payload) - contains: path_len(1) + path(path_len) + extra_type(1) + extra(variable)

            segments: List[PayloadSegment] = []
            segment_offset = options.get('segment_offset', 0)
            offset = 0

            if len(payload) < 4:
                result = PathPayload(
                    payload_type=PayloadType.Path,
                    version=PayloadVersion.Version1,
                    is_valid=False,
                    errors=['Path payload too short (minimum 4 bytes: dest + source + MAC)'],
                    path_length=0,
                    path_hashes=[],
                    extra_type=0,
                    extra_data=''
                )

                if options.get('include_segments'):
                    result.segments = [PayloadSegment(
                        name='Invalid Path Data',
                        description='Path payload too short (minimum 4 bytes required)',
                        start_byte=segment_offset,
                        end_byte=segment_offset + len(payload) - 1,
                        value=bytes_to_hex(payload)
                    )]

                return result

            # Parse encrypted portion
            destination_hash = byte_to_hex(payload[offset])
            if options.get('include_segments'):
                segments.append(PayloadSegment(
                    name='Destination Hash',
                    description=f'First byte of destination node public key: 0x{destination_hash}',
                    start_byte=segment_offset + offset,
                    end_byte=segment_offset + offset,
                    value=destination_hash
                ))
            offset += 1

            source_hash = byte_to_hex(payload[offset])
            if options.get('include_segments'):
                segments.append(PayloadSegment(
                    name='Source Hash',
                    description=f'First byte of source node public key: 0x{source_hash}',
                    start_byte=segment_offset + offset,
                    end_byte=segment_offset + offset,
                    value=source_hash
                ))
            offset += 1

            cipher_mac = bytes_to_hex(payload[offset:offset + 2])
            if options.get('include_segments'):
                segments.append(PayloadSegment(
                    name='Cipher MAC',
                    description='MAC for encrypted data verification (2 bytes)',
                    start_byte=segment_offset + offset,
                    end_byte=segment_offset + offset + 1,
                    value=cipher_mac
                ))
            offset += 2

            ciphertext = bytes_to_hex(payload[offset:])
            if options.get('include_segments') and len(payload) > offset:
                segments.append(PayloadSegment(
                    name='Ciphertext',
                    description=f'Encrypted path data ({len(payload) - offset} bytes). Contains encrypted plaintext with path_len, path, extra_type, and extra',
                    start_byte=segment_offset + offset,
                    end_byte=segment_offset + len(payload) - 1,
                    value=ciphertext
                ))

            result = PathPayload(
                payload_type=PayloadType.Path,
                version=PayloadVersion.Version1,
                is_valid=True,
                path_length=0,
                path_hashes=[],
                extra_type=0,
                extra_data='',
                destination_hash=destination_hash,
                source_hash=source_hash,
                cipher_mac=cipher_mac,
                ciphertext=ciphertext
            )

            # Attempt decryption if key store is provided (both directions; see _peer_secrets)
            if can_decrypt(decryption_options):
                last_error = None
                for shared_secret in candidate_shared_secrets(
                    decryption_options.key_store, destination_hash, source_hash
                ):
                    decryption_result = ChannelCrypto.decrypt_path_payload(ciphertext, cipher_mac, shared_secret)
                    if decryption_result.success and decryption_result.data:
                        PathPayloadDecoder._apply_decrypted_data(result, decryption_result.data)
                        break
                    last_error = decryption_result.error or last_error
                if not result.decrypted:
                    result.decryption_error = last_error or 'No key matches this source/destination hash pair'

            # If decryption failed, we can't parse the path structure
            # But we still return the encrypted payload info
            if not result.decrypted:
                result.errors = ['Path payload is encrypted and decryption failed or no key provided']

            if options.get('include_segments'):
                result.segments = segments

            return result
        except Exception as error:
            return PathPayload(
                payload_type=PayloadType.Path,
                version=PayloadVersion.Version1,
                is_valid=False,
                errors=[str(error)],
                path_length=0,
                path_hashes=[],
                extra_type=0,
                extra_data=''
            )

    @staticmethod
    def _apply_decrypted_data(result: PathPayload, data: Dict[str, Any]) -> None:
        """Fill the result from a decrypted path: one hex string per hop (path_hash_size bytes each)."""
        path_hash_size = data['path_hash_size']
        path_hash_count = data['path_hash_count']
        path_bytes = data['path']
        path_hashes = [
            bytes_to_hex(path_bytes[i * path_hash_size:(i + 1) * path_hash_size])
            for i in range(path_hash_count)
        ]
        extra_data = bytes_to_hex(data['extra'])

        result.path_length = path_hash_count
        result.path_hashes = path_hashes
        result.extra_type = data['extra_type']
        result.extra_data = extra_data
        result.decrypted = {
            'path_len_byte': data['path_len_byte'],
            'path_hash_size': path_hash_size,
            'path_hash_count': path_hash_count,
            'path_hashes': path_hashes,
            'extra_type': data['extra_type'],
            'extra_data': extra_data,
        }
