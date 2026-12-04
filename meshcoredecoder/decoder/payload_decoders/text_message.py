"""
Copyright (c) 2025 Michael Hart: https://github.com/michaelhart/meshcore-decoder
MIT License

TextMessage payload decoder with decryption support
"""

from typing import Optional, Dict, Any, List
from ...types.payloads import TextMessagePayload
from ...types.packet import PayloadSegment
from ...types.enums import PayloadType, PayloadVersion
from ...types.crypto import DecryptionOptions
from ._options import split_options, can_decrypt
from ._peer_secrets import candidate_shared_secrets
from ...utils.hex import byte_to_hex, bytes_to_hex, hex_to_bytes
from ...crypto.channel_crypto import ChannelCrypto


class TextMessagePayloadDecoder:
    @staticmethod
    def decode(
        payload: bytes,
        options: Optional[DecryptionOptions] = None
    ) -> Optional[TextMessagePayload]:
        """Decode a TextMessage payload with optional decryption"""
        decryption_options, include_segments, segment_offset = split_options(options)
        options = {'include_segments': include_segments, 'segment_offset': segment_offset}

        try:
            # docs/payloads.md: TextMessage = dest_hash(1) + source_hash(1) + cipher MAC(2) + ciphertext.
            # Ciphertext plaintext: timestamp(4), txt_type+attempt(1), message(rest). txt_type: 0=plain, 1=CLI, 2=signed.
            # - destination_hash (1 byte)
            # - source_hash (1 byte)
            # - cipher_mac (2 bytes)
            # - ciphertext (rest of payload)

            if len(payload) < 4:
                result = TextMessagePayload(
                    payload_type=PayloadType.TextMessage,
                    version=PayloadVersion.Version1,
                    is_valid=False,
                    errors=['TextMessage payload too short (minimum 4 bytes: dest + source + MAC)'],
                    destination_hash='',
                    source_hash='',
                    cipher_mac='',
                    ciphertext='',
                    ciphertext_length=0
                )

                if options.get('include_segments'):
                    result.segments = [PayloadSegment(
                        name='Invalid TextMessage Data',
                        description='TextMessage payload too short (minimum 4 bytes required)',
                        start_byte=options.get('segment_offset', 0),
                        end_byte=(options.get('segment_offset', 0) + len(payload) - 1),
                        value=bytes_to_hex(payload)
                    )]

                return result

            segments: List[PayloadSegment] = []
            segment_offset = options.get('segment_offset', 0)
            offset = 0

            # Parse destination hash (1 byte)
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

            # Parse source hash (1 byte)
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

            # Parse cipher MAC (2 bytes)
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

            # Parse ciphertext (remaining bytes)
            ciphertext = bytes_to_hex(payload[offset:])
            if options.get('include_segments') and len(payload) > offset:
                segments.append(PayloadSegment(
                    name='Ciphertext',
                    description=f'Encrypted message data ({len(payload) - offset} bytes). Contains encrypted plaintext with timestamp, flags, and message',
                    start_byte=segment_offset + offset,
                    end_byte=segment_offset + len(payload) - 1,
                    value=ciphertext
                ))

            # Initialize decrypted_data before using it
            decrypted_data: Optional[Dict[str, Any]] = None

            result = TextMessagePayload(
                payload_type=PayloadType.TextMessage,
                version=PayloadVersion.Version1,
                is_valid=True,
                destination_hash=destination_hash,
                source_hash=source_hash,
                cipher_mac=cipher_mac,
                ciphertext=ciphertext,
                ciphertext_length=len(payload) - 4,
                decrypted=decrypted_data
            )

            # Attempt decryption if key store is provided (both directions; see _peer_secrets)
            if can_decrypt(decryption_options):
                last_error = None
                for shared_secret in candidate_shared_secrets(
                    decryption_options.key_store, destination_hash, source_hash
                ):
                    decryption_result = ChannelCrypto.decrypt_text_message_payload(ciphertext, cipher_mac, shared_secret)
                    if decryption_result.success and decryption_result.data:
                        result.decrypted = decryption_result.data
                        break
                    last_error = decryption_result.error or last_error
                if not result.decrypted:
                    result.decryption_error = last_error or 'No key matches this source/destination hash pair'

            if options.get('include_segments'):
                result.segments = segments

            return result
        except Exception as error:
            return TextMessagePayload(
                payload_type=PayloadType.TextMessage,
                version=PayloadVersion.Version1,
                is_valid=False,
                errors=[str(error)],
                destination_hash='',
                source_hash='',
                cipher_mac='',
                ciphertext='',
                ciphertext_length=0
            )
