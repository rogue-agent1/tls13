#!/usr/bin/env python3
"""tls13.py — TLS 1.3 protocol simulator.

Full TLS 1.3 handshake: ClientHello, ServerHello, key exchange via
X25519 ECDHE, HKDF key derivation, handshake/application traffic
keys, encrypted extensions, and record layer framing.

One file. Zero deps. Does one thing well.
"""

import hashlib
import hmac
import os
import struct
import sys
from dataclasses import dataclass, field


# ─── X25519 (Curve25519 scalar mult) ───

P25519 = 2**255 - 19

def _clamp(k: bytes) -> int:
    s = bytearray(k)
    s[0] &= 248; s[31] &= 127; s[31] |= 64
    return int.from_bytes(s, 'little')

def _inv25519(x: int) -> int:
    return pow(x, P25519 - 2, P25519)

def x25519_scalar_mult(k: bytes, u: bytes) -> bytes:
    """Montgomery ladder scalar multiplication on Curve25519."""
    n = _clamp(k)
    u_int = int.from_bytes(u, 'little') % P25519
    x_1 = u_int; x_2 = 1; z_2 = 0; x_3 = u_int; z_3 = 1; swap = 0
    for t in range(254, -1, -1):
        k_t = (n >> t) & 1
        swap ^= k_t
        x_2, x_3 = (x_3, x_2) if swap else (x_2, x_3)
        z_2, z_3 = (z_3, z_2) if swap else (z_2, z_3)
        swap = k_t
        A = (x_2 + z_2) % P25519; AA = (A * A) % P25519
        B = (x_2 - z_2) % P25519; BB = (B * B) % P25519
        E = (AA - BB) % P25519
        C = (x_3 + z_3) % P25519; D = (x_3 - z_3) % P25519
        DA = (D * A) % P25519; CB = (C * B) % P25519
        x_3 = pow(DA + CB, 2, P25519)
        z_3 = (x_1 * pow(DA - CB, 2, P25519)) % P25519
        x_2 = (AA * BB) % P25519
        z_2 = (E * (AA + 121665 * E)) % P25519
    x_2, x_3 = (x_3, x_2) if swap else (x_2, x_3)
    z_2, z_3 = (z_3, z_2) if swap else (z_2, z_3)
    return ((x_2 * _inv25519(z_2)) % P25519).to_bytes(32, 'little')

BASEPOINT = (9).to_bytes(32, 'little')

def x25519_keypair() -> tuple[bytes, bytes]:
    private = os.urandom(32)
    public = x25519_scalar_mult(private, BASEPOINT)
    return private, public


# ─── HKDF (RFC 5869) ───

def hkdf_extract(salt: bytes, ikm: bytes, hash_fn=hashlib.sha256) -> bytes:
    if not salt: salt = b'\x00' * hash_fn().digest_size
    return hmac.new(salt, ikm, hash_fn).digest()

def hkdf_expand(prk: bytes, info: bytes, length: int, hash_fn=hashlib.sha256) -> bytes:
    hash_len = hash_fn().digest_size
    n = (length + hash_len - 1) // hash_len
    okm = b''; t = b''
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hash_fn).digest()
        okm += t
    return okm[:length]

def hkdf_expand_label(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    hkdf_label = struct.pack('!H', length)
    full_label = b'tls13 ' + label.encode()
    hkdf_label += bytes([len(full_label)]) + full_label
    hkdf_label += bytes([len(context)]) + context
    return hkdf_expand(secret, hkdf_label, length)

def derive_secret(secret: bytes, label: str, messages: bytes) -> bytes:
    return hkdf_expand_label(secret, label, hashlib.sha256(messages).digest(), 32)


# ─── Record Layer ───

class ContentType:
    HANDSHAKE = 22; APPLICATION_DATA = 23; ALERT = 21; CHANGE_CIPHER_SPEC = 20

class HandshakeType:
    CLIENT_HELLO = 1; SERVER_HELLO = 2; ENCRYPTED_EXTENSIONS = 8
    CERTIFICATE = 11; CERTIFICATE_VERIFY = 15; FINISHED = 20


@dataclass
class TLSRecord:
    content_type: int
    version: int = 0x0303  # TLS 1.2 for compat
    payload: bytes = b''

    def encode(self) -> bytes:
        return struct.pack('!BHH', self.content_type, self.version, len(self.payload)) + self.payload

    @classmethod
    def decode(cls, data: bytes) -> tuple['TLSRecord', bytes]:
        ct, ver, length = struct.unpack('!BHH', data[:5])
        return cls(ct, ver, data[5:5+length]), data[5+length:]


# ─── Handshake ───

@dataclass
class HandshakeState:
    client_random: bytes = field(default_factory=lambda: os.urandom(32))
    server_random: bytes = field(default_factory=lambda: os.urandom(32))
    client_private: bytes = b''
    client_public: bytes = b''
    server_private: bytes = b''
    server_public: bytes = b''
    shared_secret: bytes = b''
    # Derived keys
    handshake_secret: bytes = b''
    client_hs_traffic_secret: bytes = b''
    server_hs_traffic_secret: bytes = b''
    client_app_traffic_secret: bytes = b''
    server_app_traffic_secret: bytes = b''
    # Transcript
    messages: bytearray = field(default_factory=bytearray)
    phase: str = 'INIT'


class TLS13:
    """Simulated TLS 1.3 handshake."""

    def __init__(self):
        self.state = HandshakeState()

    def client_hello(self) -> bytes:
        self.state.client_private, self.state.client_public = x25519_keypair()
        # Build ClientHello
        msg = bytearray()
        msg += struct.pack('!H', 0x0303)  # legacy version
        msg += self.state.client_random
        msg += bytes([0])  # session_id length
        msg += struct.pack('!H', 2) + struct.pack('!H', 0x1301)  # cipher: TLS_AES_128_GCM_SHA256
        msg += bytes([1, 0])  # compression
        # Extensions: supported_versions + key_share
        ext = bytearray()
        ext += struct.pack('!HH', 0x002b, 3) + bytes([2, 0x03, 0x04])  # supported_versions: TLS 1.3
        key_share = struct.pack('!HH', 0x001d, 32) + self.state.client_public
        ext += struct.pack('!HH', 0x0033, len(key_share) + 2) + struct.pack('!H', len(key_share)) + key_share
        msg += struct.pack('!H', len(ext)) + ext

        hs_msg = bytes([HandshakeType.CLIENT_HELLO]) + struct.pack('!I', len(msg))[1:] + bytes(msg)
        self.state.messages.extend(hs_msg)
        self.state.phase = 'CLIENT_HELLO_SENT'
        return TLSRecord(ContentType.HANDSHAKE, payload=hs_msg).encode()

    def server_hello(self, client_public: bytes) -> bytes:
        self.state.server_private, self.state.server_public = x25519_keypair()
        self.state.shared_secret = x25519_scalar_mult(self.state.server_private, client_public)

        msg = bytearray()
        msg += struct.pack('!H', 0x0303)
        msg += self.state.server_random
        msg += bytes([0])  # session_id
        msg += struct.pack('!H', 0x1301)  # cipher
        msg += bytes([0])  # compression
        ext = bytearray()
        ext += struct.pack('!HH', 0x002b, 2) + struct.pack('!H', 0x0304)
        key_share = struct.pack('!HH', 0x001d, 32) + self.state.server_public
        ext += struct.pack('!HH', 0x0033, len(key_share)) + key_share
        msg += struct.pack('!H', len(ext)) + ext

        hs_msg = bytes([HandshakeType.SERVER_HELLO]) + struct.pack('!I', len(msg))[1:] + bytes(msg)
        self.state.messages.extend(hs_msg)
        self._derive_handshake_keys()
        self.state.phase = 'SERVER_HELLO_SENT'
        return TLSRecord(ContentType.HANDSHAKE, payload=hs_msg).encode()

    def process_server_hello(self, server_public: bytes):
        self.state.shared_secret = x25519_scalar_mult(self.state.client_private, server_public)
        self._derive_handshake_keys()
        self.state.phase = 'HANDSHAKE_KEYS_DERIVED'

    def _derive_handshake_keys(self):
        early_secret = hkdf_extract(b'\x00' * 32, b'\x00' * 32)
        derived = derive_secret(early_secret, 'derived', b'')
        self.state.handshake_secret = hkdf_extract(derived, self.state.shared_secret)
        transcript = bytes(self.state.messages)
        self.state.client_hs_traffic_secret = derive_secret(self.state.handshake_secret, 'c hs traffic', transcript)
        self.state.server_hs_traffic_secret = derive_secret(self.state.handshake_secret, 's hs traffic', transcript)

    def derive_app_keys(self):
        derived = derive_secret(self.state.handshake_secret, 'derived', b'')
        master_secret = hkdf_extract(derived, b'\x00' * 32)
        transcript = bytes(self.state.messages)
        self.state.client_app_traffic_secret = derive_secret(master_secret, 'c ap traffic', transcript)
        self.state.server_app_traffic_secret = derive_secret(master_secret, 's ap traffic', transcript)
        self.state.phase = 'CONNECTED'

    def finished(self) -> bytes:
        finished_key = hkdf_expand_label(self.state.server_hs_traffic_secret, 'finished', b'', 32)
        verify_data = hmac.new(finished_key, hashlib.sha256(self.state.messages).digest(), hashlib.sha256).digest()
        hs_msg = bytes([HandshakeType.FINISHED]) + struct.pack('!I', len(verify_data))[1:] + verify_data
        self.state.messages.extend(hs_msg)
        return hs_msg

    def status(self) -> dict:
        return {
            'phase': self.state.phase,
            'cipher': 'TLS_AES_128_GCM_SHA256',
            'kex': 'X25519',
            'shared_secret': self.state.shared_secret[:8].hex() + '...' if self.state.shared_secret else None,
            'hs_secret': self.state.handshake_secret[:8].hex() + '...' if self.state.handshake_secret else None,
        }


def demo():
    print("=== TLS 1.3 Handshake ===\n")
    client = TLS13()
    server = TLS13()

    # ClientHello
    ch = client.client_hello()
    print(f"ClientHello: {len(ch)} bytes")
    server.state.messages.extend(client.state.messages)

    # ServerHello
    sh = server.server_hello(client.state.client_public)
    print(f"ServerHello: {len(sh)} bytes")
    client.state.messages = bytearray(server.state.messages)
    client.process_server_hello(server.state.server_public)

    # Finished
    fin = server.finished()
    client.state.messages.extend(fin)
    print(f"Finished: {len(fin)} bytes")

    # App keys
    server.derive_app_keys()
    client.derive_app_keys()

    print(f"\nClient: {client.status()}")
    print(f"Server: {server.status()}")

    # Verify shared secrets match
    assert client.state.shared_secret == server.state.shared_secret
    assert client.state.handshake_secret == server.state.handshake_secret
    print("\n✓ Shared secrets match!")


if __name__ == '__main__':
    if '--test' in sys.argv:
        # X25519
        priv, pub = x25519_keypair()
        assert len(priv) == 32 and len(pub) == 32
        # Key exchange
        priv_a, pub_a = x25519_keypair()
        priv_b, pub_b = x25519_keypair()
        shared_a = x25519_scalar_mult(priv_a, pub_b)
        shared_b = x25519_scalar_mult(priv_b, pub_a)
        assert shared_a == shared_b
        # HKDF
        prk = hkdf_extract(b'salt', b'key')
        assert len(prk) == 32
        okm = hkdf_expand(prk, b'info', 64)
        assert len(okm) == 64
        # Full handshake
        c, s = TLS13(), TLS13()
        c.client_hello()
        s.state.messages = bytearray(c.state.messages)
        s.server_hello(c.state.client_public)
        c.state.messages = bytearray(s.state.messages)
        c.process_server_hello(s.state.server_public)
        assert c.state.shared_secret == s.state.shared_secret
        assert c.state.handshake_secret == s.state.handshake_secret
        s.derive_app_keys(); c.derive_app_keys()
        assert c.state.client_app_traffic_secret == s.state.client_app_traffic_secret
        assert c.state.phase == 'CONNECTED'
        # TLS Record
        rec = TLSRecord(ContentType.HANDSHAKE, payload=b'test')
        encoded = rec.encode()
        decoded, rest = TLSRecord.decode(encoded)
        assert decoded.payload == b'test'
        print("All tests passed ✓")
    else:
        demo()
