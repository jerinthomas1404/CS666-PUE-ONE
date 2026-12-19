"""Teaching demo of PUE-One and PUE-List (Weninger and Andreeva, 2026). Not for real use.

Shows:  1. both schemes decrypt correctly after many updates
        2. the forgery that works when the header has no hash (App. A.8)
        3. the attack on PUE-One when one update token leaks
        4. decryption time against number of updates

Needs:  pip install cryptography        Run:  python3 pue_demo.py
"""
import hashlib
import os
import statistics
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

Z = 16               # seed and key length in bytes
ZERO = bytes(Z)      # seed 0 means "no mask yet"
MAX_UPDATES = 50     # the parameter p of PUE-List


def new_key():
    return os.urandom(Z)


def xor(a, b):
    assert len(a) == len(b)
    n = len(a)
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(n, "big")


def ctr(key, start, data):
    return Cipher(algorithms.AES(key), modes.CTR(start)).encryptor().update(data)


def G(seed, n):                      # PRG: AES-CTR keystream
    return ctr(seed, ZERO, bytes(n))


def H(data):
    return hashlib.sha256(data).digest()


def se_enc(k, m):                    # SE: AES-CTR with a random start, not authenticated
    iv = os.urandom(16)
    return iv + ctr(k, iv, m)


def se_dec(k, c):
    return ctr(k, c[:16], c[16:])


def ae_enc(k, m):                    # AE: AES-GCM
    nonce = os.urandom(12)
    return nonce + AESGCM(k).encrypt(nonce, m, None)


def ae_dec(k, c):                    # raises InvalidTag if c was tampered with
    return AESGCM(k).decrypt(c[:12], c[12:], None)


class PUEOne:
    """header = AE(k; h, kd, seed)      body = c0 xor G(seed)"""

    def enc(self, k, m):
        kd = new_key()
        c0 = se_enc(kd, m)
        return ae_enc(k, H(c0) + kd + ZERO), c0

    def token(self, k_old, k_new, header):
        p = ae_dec(k_old, header)
        h, kd, old = p[:32], p[32:48], p[48:]
        new = new_key()
        return ae_enc(k_new, h + kd + new), old, new

    def update(self, token, ct):
        header, old, new = token
        body = ct[1]
        if old != ZERO:
            body = xor(body, G(old, len(body)))
        return header, xor(body, G(new, len(body)))

    def dec(self, k, ct):
        p = ae_dec(k, ct[0])
        h, kd, seed = p[:32], p[32:48], p[48:]
        c0 = ct[1] if seed == ZERO else xor(ct[1], G(seed, len(ct[1])))
        return se_dec(kd, c0) if H(c0) == h else None


class NoHash(PUEOne):
    """The first attempt: no hash in the header, AE instead of SE for the body."""

    def enc(self, k, m):
        kd = new_key()
        return ae_enc(k, kd + ZERO), ae_enc(kd, m)

    def token(self, k_old, k_new, header):
        p = ae_dec(k_old, header)
        new = new_key()
        return ae_enc(k_new, p[:16] + new), p[16:], new

    def dec(self, k, ct):
        p = ae_dec(k, ct[0])
        kd, seed = p[:16], p[16:]
        x = ct[1] if seed == ZERO else xor(ct[1], G(seed, len(ct[1])))
        try:
            return ae_dec(kd, x)
        except InvalidTag:
            return None


class PUEList:
    """header = (st, AE(k; h, kd, st, list of seeds))      body = c0 xor G(s1) xor G(s2) ..."""

    @staticmethod
    def _pack(seeds):                # fixed length, so the header does not reveal the age
        return bytes([len(seeds)]) + b"".join(seeds).ljust(MAX_UPDATES * Z, b"\0")

    @staticmethod
    def _open(k, header):
        st, main = header[:Z], header[Z:]
        p = ae_dec(k, main)
        h, kd, st2, count, rest = p[:32], p[32:48], p[48:64], p[64], p[65:]
        assert st == st2
        return h, kd, st, [rest[i * Z:(i + 1) * Z] for i in range(count)]

    def enc(self, k, m):
        kd, st = new_key(), new_key()
        c0 = se_enc(kd, m)
        return st + ae_enc(k, H(c0) + kd + st + self._pack([])), c0

    def token(self, k_old, k_new, header):
        h, kd, st, seeds = self._open(k_old, header)
        assert len(seeds) < MAX_UPDATES, "update limit reached"
        s, st_new = new_key(), new_key()
        plain = st_new + ae_enc(k_new, h + kd + st_new + self._pack(seeds + [s])) + s
        return xor(plain, G(st, len(plain)))

    def update(self, token, ct):
        plain = xor(token, G(ct[0][:Z], len(token)))
        return plain[:-Z], xor(ct[1], G(plain[-Z:], len(ct[1])))

    def dec(self, k, ct):
        h, kd, _, seeds = self._open(k, ct[0])
        c0 = ct[1]
        for s in seeds:
            c0 = xor(c0, G(s, len(c0)))
        return se_dec(kd, c0) if H(c0) == h else None


def age(scheme, k, ct, updates):
    """Rotate the key `updates` times. Returns the last key and ciphertext."""
    for _ in range(updates):
        k_new = new_key()
        ct = scheme.update(scheme.token(k, k_new, ct[0]), ct)
        k = k_new
    return k, ct


def forge(scheme, hash_len, body_enc):
    """A holds k1 only. It tries to make a new valid ciphertext under the secret k2."""
    k1, k2 = new_key(), new_key()
    ct1 = scheme.enc(k1, b"pay alice 10")
    kd = ae_dec(k1, ct1[0])[hash_len:hash_len + Z]    # opened with the leaked k1
    x = ct1[1]                                        # fresh ciphertext, so no mask yet
    B = xor(x, body_enc(kd, b"pay mallory!"))         # same length as the original
    ct2 = scheme.update(scheme.token(k1, k2, ct1[0]), ct1)
    return scheme.dec(k2, (ct2[0], xor(ct2[1], B)))


def token_leak():
    """A sees the body after one update, plus the token of the next epoch. No keys."""
    s, k1, k2, k3 = PUEOne(), new_key(), new_key(), new_key()
    ct1 = s.enc(k1, b"a secret message")
    ct2 = s.update(s.token(k1, k2, ct1[0]), ct1)
    _, old_seed, _ = s.token(k2, k3, ct2[0])          # this token leaks
    return xor(ct2[1], G(old_seed, len(ct2[1]))) == ct1[1]


def decryption_times(scheme, counts, size=32 * 1024, runs=300):
    out = []
    for n in counts:
        k0, m = new_key(), os.urandom(size)
        k, ct = age(scheme, k0, scheme.enc(k0, m), n)
        assert scheme.dec(k, ct) == m
        samples = []
        for _ in range(runs):
            t = time.perf_counter()
            scheme.dec(k, ct)
            samples.append((time.perf_counter() - t) * 1e6)
        out.append(statistics.median(samples))
    return out


if __name__ == "__main__":
    for scheme in (PUEOne(), PUEList()):
        k0 = new_key()
        k, ct = age(scheme, k0, scheme.enc(k0, b"hello"), MAX_UPDATES)
        print(f"{type(scheme).__name__}: correct after {MAX_UPDATES} updates:", scheme.dec(k, ct) == b"hello")

    print("\nForgery without the hash:", forge(NoHash(), 0, ae_enc))
    print("Forgery against PUE-One: ", forge(PUEOne(), 32, se_enc))
    print("Leaked token reveals the original body:", token_leak())

    counts = [1, 10, 25, 50]
    print("\nMedian decryption time in microseconds, 32 KB message")
    print("updates ", *(f"{n:>7}" for n in counts))
    for scheme in (PUEOne(), PUEList()):
        print(f"{type(scheme).__name__:<8}", *(f"{t:>7.0f}" for t in decryption_times(scheme, counts)))
