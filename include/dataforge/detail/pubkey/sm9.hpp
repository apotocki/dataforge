/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SM9 (GM/T 0044-2016, GB/T 38635-2020): the identity-based signature, key encapsulation,
// encryption (the KDF stream or SM4) and key exchange over the BN curve of sm9_pairing.hpp.

#include <algorithm>
#include <array>
#include <functional>
#include <span>
#include <stdexcept>
#include <vector>

#include "sm9_pairing.hpp"
#include "../ciphers/sm4.hpp"
#include "sm2.hpp" // sm2_random, fill_random, sm3_digest, kdf, the DER helpers

namespace dataforge {

using sm9_random = sm2_random;

enum class sm9_signature_format
{
    raw, // h (32 bytes) || S (04 || x || y, 65 bytes)
    der  // SEQUENCE { h OCTET STRING, S BIT STRING } (GmSSL)
};

// the cipher of the SM9 encryption; the values are the EnType of SM9Cipher (GmSSL, gmsm)
enum class sm9_encryption_mode
{
    stream = 0,  // C2 = M ^ K1, K1 as long as M (the KDF stream)
    sm4_ecb = 1, // SM4-ECB with PKCS#7 padding (the block cipher of the standard's example)
    sm4_cbc = 2, // IV (16) || SM4-CBC with PKCS#7 padding
    sm4_ofb = 4, // IV (16) || SM4-OFB
    sm4_cfb = 8  // IV (16) || SM4-CFB (128-bit feedback)
};

// C3 of the encryption: SM3(C2 || K2) of the standard (and gmsm), or HMAC-SM3 with the key K2 over C2
// (GmSSL); the decryption takes either
enum class sm9_mac
{
    sm3,
    hmac_sm3
};

// the form of the ciphertext
enum class sm9_ciphertext_format
{
    raw, // C1 (x || y, 64 bytes) || C3 (32) || C2
    der  // SM9Cipher of GM/T 0080 (GmSSL, gmsm): SEQUENCE { EnType INTEGER, C1 BIT STRING (04 || x || y),
         //     C3 OCTET STRING, CipherText OCTET STRING }; the decryption takes the mode from EnType
};

// the hid of the standard
inline constexpr unsigned char sm9_hid_sign = 0x01;
inline constexpr unsigned char sm9_hid_exchange = 0x02;
inline constexpr unsigned char sm9_hid_encrypt = 0x03;

struct sm9_encryption_options
{
    sm9_encryption_mode mode = sm9_encryption_mode::stream;
    sm9_ciphertext_format format = sm9_ciphertext_format::raw;
    sm9_mac mac = sm9_mac::sm3;
    unsigned char hid = sm9_hid_encrypt;
};

namespace sm9_detail {

using limb_t = ecc_detail::default_limb_t;
using engine_t = pairing_engine<limb_t>;
using elem = engine_t::elem;
using g1_affine = engine_t::curve_t::affine;
using g2_affine = engine_t::g2_affine;
using fp12 = engine_t::fp12;

inline constexpr size_t fsize = 32;

using sm2_detail::fill_random;
using sm2_detail::sm3_digest;

// H1 / H2 (prefix 1 / 2): Ha = SM3(prefix || Z || 1) || SM3(prefix || Z || 2), the first 40 bytes,
// h = (Ha mod (n - 1)) + 1. The SM3 state given has absorbed prefix || Z.
inline elem hash_to_range(sm3_detail::sm3_impl const& h)
{
    unsigned char ha[64];
    for (unsigned char ct = 1; ct <= 2; ++ct) {
        sm3_detail::sm3_impl c = h;
        const unsigned char cb[4] = { 0, 0, 0, ct };
        c.input(cb, 4);
        sm3_digest(c, ha + 32 * (ct - 1));
    }
    auto const& fn = engine().fn();
    elem m;
    ecc_detail::sub(m, fn.modulus(), elem::from_limb(1));
    // the 320-bit value modulo m, bit by bit
    elem r = elem::zero();
    for (size_t i = 0; i < 320; ++i) {
        const unsigned bit = (ha[i / 8] >> (7 - i % 8)) & 1;
        typename elem::limb_type c = ecc_detail::add(r, r, r);
        if (bit) {
            typename elem::limb_type c2 = 0;
            r.v[0] = ecc_detail::addc(r.v[0], typename elem::limb_type(1), c2);
            for (size_t j = 1; j < elem::limb_count && c2; ++j) r.v[j] = ecc_detail::addc(r.v[j], typename elem::limb_type(0), c2);
            c += c2;
        }
        if (c || compare(r, m) >= 0) ecc_detail::sub(r, r, m);
    }
    ecc_detail::add(r, r, elem::from_limb(1));
    return r;
}

// H1(ID || hid, n)
inline elem h1(std::span<const unsigned char> id, unsigned char hid)
{
    sm3_detail::sm3_impl h;
    const unsigned char prefix = 1;
    h.input(&prefix, 1);
    if (!id.empty()) h.input(id.data(), id.size());
    h.input(&hid, 1);
    return hash_to_range(h);
}

// a scalar in [1, n - 1] from 32 bytes
inline elem scalar_of(std::span<const unsigned char> b, const char* what)
{
    if (b.size() != fsize) throw std::invalid_argument(std::string("sm9: wrong ") + what + " size, 32 bytes expected");
    const elem k = elem::from_be(b.data(), b.size());
    if (k.is_zero() || compare(k, engine().fn().modulus()) >= 0) throw std::invalid_argument(std::string("sm9: wrong ") + what + ", it must be in [1, n - 1]");
    return k;
}

inline elem random_scalar(sm9_random const& rng)
{
    return sm2_detail::random_scalar(engine().g1(), rng);
}

inline g1_affine g1_point(std::span<const unsigned char> b, const char* what)
{
    g1_affine p;
    if (!engine().g1().decode(p, b)) throw std::invalid_argument(std::string("sm9: wrong ") + what + " (a point of G1 expected: 65 bytes 04 || x || y or 64 bytes)");
    return p;
}

inline g2_affine g2_point(std::span<const unsigned char> b, const char* what)
{
    g2_affine p;
    if (!engine().g2_decode(p, b)) throw std::invalid_argument(std::string("sm9: wrong ") + what + " (a point of G2 expected: 129 bytes 04 || x || y or 128 bytes)");
    return p;
}

inline std::array<unsigned char, 65> encode_g1(g1_affine const& p)
{
    std::array<unsigned char, 65> r;
    engine().g1().encode(r.data(), p);
    return r;
}

inline std::array<unsigned char, 129> encode_g2(g2_affine const& p)
{
    std::array<unsigned char, 129> r;
    engine().g2_encode(r.data(), p);
    return r;
}

inline std::array<unsigned char, 384> encode_gt(fp12 const& w)
{
    std::array<unsigned char, 384> r;
    engine().fp12_to_bytes(r.data(), w);
    return r;
}

// t2 = s (H1(ID || hid) + s)^-1 mod n, the scalar of the user key
inline elem user_scalar(elem const& s, std::span<const unsigned char> id, unsigned char hid)
{
    auto const& fn = engine().fn();
    elem t1, sm = fn.to_mont(s);
    fn.add(t1, fn.to_mont(h1(id, hid)), sm);
    if (t1.is_zero()) throw std::runtime_error("sm9: the master key gives no key for this ID, generate another master key");
    fn.inv(t1, t1);
    fn.mul(t1, t1, sm);
    return fn.from_mont(t1);
}

// Q = H1(ID || hid) P1 + Ppub-e
inline g1_affine user_public(g1_affine const& ppube, std::span<const unsigned char> id, unsigned char hid)
{
    auto const& c = engine().g1();
    return c.to_affine(c.add(c.mul_base(h1(id, hid)), c.to_jacobian(ppube)));
}

struct signature
{
    elem h;
    g1_affine s;
};

// the signature: the SM3 state h2 has absorbed 0x02 || M
inline signature sign(sm3_detail::sm3_impl const& h2, g1_affine const& ds, g2_affine const& ppubs, sm9_random const& rng)
{
    auto const& e = engine();
    auto const& fn = e.fn();
    const fp12 g = e.pairing(e.g1().g(), ppubs);
    for (;;) {
        const elem r = random_scalar(rng);
        const auto w = encode_gt(e.fp12_pow(g, r));
        sm3_detail::sm3_impl hc = h2;
        hc.input(w.data(), w.size());
        const elem h = hash_to_range(hc);
        elem l;
        fn.sub(l, fn.to_mont(r), fn.to_mont(h));
        if (l.is_zero()) continue;
        return { h, e.g1().to_affine(e.g1().mul(fn.from_mont(l), ds)) };
    }
}

inline bool verify(sm3_detail::sm3_impl const& h2, g2_affine const& ppubs, std::span<const unsigned char> id, unsigned char hid, signature const& sig)
{
    auto const& e = engine();
    if (sig.h.is_zero() || compare(sig.h, e.fn().modulus()) >= 0) return false;
    if (sig.s.infinity || !e.g1().on_curve(sig.s)) return false;
    const fp12 t = e.fp12_pow(e.pairing(e.g1().g(), ppubs), sig.h);
    const auto p = e.g2_to_affine(e.g2_add(e.g2_mul(h1(id, hid), e.g2_to_jacobian(e.p2())), e.g2_to_jacobian(ppubs)));
    const auto w = encode_gt(e.fp12_mul(e.pairing(sig.s, p), t));
    sm3_detail::sm3_impl hc = h2;
    hc.input(w.data(), w.size());
    return hash_to_range(hc) == sig.h;
}

inline std::vector<unsigned char> encode_signature(signature const& sig, sm9_signature_format fmt)
{
    unsigned char h[fsize];
    sig.h.to_be(h);
    const auto s = encode_g1(sig.s);
    if (fmt == sm9_signature_format::raw) {
        std::vector<unsigned char> o(h, h + fsize);
        o.insert(o.end(), s.begin(), s.end());
        return o;
    }
    std::vector<unsigned char> content;
    sm2_detail::der_octets(content, h, fsize);
    content.push_back(0x03); // BIT STRING: no unused bits, then the point
    sm2_detail::der_length(content, s.size() + 1);
    content.push_back(0);
    content.insert(content.end(), s.begin(), s.end());
    return sm2_detail::der_sequence(content);
}

// false if malformed (the point is checked by verify)
inline bool decode_signature(std::span<const unsigned char> b, sm9_signature_format fmt, signature& sig) noexcept
{
    std::span<const unsigned char> h, s;
    if (fmt == sm9_signature_format::raw) {
        if (b.size() != fsize + 65) return false;
        h = b.first(fsize);
        s = b.subspan(fsize);
    } else {
        sm2_detail::der_reader outer{ b };
        std::span<const unsigned char> seq, bits;
        if (!outer.next(0x30, seq) || !outer.s.empty()) return false;
        sm2_detail::der_reader in{ seq };
        if (!in.next(0x04, h) || !in.next(0x03, bits) || !in.s.empty() || h.size() != fsize || bits.size() != 66 || bits[0] != 0) return false;
        s = bits.subspan(1);
    }
    if (s[0] != 4) return false;
    sig.h = elem::from_be(h.data(), fsize);
    auto const& f = engine().fp();
    sig.s.infinity = false;
    return f.from_bytes(sig.s.x, s.data() + 1, fsize) && f.from_bytes(sig.s.y, s.data() + 33, fsize);
}

// the key encapsulation: K = KDF(C || w || ID, klen), C = r Q (x || y), w = e(Ppub-e, P2)^r; K is
// generated again while its first check_len bytes are zero
struct encapsulation
{
    std::vector<unsigned char> key;
    std::array<unsigned char, 64> c; // x || y
};

inline encapsulation encapsulate(g1_affine const& ppube, std::span<const unsigned char> id, unsigned char hid, size_t klen, size_t check_len, sm9_random const& rng)
{
    auto const& e = engine();
    const auto q = user_public(ppube, id, hid);
    const fp12 g = e.pairing(ppube, e.p2());
    encapsulation res;
    res.key.resize(klen);
    for (;;) {
        const elem r = random_scalar(rng);
        const auto c = encode_g1(e.g1().to_affine(e.g1().mul(r, q)));
        const auto w = encode_gt(e.fp12_pow(g, r));
        std::vector<unsigned char> z(c.begin() + 1, c.end());
        z.insert(z.end(), w.begin(), w.end());
        z.insert(z.end(), id.begin(), id.end());
        sm2_detail::kdf(z, res.key.data(), klen);
        if (check_len && std::all_of(res.key.begin(), res.key.begin() + check_len, [](unsigned char x) { return x == 0; })) continue;
        std::copy(c.begin() + 1, c.end(), res.c.begin());
        return res;
    }
}

inline std::vector<unsigned char> decapsulate(g2_affine const& de, std::span<const unsigned char> id, g1_affine const& c, size_t klen)
{
    auto const& e = engine();
    const auto cb = encode_g1(c);
    const auto w = encode_gt(e.pairing(c, de));
    std::vector<unsigned char> z(cb.begin() + 1, cb.end());
    z.insert(z.end(), w.begin(), w.end());
    z.insert(z.end(), id.begin(), id.end());
    std::vector<unsigned char> k(klen);
    sm2_detail::kdf(z, k.data(), klen);
    return k;
}

// SM4 on bytes (the words are big-endian)
class sm4_block
{
public:
    explicit sm4_block(const unsigned char* key) noexcept { sm4_detail::expand_key(key, rk_); }
    ~sm4_block() { std::fill(std::begin(rk_), std::end(rk_), uint_least32_t{ 0 }); }
    sm4_block(sm4_block const&) = delete;
    sm4_block& operator=(sm4_block const&) = delete;

    void crypt(bool decrypt, const unsigned char* in, unsigned char* out) const noexcept
    {
        uint_least32_t w[4];
        for (int i = 0; i < 4; ++i) {
            w[i] = (uint_least32_t(in[4 * i]) << 24) | (uint_least32_t(in[4 * i + 1]) << 16)
                | (uint_least32_t(in[4 * i + 2]) << 8) | uint_least32_t(in[4 * i + 3]);
        }
        sm4_detail::crypt(rk_, decrypt, w, w);
        for (int i = 0; i < 4; ++i) {
            out[4 * i] = static_cast<unsigned char>(w[i] >> 24);
            out[4 * i + 1] = static_cast<unsigned char>(w[i] >> 16);
            out[4 * i + 2] = static_cast<unsigned char>(w[i] >> 8);
            out[4 * i + 3] = static_cast<unsigned char>(w[i]);
        }
    }

private:
    uint_least32_t rk_[32];
};

inline constexpr size_t sm4_bsize = 16;

inline void check_mode(sm9_encryption_mode mode)
{
    switch (mode) {
    case sm9_encryption_mode::stream: case sm9_encryption_mode::sm4_ecb: case sm9_encryption_mode::sm4_cbc:
    case sm9_encryption_mode::sm4_ofb: case sm9_encryption_mode::sm4_cfb:
        return;
    }
    throw std::invalid_argument("sm9: unknown encryption mode");
}

// the size of K1
inline size_t k1_size(sm9_encryption_mode mode, size_t c2len) noexcept
{
    return mode == sm9_encryption_mode::stream ? c2len : sm4_bsize;
}

// C2 of a block mode; the IV (if any) comes from rng
inline std::vector<unsigned char> sm4_encrypt(sm9_encryption_mode mode, const unsigned char* k1,
    std::span<const unsigned char> msg, sm9_random const& rng)
{
    const sm4_block c{ k1 };
    std::vector<unsigned char> o;
    if (mode == sm9_encryption_mode::sm4_ecb || mode == sm9_encryption_mode::sm4_cbc) {
        const size_t pad = sm4_bsize - msg.size() % sm4_bsize;
        const size_t ivlen = mode == sm9_encryption_mode::sm4_cbc ? sm4_bsize : 0;
        o.resize(ivlen + msg.size() + pad);
        if (ivlen) fill_random(rng, o.data(), ivlen);
        std::copy(msg.begin(), msg.end(), o.begin() + ivlen);
        std::fill(o.end() - pad, o.end(), static_cast<unsigned char>(pad));
        for (size_t i = ivlen; i < o.size(); i += sm4_bsize) {
            if (ivlen) {
                for (size_t j = 0; j < sm4_bsize; ++j) o[i + j] ^= o[i - sm4_bsize + j];
            }
            c.crypt(false, o.data() + i, o.data() + i);
        }
        return o;
    }
    // OFB, CFB: the keystream s = E(previous), the previous is the output block (OFB) or the ciphertext (CFB)
    o.resize(sm4_bsize + msg.size());
    fill_random(rng, o.data(), sm4_bsize);
    unsigned char s[sm4_bsize];
    std::copy(o.begin(), o.begin() + sm4_bsize, s);
    for (size_t i = 0; i < msg.size(); i += sm4_bsize) {
        c.crypt(false, s, s);
        const size_t n = (std::min)(sm4_bsize, msg.size() - i);
        for (size_t j = 0; j < n; ++j) o[sm4_bsize + i + j] = msg[i + j] ^ s[j];
        if (mode == sm9_encryption_mode::sm4_cfb && n == sm4_bsize) std::copy(o.begin() + sm4_bsize + i, o.begin() + sm4_bsize + i + n, s);
    }
    return o;
}

// whether C2 of a block mode has a possible size
inline bool sm4_c2_size_ok(sm9_encryption_mode mode, size_t len) noexcept
{
    switch (mode) {
    case sm9_encryption_mode::sm4_ecb: return len && len % sm4_bsize == 0;
    case sm9_encryption_mode::sm4_cbc: return len > sm4_bsize && len % sm4_bsize == 0;
    default: return len >= sm4_bsize;
    }
}

// M of a block mode; false when the padding is wrong
inline bool sm4_decrypt(sm9_encryption_mode mode, const unsigned char* k1, std::span<const unsigned char> c2,
    std::vector<unsigned char>& m)
{
    const sm4_block c{ k1 };
    if (mode == sm9_encryption_mode::sm4_ecb || mode == sm9_encryption_mode::sm4_cbc) {
        const size_t ivlen = mode == sm9_encryption_mode::sm4_cbc ? sm4_bsize : 0;
        m.resize(c2.size() - ivlen);
        for (size_t i = 0; i < m.size(); i += sm4_bsize) {
            c.crypt(true, c2.data() + ivlen + i, m.data() + i);
            if (ivlen) {
                for (size_t j = 0; j < sm4_bsize; ++j) m[i + j] ^= c2[i + j];
            }
        }
        const unsigned char pad = m.back();
        bool ok = pad >= 1 && pad <= sm4_bsize;
        if (ok) {
            for (size_t j = m.size() - pad; j < m.size(); ++j) ok = ok && m[j] == pad;
        }
        if (ok) m.resize(m.size() - pad);
        return ok;
    }
    m.resize(c2.size() - sm4_bsize);
    unsigned char s[sm4_bsize];
    std::copy(c2.begin(), c2.begin() + sm4_bsize, s);
    for (size_t i = 0; i < m.size(); i += sm4_bsize) {
        c.crypt(false, s, s);
        const size_t n = (std::min)(sm4_bsize, m.size() - i);
        for (size_t j = 0; j < n; ++j) m[i + j] = c2[sm4_bsize + i + j] ^ s[j];
        if (mode == sm9_encryption_mode::sm4_cfb && n == sm4_bsize) std::copy(c2.begin() + sm4_bsize + i, c2.begin() + sm4_bsize + i + n, s);
    }
    return true;
}

// C3 over C2 with K2 (32 bytes)
inline void compute_c3(sm9_mac mac, std::span<const unsigned char> c2, const unsigned char* k2, unsigned char* out)
{
    sm3_detail::sm3_impl h;
    if (mac == sm9_mac::sm3) {
        if (!c2.empty()) h.input(c2.data(), c2.size());
        h.input(k2, fsize);
        sm3_digest(h, out);
        return;
    }
    // HMAC-SM3: the key of 32 bytes padded to the block of 64
    unsigned char pad[64], inner[fsize];
    for (size_t i = 0; i < 64; ++i) pad[i] = static_cast<unsigned char>((i < fsize ? k2[i] : 0) ^ 0x36);
    h.input(pad, 64);
    if (!c2.empty()) h.input(c2.data(), c2.size());
    sm3_digest(h, inner);
    for (size_t i = 0; i < 64; ++i) pad[i] ^= 0x36 ^ 0x5c;
    sm3_detail::sm3_impl o;
    o.input(pad, 64);
    o.input(inner, fsize);
    sm3_digest(o, out);
    std::fill(pad, pad + 64, static_cast<unsigned char>(0));
}

// the encryption: C1 (x || y, 64 bytes) || C3 (32) || C2, K1 || K2 = KDF(..., k1len + 32),
// C2 = M ^ K1 (the stream) or SM4 with K1 (16 bytes), C3 = SM3(C2 || K2) or HMAC-SM3(K2, C2)
inline std::vector<unsigned char> encrypt(g1_affine const& ppube, std::span<const unsigned char> id, unsigned char hid,
    std::span<const unsigned char> msg, sm9_encryption_mode mode, sm9_mac mac, sm9_random const& rng)
{
    check_mode(mode);
    if (mac != sm9_mac::sm3 && mac != sm9_mac::hmac_sm3) throw std::invalid_argument("sm9: unknown C3 variant");
    const size_t k1len = k1_size(mode, msg.size());
    auto enc = encapsulate(ppube, id, hid, k1len + fsize, k1len, rng);
    std::vector<unsigned char> c2;
    if (mode == sm9_encryption_mode::stream) {
        c2.assign(msg.begin(), msg.end());
        for (size_t i = 0; i < msg.size(); ++i) c2[i] ^= enc.key[i];
    } else {
        c2 = sm4_encrypt(mode, enc.key.data(), msg, rng);
    }
    unsigned char c3[fsize];
    compute_c3(mac, c2, enc.key.data() + k1len, c3);
    std::fill(enc.key.begin(), enc.key.end(), static_cast<unsigned char>(0));
    std::vector<unsigned char> o(enc.c.begin(), enc.c.end());
    o.insert(o.end(), c3, c3 + fsize);
    o.insert(o.end(), c2.begin(), c2.end());
    return o;
}

// C3 is checked as either variant
inline std::vector<unsigned char> decrypt(g2_affine const& de, std::span<const unsigned char> id, std::span<const unsigned char> ct,
    sm9_encryption_mode mode)
{
    check_mode(mode);
    if (ct.size() < 64 + fsize) throw std::invalid_argument("sm9: malformed ciphertext");
    const auto c3 = ct.subspan(64, fsize);
    const auto c2 = ct.subspan(64 + fsize);
    if (mode != sm9_encryption_mode::stream && !sm4_c2_size_ok(mode, c2.size())) throw std::invalid_argument("sm9: malformed ciphertext");
    g1_affine c1;
    if (!engine().g1().decode(c1, ct.first(64))) throw std::invalid_argument("sm9: wrong ciphertext, C1 is not a point of G1");
    const size_t k1len = k1_size(mode, c2.size());
    auto k = decapsulate(de, id, c1, k1len + fsize);
    const bool zero_k1 = k1len && std::all_of(k.begin(), k.begin() + k1len, [](unsigned char x) { return x == 0; });
    unsigned char u[fsize], v[fsize];
    compute_c3(sm9_mac::sm3, c2, k.data() + k1len, u);
    compute_c3(sm9_mac::hmac_sm3, c2, k.data() + k1len, v);
    unsigned char du = 0, dv = 0;
    for (size_t i = 0; i < fsize; ++i) {
        du |= u[i] ^ c3[i];
        dv |= v[i] ^ c3[i];
    }
    std::vector<unsigned char> m;
    bool ok = (!du || !dv) && !zero_k1;
    if (ok) {
        if (mode == sm9_encryption_mode::stream) {
            m.resize(c2.size());
            for (size_t i = 0; i < c2.size(); ++i) m[i] = k[i] ^ c2[i];
        } else {
            ok = sm4_decrypt(mode, k.data(), c2, m);
        }
    }
    std::fill(k.begin(), k.end(), static_cast<unsigned char>(0));
    if (!ok) {
        std::fill(m.begin(), m.end(), static_cast<unsigned char>(0));
        throw std::runtime_error("sm9: decryption failed");
    }
    return m;
}

// the raw ciphertext as SM9Cipher
inline std::vector<unsigned char> cipher_to_der(std::span<const unsigned char> raw, sm9_encryption_mode mode)
{
    std::vector<unsigned char> content;
    der_detail::der_small_integer(content, static_cast<unsigned char>(mode));
    unsigned char c1[65];
    c1[0] = 4;
    std::copy(raw.begin(), raw.begin() + 64, c1 + 1);
    der_detail::der_bit_string(content, c1, sizeof c1);
    der_detail::der_octets(content, raw.data() + 64, fsize);
    der_detail::der_octets(content, raw.data() + 64 + fsize, raw.size() - 64 - fsize);
    return der_detail::der_sequence(content);
}

// SM9Cipher as the raw ciphertext and the mode of its EnType
inline std::vector<unsigned char> cipher_from_der(std::span<const unsigned char> der, sm9_encryption_mode& mode)
{
    der_detail::der_reader outer{ der };
    std::span<const unsigned char> seq, en, c1, c3, c2;
    if (!outer.next(0x30, seq) || !outer.empty()) throw std::invalid_argument("sm9: malformed ciphertext (SM9Cipher expected)");
    der_detail::der_reader in{ seq };
    if (!in.next(0x02, en) || !in.next(0x03, c1) || !in.next(0x04, c3) || !in.next(0x04, c2) || !in.empty()
        || en.size() != 1 || en[0] & 0x80 || c1.size() != 66 || c1[0] != 0 || c1[1] != 4 || c3.size() != fsize)
        throw std::invalid_argument("sm9: malformed ciphertext (SM9Cipher expected)");
    mode = static_cast<sm9_encryption_mode>(en[0]);
    check_mode(mode);
    std::vector<unsigned char> raw(c1.begin() + 2, c1.end());
    raw.insert(raw.end(), c3.begin(), c3.end());
    raw.insert(raw.end(), c2.begin(), c2.end());
    return raw;
}

// the encryption with the options
inline std::vector<unsigned char> encrypt(g1_affine const& ppube, std::span<const unsigned char> id, std::span<const unsigned char> msg,
    sm9_encryption_options const& o, sm9_random const& rng)
{
    if (o.format != sm9_ciphertext_format::raw && o.format != sm9_ciphertext_format::der) throw std::invalid_argument("sm9: unknown ciphertext format");
    auto raw = encrypt(ppube, id, o.hid, msg, o.mode, o.mac, rng);
    return o.format == sm9_ciphertext_format::der ? cipher_to_der(raw, o.mode) : raw;
}

// the decryption of SM9Cipher
inline std::vector<unsigned char> decrypt_der(g2_affine const& de, std::span<const unsigned char> id, std::span<const unsigned char> der)
{
    sm9_encryption_mode mode;
    const auto raw = cipher_from_der(der, mode);
    return decrypt(de, id, raw, mode);
}

// the key exchange (GM/T 0044.3): the ephemeral R = r Q_peer; then g1, g2, g3 as the standard
// names them for this side (the initiator: g1 = e(Ppub-e, P2)^rA, g2 = e(RB, deA), g3 = g2^rA; the
// responder: g1 = e(RA, deB), g2 = e(Ppub-e, P2)^rB, g3 = g1^rB)
struct exchange_result
{
    std::vector<unsigned char> key;
    std::array<unsigned char, 32> confirmation;          // SA (initiator) or SB (responder): to send
    std::array<unsigned char, 32> expected_confirmation; // S1 (initiator) or S2 (responder): to compare
};

inline exchange_result key_exchange(bool initiator, g2_affine const& de, g1_affine const& ppube, elem const& r,
    std::span<const unsigned char> own_id, std::span<const unsigned char> peer_id,
    g1_affine const& own_r, g1_affine const& peer_r, size_t klen)
{
    auto const& e = engine();
    const fp12 gp = e.fp12_pow(e.pairing(ppube, e.p2()), r);
    const fp12 ge = e.pairing(peer_r, de);
    const fp12 g3v = e.fp12_pow(ge, r);
    const auto g1b = encode_gt(initiator ? gp : ge);
    const auto g2b = encode_gt(initiator ? ge : gp);
    const auto g3b = encode_gt(g3v);
    const auto ra = encode_g1(initiator ? own_r : peer_r);
    const auto rb = encode_g1(initiator ? peer_r : own_r);
    const auto ida = initiator ? own_id : peer_id;
    const auto idb = initiator ? peer_id : own_id;

    std::vector<unsigned char> z(ida.begin(), ida.end());
    z.insert(z.end(), idb.begin(), idb.end());
    z.insert(z.end(), ra.begin() + 1, ra.end());
    z.insert(z.end(), rb.begin() + 1, rb.end());
    z.insert(z.end(), g1b.begin(), g1b.end());
    z.insert(z.end(), g2b.begin(), g2b.end());
    z.insert(z.end(), g3b.begin(), g3b.end());
    exchange_result res;
    res.key.resize(klen);
    sm2_detail::kdf(z, res.key.data(), klen);

    // Hash(prefix || g1 || Hash(g2 || g3 || IDA || IDB || RA || RB))
    unsigned char inner[fsize];
    {
        sm3_detail::sm3_impl h;
        h.input(g2b.data(), g2b.size());
        h.input(g3b.data(), g3b.size());
        if (!ida.empty()) h.input(ida.data(), ida.size());
        if (!idb.empty()) h.input(idb.data(), idb.size());
        h.input(ra.data() + 1, 64);
        h.input(rb.data() + 1, 64);
        sm3_digest(h, inner);
    }
    auto confirm = [&](unsigned char prefix, std::array<unsigned char, 32>& out) {
        sm3_detail::sm3_impl h;
        h.input(&prefix, 1);
        h.input(g1b.data(), g1b.size());
        h.input(inner, fsize);
        sm3_digest(h, out.data());
    };
    confirm(initiator ? 0x83 : 0x82, res.confirmation);
    confirm(initiator ? 0x82 : 0x83, res.expected_confirmation);
    return res;
}

}

}
