/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SM9 (GM/T 0044-2016, GB/T 38635-2020): the identity-based signature, key encapsulation,
// encryption (the KDF stream variant) and key exchange over the BN curve of sm9_pairing.hpp.

#include <algorithm>
#include <array>
#include <functional>
#include <span>
#include <stdexcept>
#include <vector>

#include "sm9_pairing.hpp"
#include "sm2.hpp" // sm2_random, fill_random, sm3_digest, kdf, the DER helpers

namespace dataforge {

using sm9_random = sm2_random;

enum class sm9_signature_format
{
    raw, // h (32 bytes) || S (04 || x || y, 65 bytes)
    der  // SEQUENCE { h OCTET STRING, S BIT STRING } (GmSSL)
};

// the hid of the standard
inline constexpr unsigned char sm9_hid_sign = 0x01;
inline constexpr unsigned char sm9_hid_exchange = 0x02;
inline constexpr unsigned char sm9_hid_encrypt = 0x03;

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

// the encryption with the KDF stream: C1 (x || y, 64 bytes) || C3 (32) || C2, K1 || K2 = KDF(..., mlen + 32),
// C2 = M ^ K1, C3 = SM3(C2 || K2)
inline std::vector<unsigned char> encrypt(g1_affine const& ppube, std::span<const unsigned char> id, unsigned char hid,
    std::span<const unsigned char> msg, sm9_random const& rng)
{
    auto enc = encapsulate(ppube, id, hid, msg.size() + fsize, msg.size(), rng);
    for (size_t i = 0; i < msg.size(); ++i) enc.key[i] ^= msg[i];
    unsigned char c3[fsize];
    sm3_detail::sm3_impl h;
    h.input(enc.key.data(), enc.key.size());
    sm3_digest(h, c3);
    std::vector<unsigned char> o(enc.c.begin(), enc.c.end());
    o.insert(o.end(), c3, c3 + fsize);
    o.insert(o.end(), enc.key.begin(), enc.key.begin() + msg.size());
    std::fill(enc.key.begin(), enc.key.end(), static_cast<unsigned char>(0));
    return o;
}

inline std::vector<unsigned char> decrypt(g2_affine const& de, std::span<const unsigned char> id, std::span<const unsigned char> ct)
{
    if (ct.size() < 64 + fsize) throw std::invalid_argument("sm9: malformed ciphertext");
    g1_affine c1;
    if (!engine().g1().decode(c1, ct.first(64))) throw std::invalid_argument("sm9: wrong ciphertext, C1 is not a point of G1");
    const auto c3 = ct.subspan(64, fsize);
    const auto c2 = ct.subspan(64 + fsize);
    auto k = decapsulate(de, id, c1, c2.size() + fsize);
    const bool zero_k1 = !c2.empty() && std::all_of(k.begin(), k.begin() + c2.size(), [](unsigned char x) { return x == 0; });
    std::vector<unsigned char> m(c2.size());
    for (size_t i = 0; i < c2.size(); ++i) {
        m[i] = k[i] ^ c2[i];
        k[i] = c2[i];
    }
    unsigned char u[fsize];
    sm3_detail::sm3_impl h;
    h.input(k.data(), k.size());
    sm3_digest(h, u);
    unsigned char diff = 0;
    for (size_t i = 0; i < fsize; ++i) diff |= u[i] ^ c3[i];
    std::fill(k.begin(), k.end(), static_cast<unsigned char>(0));
    if (diff || zero_k1) {
        std::fill(m.begin(), m.end(), static_cast<unsigned char>(0));
        throw std::runtime_error("sm9: decryption failed");
    }
    return m;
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
