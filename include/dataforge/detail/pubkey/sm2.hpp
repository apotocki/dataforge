/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SM2 (GB/T 32918-2016, GM/T 0003-2012): the elliptic curve signature, encryption and key exchange
// over sm2p256v1 with SM3. The functions take the curve as a parameter, so the examples of the
// standard on its 256-bit test curve can be checked too.

#include <algorithm>
#include <array>
#include <functional>
#include <random>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

#include "../ecc/weierstrass.hpp"
#include "../hashes/sm3.hpp"

namespace dataforge {

enum class sm2_signature_format
{
    raw, // r || s, 32 bytes each
    der  // SEQUENCE { r INTEGER, s INTEGER } (GM/T 0009)
};

enum class sm2_ciphertext_format
{
    c1c3c2, // C1 (04 || x || y) || C3 (SM3, 32 bytes) || C2 (the message length), GB/T 32918-2016
    c1c2c3, // the order of the 2010 draft (older libraries)
    der     // SEQUENCE { x INTEGER, y INTEGER, hash OCTET STRING, ciphertext OCTET STRING } (GM/T 0009)
};

// fills the buffer with random bytes; empty: std::random_device
using sm2_random = std::function<void(unsigned char*, size_t)>;

// the default user ID (GM/T 0009)
inline constexpr std::string_view sm2_default_id = "1234567812345678";

namespace sm2_detail {

using limb_t = ecc_detail::default_limb_t;
template <typename LimbT> using curve_type = ecc_detail::weierstrass_curve<LimbT, 32 / sizeof(LimbT)>;
using curve_t = curve_type<limb_t>;

// sm2p256v1 (GB/T 32918.5-2017)
inline constexpr ecc_detail::curve_params sm2p256v1 = {
    "FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF 00000000 FFFFFFFF FFFFFFFF",
    "FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF 00000000 FFFFFFFF FFFFFFFC",
    "28E9FA9E 9D9F5E34 4D5A9E4B CF6509A7 F39789F5 15AB8F92 DDBCBD41 4D940E93",
    "32C4AE2C 1F198119 5F990446 6A39C994 8FE30BBF F2660BE1 715A4589 334C74C7",
    "BC3736A2 F4F6779C 59BDCEE3 6B692153 D0A9877C C62A4740 02DF32E5 2139F0A0",
    "FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF 7203DF6B 21C6052B 53BBF409 39D54123"
};

template <typename LimbT = limb_t>
curve_type<LimbT> const& curve()
{
    static const curve_type<LimbT> c{ sm2p256v1 };
    return c;
}

inline constexpr size_t fsize = 32; // the bytes of a coordinate, a scalar and a digest

using bytes32 = std::array<unsigned char, fsize>;

inline void fill_random(sm2_random const& rng, unsigned char* p, size_t n)
{
    if (rng) {
        rng(p, n);
        return;
    }
    std::random_device rd;
    for (size_t i = 0; i < n; i += 4) {
        const unsigned v = rd();
        for (size_t j = 0; j < 4 && i + j < n; ++j) p[i + j] = static_cast<unsigned char>(v >> (8 * j));
    }
}

inline void sm3_digest(sm3_detail::sm3_impl& h, unsigned char* out) noexcept
{
    h.finalize();
    auto words = h.digest_span();
    for (size_t i = 0; i < 8; ++i) {
        for (size_t b = 0; b < 4; ++b) out[4 * i + b] = static_cast<unsigned char>(words[i] >> (24 - 8 * b));
    }
}

// a random scalar in [1, n - 1]
template <typename CurveT>
typename CurveT::elem random_scalar(CurveT const& c, sm2_random const& rng)
{
    using elem = typename CurveT::elem;
    const size_t bits = c.fn().bit_length();
    unsigned char buf[CurveT::byte_size];
    for (int tries = 0; tries < 1000; ++tries) {
        fill_random(rng, buf, sizeof buf);
        if (bits % 8) buf[sizeof(buf) - (bits + 7) / 8] &= static_cast<unsigned char>((1u << (bits % 8)) - 1);
        std::memset(buf, 0, sizeof(buf) - (bits + 7) / 8);
        const elem k = elem::from_be(buf, sizeof buf);
        if (!k.is_zero() && compare(k, c.fn().modulus()) < 0) return k;
    }
    throw std::runtime_error("sm2: the random generator gives no usable scalar");
}

// the private key: a scalar in [1, n - 2]
template <typename CurveT>
typename CurveT::elem private_scalar(CurveT const& c, std::span<const unsigned char> key)
{
    using elem = typename CurveT::elem;
    if (key.size() != fsize) throw std::invalid_argument("sm2: wrong private key size, 32 bytes expected");
    const elem d = elem::from_be(key.data(), key.size());
    elem nm1;
    ecc_detail::sub(nm1, c.fn().modulus(), elem::from_limb(1));
    if (d.is_zero() || compare(d, nm1) >= 0) throw std::invalid_argument("sm2: wrong private key, it must be in [1, n - 2]");
    return d;
}

// the public key from its encoding (04 || x || y, x || y, 02 / 03 || x)
template <typename CurveT>
typename CurveT::affine public_point(CurveT const& c, std::span<const unsigned char> key)
{
    typename CurveT::affine p;
    if (!c.decode(p, key)) throw std::invalid_argument("sm2: wrong public key (65, 64 or 33 bytes of a point on the curve expected)");
    return p;
}

template <typename CurveT>
typename CurveT::affine public_of(CurveT const& c, typename CurveT::elem const& d)
{
    return c.to_affine(c.mul_base(d));
}

// Z = SM3(ENTL || ID || a || b || xG || yG || xA || yA)
template <typename CurveT>
bytes32 za(CurveT const& c, std::span<const unsigned char> id, typename CurveT::affine const& pub)
{
    if (id.size() > 8191) throw std::invalid_argument("sm2: the ID is too long, at most 8191 bytes");
    sm3_detail::sm3_impl h;
    const size_t entl = 8 * id.size();
    const unsigned char e[2] = { static_cast<unsigned char>(entl >> 8), static_cast<unsigned char>(entl) };
    h.input(e, 2);
    if (!id.empty()) h.input(id.data(), id.size());
    unsigned char buf[fsize];
    for (auto const* v : { &c.a(), &c.b(), &c.g().x, &c.g().y, &pub.x, &pub.y }) {
        c.fp().to_bytes(buf, *v);
        h.input(buf, fsize);
    }
    bytes32 r;
    sm3_digest(h, r.data());
    return r;
}

// KDF(z, klen) = SM3(z || 1) || SM3(z || 2) || ..., the counter 32-bit big-endian
inline void kdf(std::span<const unsigned char> z, unsigned char* out, size_t len)
{
    unsigned char block[fsize];
    for (std::uint32_t ct = 1; len; ++ct) {
        sm3_detail::sm3_impl h;
        h.input(z.data(), z.size());
        const unsigned char cb[4] = { static_cast<unsigned char>(ct >> 24), static_cast<unsigned char>(ct >> 16),
            static_cast<unsigned char>(ct >> 8), static_cast<unsigned char>(ct) };
        h.input(cb, 4);
        sm3_digest(h, block);
        const size_t n = (std::min)(len, fsize);
        std::memcpy(out, block, n);
        out += n;
        len -= n;
    }
}

template <typename CurveT>
struct signature
{
    typename CurveT::elem r, s; // plain integers
};

// the signature of the digest e = SM3(Z || M)
template <typename CurveT>
signature<CurveT> sign_digest(CurveT const& c, typename CurveT::elem const& d, const unsigned char* e, sm2_random const& rng)
{
    auto const& fn = c.fn();
    using elem = typename CurveT::elem;
    const elem em = fn.to_mont(elem::from_be(e, fsize));
    const elem dm = fn.to_mont(d);
    elem dinv;
    fn.add(dinv, fn.one(), dm);
    fn.inv(dinv, dinv);                                    // (1 + d)^-1
    for (;;) {
        const elem k = random_scalar(c, rng);
        const auto p1 = c.to_affine(c.mul_base(k));
        const elem km = fn.to_mont(k);
        elem rm, t;
        fn.add(rm, em, fn.to_mont(c.fp().from_mont(p1.x))); // r = e + x1 mod n
        fn.add(t, rm, km);
        if (rm.is_zero() || t.is_zero()) continue;          // r = 0 or r + k = n
        fn.mul(t, rm, dm);
        fn.sub(t, km, t);
        elem sm;
        fn.mul(sm, dinv, t);                                // s = (1 + d)^-1 (k - r d)
        if (sm.is_zero()) continue;
        return { fn.from_mont(rm), fn.from_mont(sm) };
    }
}

template <typename CurveT>
bool verify_digest(CurveT const& c, typename CurveT::affine const& pub, const unsigned char* e, signature<CurveT> const& sig)
{
    auto const& fn = c.fn();
    using elem = typename CurveT::elem;
    auto in_range = [&](elem const& x) { return !x.is_zero() && compare(x, fn.modulus()) < 0; };
    if (!in_range(sig.r) || !in_range(sig.s)) return false;
    const elem rm = fn.to_mont(sig.r);
    elem t;
    fn.add(t, rm, fn.to_mont(sig.s));
    if (t.is_zero()) return false;
    const auto p = c.add(c.mul_base(sig.s), c.mul(fn.from_mont(t), pub));
    if (p.is_infinity()) return false;
    const auto p1 = c.to_affine(p);
    elem rr;
    fn.add(rr, fn.to_mont(elem::from_be(e, fsize)), fn.to_mont(c.fp().from_mont(p1.x)));
    return rr == rm;
}

// DER: the length, an INTEGER of big-endian bytes, the reader

inline void der_length(std::vector<unsigned char>& o, size_t n)
{
    if (n < 0x80) {
        o.push_back(static_cast<unsigned char>(n));
        return;
    }
    unsigned char b[sizeof(size_t)];
    size_t k = 0;
    for (; n; n >>= 8) b[k++] = static_cast<unsigned char>(n);
    o.push_back(static_cast<unsigned char>(0x80 | k));
    while (k) o.push_back(b[--k]);
}

inline void der_integer(std::vector<unsigned char>& o, const unsigned char* p, size_t n)
{
    while (n > 1 && !*p) { ++p; --n; }
    const bool pad = (*p & 0x80) != 0;
    o.push_back(0x02);
    der_length(o, n + pad);
    if (pad) o.push_back(0);
    o.insert(o.end(), p, p + n);
}

inline void der_octets(std::vector<unsigned char>& o, const unsigned char* p, size_t n)
{
    o.push_back(0x04);
    der_length(o, n);
    o.insert(o.end(), p, p + n);
}

inline std::vector<unsigned char> der_sequence(std::vector<unsigned char> const& content)
{
    std::vector<unsigned char> o;
    o.push_back(0x30);
    der_length(o, content.size());
    o.insert(o.end(), content.begin(), content.end());
    return o;
}

struct der_reader
{
    std::span<const unsigned char> s;

    // the content of the next element of the tag (definite, minimal length); false if malformed
    bool next(unsigned char tag, std::span<const unsigned char>& content) noexcept
    {
        if (s.size() < 2 || s[0] != tag) return false;
        size_t len = s[1], pos = 2;
        if (len & 0x80) {
            const size_t k = len & 0x7f;
            if (k == 0 || k > sizeof(size_t) || s.size() < 2 + k || s[2] == 0) return false;
            len = 0;
            for (size_t i = 0; i < k; ++i) len = (len << 8) | s[2 + i];
            if (len < 0x80) return false;
            pos += k;
        }
        if (len > s.size() - pos) return false;
        content = s.subspan(pos, len);
        s = s.subspan(pos + len);
        return true;
    }

    // a non-negative minimal INTEGER of at most fsize bytes, as fsize big-endian bytes
    bool integer(unsigned char* out) noexcept
    {
        std::span<const unsigned char> c;
        if (!next(0x02, c) || c.empty() || (c[0] & 0x80)) return false;
        if (c.size() > 1 && c[0] == 0) {
            if (!(c[1] & 0x80)) return false;
            c = c.subspan(1);
        }
        if (c.size() > fsize) return false;
        std::memset(out, 0, fsize - c.size());
        std::memcpy(out + fsize - c.size(), c.data(), c.size());
        return true;
    }
};

template <typename CurveT>
std::vector<unsigned char> encode_signature(signature<CurveT> const& sig, sm2_signature_format fmt)
{
    unsigned char r[fsize], s[fsize];
    sig.r.to_be(r);
    sig.s.to_be(s);
    if (fmt == sm2_signature_format::raw) {
        std::vector<unsigned char> o(r, r + fsize);
        o.insert(o.end(), s, s + fsize);
        return o;
    }
    std::vector<unsigned char> content;
    der_integer(content, r, fsize);
    der_integer(content, s, fsize);
    return der_sequence(content);
}

// false if malformed
template <typename CurveT>
bool decode_signature(std::span<const unsigned char> b, sm2_signature_format fmt, signature<CurveT>& sig) noexcept
{
    using elem = typename CurveT::elem;
    unsigned char r[fsize], s[fsize];
    if (fmt == sm2_signature_format::raw) {
        if (b.size() != 2 * fsize) return false;
        std::memcpy(r, b.data(), fsize);
        std::memcpy(s, b.data() + fsize, fsize);
    } else {
        der_reader outer{ b };
        std::span<const unsigned char> seq;
        if (!outer.next(0x30, seq) || !outer.s.empty()) return false;
        der_reader in{ seq };
        if (!in.integer(r) || !in.integer(s) || !in.s.empty()) return false;
    }
    sig.r = elem::from_be(r, fsize);
    sig.s = elem::from_be(s, fsize);
    return true;
}

template <typename CurveT>
std::vector<unsigned char> encrypt(CurveT const& c, typename CurveT::affine const& pub, std::span<const unsigned char> msg,
    sm2_ciphertext_format fmt, sm2_random const& rng)
{
    unsigned char c1[2 * fsize + 1], xy[2 * fsize], c3[fsize];
    std::vector<unsigned char> c2(msg.size());
    for (;;) {
        const auto k = random_scalar(c, rng);
        c.encode(c1, c.to_affine(c.mul_base(k)));
        const auto p2 = c.to_affine(c.mul(k, pub));
        c.fp().to_bytes(xy, p2.x);
        c.fp().to_bytes(xy + fsize, p2.y);
        kdf(xy, c2.data(), c2.size());
        if (!msg.empty() && std::all_of(c2.begin(), c2.end(), [](unsigned char x) { return x == 0; })) continue;
        for (size_t i = 0; i < msg.size(); ++i) c2[i] ^= msg[i];
        sm3_detail::sm3_impl h;
        h.input(xy, fsize);
        if (!msg.empty()) h.input(msg.data(), msg.size());
        h.input(xy + fsize, fsize);
        sm3_digest(h, c3);
        break;
    }
    std::vector<unsigned char> o;
    switch (fmt) {
    case sm2_ciphertext_format::c1c3c2:
        o.assign(c1, c1 + sizeof c1);
        o.insert(o.end(), c3, c3 + fsize);
        o.insert(o.end(), c2.begin(), c2.end());
        break;
    case sm2_ciphertext_format::c1c2c3:
        o.assign(c1, c1 + sizeof c1);
        o.insert(o.end(), c2.begin(), c2.end());
        o.insert(o.end(), c3, c3 + fsize);
        break;
    default: {
        std::vector<unsigned char> content;
        der_integer(content, c1 + 1, fsize);
        der_integer(content, c1 + 1 + fsize, fsize);
        der_octets(content, c3, fsize);
        der_octets(content, c2.data(), c2.size());
        o = der_sequence(content);
    }
    }
    return o;
}

template <typename CurveT>
std::vector<unsigned char> decrypt(CurveT const& c, typename CurveT::elem const& d, std::span<const unsigned char> ct,
    sm2_ciphertext_format fmt)
{
    static constexpr const char* malformed = "sm2: malformed ciphertext";
    unsigned char c1[2 * fsize + 1];
    std::span<const unsigned char> c2, c3;
    if (fmt == sm2_ciphertext_format::der) {
        der_reader outer{ ct };
        std::span<const unsigned char> seq;
        if (!outer.next(0x30, seq) || !outer.s.empty()) throw std::invalid_argument(malformed);
        der_reader in{ seq };
        c1[0] = 4;
        if (!in.integer(c1 + 1) || !in.integer(c1 + 1 + fsize) || !in.next(0x04, c3) || !in.next(0x04, c2) || !in.s.empty() || c3.size() != fsize) {
            throw std::invalid_argument(malformed);
        }
    } else {
        if (ct.size() < sizeof(c1) + fsize || ct[0] != 4) throw std::invalid_argument(malformed);
        std::memcpy(c1, ct.data(), sizeof c1);
        const auto rest = ct.subspan(sizeof c1);
        if (fmt == sm2_ciphertext_format::c1c3c2) {
            c3 = rest.first(fsize);
            c2 = rest.subspan(fsize);
        } else {
            c2 = rest.first(rest.size() - fsize);
            c3 = rest.subspan(rest.size() - fsize);
        }
    }
    typename CurveT::affine p1;
    if (!c.decode(p1, c1)) throw std::invalid_argument("sm2: wrong ciphertext, C1 is not a point on the curve");
    const auto p2 = c.to_affine(c.mul(d, p1));
    unsigned char xy[2 * fsize], u[fsize];
    c.fp().to_bytes(xy, p2.x);
    c.fp().to_bytes(xy + fsize, p2.y);
    std::vector<unsigned char> m(c2.size());
    kdf(xy, m.data(), m.size());
    const bool zero_t = !m.empty() && std::all_of(m.begin(), m.end(), [](unsigned char x) { return x == 0; });
    for (size_t i = 0; i < m.size(); ++i) m[i] ^= c2[i];
    sm3_detail::sm3_impl h;
    h.input(xy, fsize);
    if (!m.empty()) h.input(m.data(), m.size());
    h.input(xy + fsize, fsize);
    sm3_digest(h, u);
    unsigned char diff = 0;
    for (size_t i = 0; i < fsize; ++i) diff |= u[i] ^ c3[i];
    if (diff || zero_t) {
        std::fill(m.begin(), m.end(), static_cast<unsigned char>(0));
        throw std::runtime_error("sm2: decryption failed");
    }
    return m;
}

// x~ = 2^w + (x mod 2^w), w = ceil(ceil(log2 n) / 2) - 1
template <typename CurveT>
typename CurveT::elem x_bar(CurveT const& c, typename CurveT::elem const& x)
{
    using elem = typename CurveT::elem;
    const size_t w = (c.fn().bit_length() + 1) / 2 - 1;
    elem r = elem::zero();
    for (size_t i = 0; i < w; ++i) {
        if (x.bit(i)) r.v[i / (8 * sizeof(r.v[0]))] |= typename elem::limb_type(1) << (i % (8 * sizeof(r.v[0])));
    }
    r.v[w / (8 * sizeof(r.v[0]))] |= typename elem::limb_type(1) << (w % (8 * sizeof(r.v[0])));
    return r;
}

// one party of the key exchange (GB/T 32918.3)
template <typename CurveT>
struct key_exchange_result
{
    std::vector<unsigned char> key;
    bytes32 confirmation;          // SB of the responder, SA of the initiator: to send
    bytes32 expected_confirmation; // S1 (to compare with SB) for the initiator, S2 (with SA) for the responder
};

template <typename CurveT>
key_exchange_result<CurveT> key_exchange(CurveT const& c, bool initiator,
    typename CurveT::elem const& d, typename CurveT::affine const& own_pub, std::span<const unsigned char> own_id,
    typename CurveT::elem const& r, typename CurveT::affine const& own_r,
    typename CurveT::affine const& peer_pub, std::span<const unsigned char> peer_id,
    typename CurveT::affine const& peer_r, size_t klen)
{
    auto const& fn = c.fn();
    using elem = typename CurveT::elem;
    // t = (d + x~ r) mod n
    elem t;
    fn.mul(t, fn.to_mont(x_bar(c, c.fp().from_mont(own_r.x))), fn.to_mont(r));
    fn.add(t, t, fn.to_mont(d));
    // U = t (P' + x~' R')
    const auto q = c.add(c.to_jacobian(peer_pub), c.mul(x_bar(c, c.fp().from_mont(peer_r.x)), peer_r));
    const auto uj = c.mul(fn.from_mont(t), q);
    if (uj.is_infinity()) throw std::runtime_error("sm2: key exchange failed");
    const auto u = c.to_affine(uj);

    const bytes32 z_own = za(c, own_id, own_pub), z_peer = za(c, peer_id, peer_pub);
    const bytes32& z_a = initiator ? z_own : z_peer;
    const bytes32& z_b = initiator ? z_peer : z_own;
    auto const& ra = initiator ? own_r : peer_r;
    auto const& rb = initiator ? peer_r : own_r;

    unsigned char buf[6 * fsize];
    c.fp().to_bytes(buf, u.x);
    c.fp().to_bytes(buf + fsize, u.y);
    std::memcpy(buf + 2 * fsize, z_a.data(), fsize);
    std::memcpy(buf + 3 * fsize, z_b.data(), fsize);
    key_exchange_result<CurveT> res;
    res.key.resize(klen);
    kdf(std::span<const unsigned char>{ buf, 4 * fsize }, res.key.data(), klen);

    // Hash(xU || ZA || ZB || x1 || y1 || x2 || y2)
    unsigned char inner[fsize], yu[fsize];
    {
        sm3_detail::sm3_impl h;
        h.input(buf, fsize);
        h.input(z_a.data(), fsize);
        h.input(z_b.data(), fsize);
        unsigned char pt[fsize];
        for (auto const* v : { &ra.x, &ra.y, &rb.x, &rb.y }) {
            c.fp().to_bytes(pt, *v);
            h.input(pt, fsize);
        }
        sm3_digest(h, inner);
    }
    std::memcpy(yu, buf + fsize, fsize);
    auto confirm = [&](unsigned char prefix, bytes32& out) {
        sm3_detail::sm3_impl h;
        h.input(&prefix, 1);
        h.input(yu, fsize);
        h.input(inner, fsize);
        sm3_digest(h, out.data());
    };
    confirm(initiator ? 0x03 : 0x02, res.confirmation);
    confirm(initiator ? 0x02 : 0x03, res.expected_confirmation);
    return res;
}

}

}
