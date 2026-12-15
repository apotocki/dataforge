/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// DSA (FIPS 186-4) on the integers of numetron: the domain parameters (their generation by A.1.1.2 and A.2.1),
// the keys, the signature with the deterministic k of RFC 6979 or a random one. Not constant-time.

#include <array>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "../quarks.hpp"
#include "../../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../../hashes/hmac.hpp"   // hmac_qrk, hmac_detail::hmac_impl
#include "../../hashes/sha2.hpp"
#include "../hashes/digest_generic_pusher.hpp"
#include "bigint.hpp"
#include "errors.hpp"
#include "ffc.hpp"

namespace dataforge {

enum class dsa_signature_format
{
    der, // SEQUENCE { r INTEGER, s INTEGER } (X.509, OpenSSL)
    raw  // r || s, the size of q each
};

// the domain parameters, big-endian
struct dsa_params
{
    std::vector<unsigned char> p, q, g;
};

// a key read from DER: its parameters, the private key (the size of q; empty for a public key) and the public key
// (the size of p; empty if the DER does not carry it)
struct dsa_key
{
    dsa_params params;
    std::vector<unsigned char> private_key, public_key;

    dsa_key() = default;
    dsa_key(dsa_key const&) = default;
    dsa_key(dsa_key&&) = default;
    dsa_key& operator=(dsa_key const&) = default;
    dsa_key& operator=(dsa_key&&) = default;
    ~dsa_key() { std::fill(private_key.begin(), private_key.end(), static_cast<unsigned char>(0)); }
};

namespace dsa_detail {

using bigint_detail::bigint;
using bigint_detail::bytes;
using bigint_detail::cspan;
using bigint_detail::to_int;
using bigint_detail::to_bytes;
using bigint_detail::hasher;
using bigint_detail::random_generator;
using bigint_detail::probable_prime;

[[noreturn]] inline void fail(std::string const& what) { throw std::invalid_argument("dsa: " + what); }

struct domain
{
    bigint p, q, g;
    size_t pbytes = 0, qbytes = 0, qbits = 0;
};

// the parameters checked: p, q odd, q | p - 1, 1 < g < p, g^q = 1 (the primality of p and q is not tested)
inline domain load(dsa_params const& d)
{
    domain m;
    m.p = to_int(d.p); m.q = to_int(d.q); m.g = to_int(d.g);
    const size_t pbits = numetron::bit_width(m.p);
    m.qbits = numetron::bit_width(m.q);
    m.pbytes = (pbits + 7) / 8;
    m.qbytes = (m.qbits + 7) / 8;
    const bool ok = pbits >= 512 && m.qbits >= 128 && m.qbits < pbits && numetron::test_bit(m.p, 0) && numetron::test_bit(m.q, 0)
        && (m.p - 1) % m.q == 0 && m.g > 1 && m.g < m.p && numetron::powm(m.g, m.q, m.p) == 1;
    if (!ok) fail("wrong domain parameters");
    return m;
}

inline bigint private_value(domain const& m, cspan x)
{
    bigint v = to_int(x);
    if (v <= 0 || v >= m.q) fail("wrong private key, it must be in [1, q - 1]");
    return v;
}

inline bigint public_value(domain const& m, cspan y)
{
    bigint v = to_int(y);
    if (v <= 1 || v >= m.p - 1 || numetron::powm(v, m.q, m.p) != 1) fail("wrong public key");
    return v;
}

// bits2int (RFC 6979 2.3.2): the leftmost qbits bits of the bytes
inline bigint bits2int(domain const& m, cspan b)
{
    const size_t take = (std::min)(b.size(), m.qbytes);
    bigint v = to_int(b.first(take));
    if (8 * take > m.qbits) v = v >> static_cast<unsigned>(8 * take - m.qbits);
    return v;
}

// HMAC_K(data...) with the hash of the signature
template <typename HashQrkT>
class hmac_k
{
public:
    explicit hmac_k(HashQrkT const& hash) : hash_{ hash } {}
    ~hmac_k() { std::fill(key_.begin(), key_.end(), static_cast<unsigned char>(0)); }

    void set_key(bytes k) { std::fill(key_.begin(), key_.end(), static_cast<unsigned char>(0)); key_ = std::move(k); }

    template <typename... SpansT>
    bytes operator()(SpansT const&... parts) const
    {
        hmac_detail::hmac_impl<HashQrkT> h{ hmac_qrk<HashQrkT>{ hash_, cbyte_span_t{ key_.data(), key_.size() } } };
        (h.input(parts.data(), parts.size()), ...);
        h.finalize();
        auto d = h.digest_span();
        return { d.begin(), d.end() };
    }

private:
    HashQrkT hash_;
    bytes key_;
};

// the k of RFC 6979 3.2: next() gives the candidates in turn (the next one if r or s is 0)
template <typename HashQrkT>
class rfc6979
{
public:
    rfc6979(domain const& m, HashQrkT const& hash, bigint const& x, cspan h1) : m_{ m }, mac_{ hash }
    {
        const size_t hlen = h1.size();
        bytes xb = to_bytes(x, m.qbytes);
        bytes hb = to_bytes(bits2int(m, h1) % m.q, m.qbytes); // bits2octets(h1)
        v_.assign(hlen, 0x01);
        const std::array<unsigned char, 1> b0{ 0x00 }, b1{ 0x01 };
        mac_.set_key(bytes(hlen, 0x00));
        mac_.set_key(mac_(v_, b0, xb, hb));
        v_ = mac_(v_);
        mac_.set_key(mac_(v_, b1, xb, hb));
        v_ = mac_(v_);
        std::fill(xb.begin(), xb.end(), static_cast<unsigned char>(0));
    }

    bigint next()
    {
        const std::array<unsigned char, 1> b0{ 0x00 };
        for (;;) {
            if (started_) {
                mac_.set_key(mac_(v_, b0));
                v_ = mac_(v_);
            }
            started_ = true;
            bytes t;
            while (t.size() < m_.qbytes) {
                v_ = mac_(v_);
                t.insert(t.end(), v_.begin(), v_.end());
            }
            bigint k = bits2int(m_, t);
            if (k > 0 && k < m_.q) return k;
        }
    }

private:
    domain const& m_;
    hmac_k<HashQrkT> mac_;
    bytes v_;
    bool started_ = false;
};

struct signature
{
    bigint r, s;
};

inline bigint random_k(domain const& m, pubkey_random const& rng)
{
    random_generator g{ rng };
    return numetron::random_below(m.q - 1, g) + 1;
}

// the signature of the digest (FIPS 186-4 4.6): z the leftmost bits of the digest; k from rng if it is given,
// by RFC 6979 otherwise
template <typename HashQrkT>
signature sign_digest(domain const& m, HashQrkT const& hash, bigint const& x, cspan digest, pubkey_random const& rng)
{
    const bigint z = bits2int(m, digest);
    rfc6979<HashQrkT> det{ m, hash, x, digest };
    for (;;) {
        const bigint k = rng ? random_k(m, rng) : det.next();
        signature sig;
        sig.r = numetron::powm(m.g, k, m.p) % m.q;
        if (sig.r == 0) continue;
        const bigint kinv = *numetron::invert(k, m.q);
        sig.s = (kinv * ((z + x * sig.r) % m.q)) % m.q;
        if (sig.s == 0) continue;
        return sig;
    }
}

inline bool verify_digest(domain const& m, bigint const& y, cspan digest, signature const& sig)
{
    if (sig.r <= 0 || sig.r >= m.q || sig.s <= 0 || sig.s >= m.q) return false;
    const bigint w = *numetron::invert(sig.s, m.q);
    const bigint z = bits2int(m, digest);
    const bigint u1 = (z * w) % m.q, u2 = (sig.r * w) % m.q;
    const bigint v = ((numetron::powm(m.g, u1, m.p) * numetron::powm(y, u2, m.p)) % m.p) % m.q;
    return v == sig.r;
}

inline bytes encode_signature(domain const& m, signature const& sig, dsa_signature_format f)
{
    if (f == dsa_signature_format::raw) {
        bytes o = to_bytes(sig.r, m.qbytes);
        const bytes s = to_bytes(sig.s, m.qbytes);
        o.insert(o.end(), s.begin(), s.end());
        return o;
    }
    bytes c;
    const bytes r = to_bytes(sig.r), s = to_bytes(sig.s);
    der_detail::der_integer(c, r.data(), r.size());
    der_detail::der_integer(c, s.data(), s.size());
    return der_detail::der_sequence(c);
}

inline bool decode_signature(domain const& m, cspan in, dsa_signature_format f, signature& sig)
{
    if (f == dsa_signature_format::raw) {
        if (in.size() != 2 * m.qbytes) return false;
        sig.r = to_int(in.first(m.qbytes));
        sig.s = to_int(in.subspan(m.qbytes));
        return true;
    }
    der_detail::der_reader outer{ in };
    cspan seq, r, s;
    if (!outer.next(0x30, seq) || !outer.empty()) return false;
    der_detail::der_reader rd{ seq };
    if (!rd.unsigned_integer(r) || !rd.unsigned_integer(s) || !rd.empty()) return false;
    sig.r = to_int(r);
    sig.s = to_int(s);
    return true;
}

// the Miller-Rabin rounds for p and q: the largest of FIPS 186-4 C.3 table C.1 (it costs on the last candidate only)
inline constexpr int prime_rounds = 64;

// the domain parameters of FIPS 186-4 A.1.1.2 (p, q probable primes from a seed, SHA-256) and g of A.2.1;
// progress: a step per candidate of q and of p and per Miller-Rabin round, the total unknown
inline dsa_params generate_params(size_t L, size_t N, pubkey_random const& rng, progress_callback const& progress = {})
{
    const bool allowed = (L == 1024 && N == 160) || (L == 2048 && (N == 224 || N == 256)) || (L == 3072 && N == 256);
    if (!allowed) fail("(L, N) must be (1024, 160), (2048, 224), (2048, 256) or (3072, 256)");
    random_generator g{ rng };
    hasher<sha_qrk<sha2_type, sha2_type::sha256>> h{ {} };
    constexpr size_t outlen = 256;
    const size_t seedlen = N, n = (L + outlen - 1) / outlen - 1, b = L - 1 - n * outlen;
    const bigint two_n1 = bigint{ 1 } << static_cast<unsigned>(N - 1);
    const bigint two_l1 = bigint{ 1 } << static_cast<unsigned>(L - 1);
    const bigint seed_mod = bigint{ 1 } << static_cast<unsigned>(seedlen);
    const bigint two_b = bigint{ 1 } << static_cast<unsigned>(b);
    progress_detail::reporter pr{ progress };
    for (;;) {
        pr.advance();
        bytes seed(seedlen / 8);
        pubkey_detail::fill_random(rng, seed.data(), seed.size());
        const bigint u = to_int(h.of(seed)) % two_n1;
        const bigint q = two_n1 + u + 1 - (u % 2);
        if (!probable_prime(q, prime_rounds, g, pr)) continue;
        const bigint s = to_int(seed);
        size_t offset = 1;
        for (size_t counter = 0; counter < 4 * L; ++counter, offset += n + 1) {
            pr.advance();
            bigint w{ 0 };
            for (size_t j = 0; j <= n; ++j) {
                bigint v = to_int(h.of(to_bytes((s + bigint{ offset + j }) % seed_mod, seed.size())));
                if (j == n) v = v % two_b;
                w += v << static_cast<unsigned>(j * outlen);
            }
            const bigint x = w + two_l1;
            const bigint c = x % (q * 2);
            const bigint p = x - (c - 1);
            if (p < two_l1) continue;
            if (!probable_prime(p, prime_rounds, g, pr)) continue;
            const bigint e = (p - 1) / q;
            bigint gg{ 0 };
            for (bigint hh{ 2 }; ; hh += 1) {
                gg = numetron::powm(hh, e, p);
                if (gg != 1) break;
            }
            const size_t pbytes = (L + 7) / 8;
            return { to_bytes(p, pbytes), to_bytes(q, (N + 7) / 8), to_bytes(gg, pbytes) };
        }
    }
}

inline ffc_detail::params_view view(dsa_params const& d)
{
    ffc_detail::params_view v;
    v.p = ffc_detail::trimmed(d.p);
    v.q = ffc_detail::trimmed(d.q);
    v.g = ffc_detail::trimmed(d.g);
    return v;
}

inline dsa_params from_view(ffc_detail::params_view const& v)
{
    return { bytes(v.p.begin(), v.p.end()), bytes(v.q.begin(), v.q.end()), bytes(v.g.begin(), v.g.end()) };
}

}

// the signature quarks: they hash the message as a stream
template <typename HashQrkT>
struct dsa_sign_qrk : cvt_qrk<void>
{
    HashQrkT hash;
    dsa_params params;
    cbyte_span_t key;
    dsa_signature_format format;
    pubkey_random rng;
};

template <typename HashQrkT>
struct dsa_verify_qrk : cvt_qrk<void>
{
    HashQrkT hash;
    dsa_params params;
    cbyte_span_t key;
    cbyte_span_t signature;
    dsa_signature_format format;
};

namespace dsa_detail {

template <typename HashQrkT>
class sign_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit sign_impl(dsa_sign_qrk<HashQrkT> const& q)
        : hash_{ q.hash }, h_{ q.hash }, m_{ load(q.params) }, x_{ private_value(m_, q.key) }, format_{ q.format }, rng_{ q.rng }
    {}

    size_t digest_length() const noexcept { return sig_.size(); }
    std::span<digest_word_type> digest_span() noexcept { return { sig_.data(), sig_.size() }; }
    void input(const void* data, size_t len) { h_.input(data, len); }
    void reset() { h_.reset(); }
    void finalize() { sig_ = encode_signature(m_, sign_digest(m_, hash_, x_, h_.digest(), rng_), format_); }

private:
    HashQrkT hash_;
    hasher<HashQrkT> h_;
    domain m_;
    bigint x_;
    dsa_signature_format format_;
    pubkey_random rng_;
    bytes sig_;
};

template <typename HashQrkT>
class verify_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit verify_impl(dsa_verify_qrk<HashQrkT> const& q)
        : h_{ q.hash }, m_{ load(q.params) }, y_{ public_value(m_, q.key) }
    {
        valid_ = decode_signature(m_, q.signature, q.format, sig_);
    }

    size_t digest_length() const noexcept { return 0; }
    std::span<digest_word_type> digest_span() noexcept { return { dummy_, 0 }; }
    void input(const void* data, size_t len) { h_.input(data, len); }
    void reset() { h_.reset(); done_ = false; }

    // once per message (a pull may ask again for the empty output)
    void finalize()
    {
        if (done_) return;
        done_ = true;
        if (!valid_ || !verify_digest(m_, y_, h_.digest(), sig_)) throw signature_verification_failed("dsa: signature verification failed");
    }

private:
    hasher<HashQrkT> h_;
    domain m_;
    bigint y_;
    signature sig_;
    bool valid_;
    bool done_ = false;
    unsigned char dummy_[1] = {};
};

}

template <IntegralBasedQuark<8> FromQuarkT, typename HashQrkT>
struct cvt_resolver<FromQuarkT, dsa_sign_qrk<HashQrkT>>
{
    using type = digest_generic_pusher<dsa_detail::sign_impl<HashQrkT>>;
};

template <IntegralBasedQuark<8> FromQuarkT, typename HashQrkT>
struct cvt_resolver<FromQuarkT, dsa_verify_qrk<HashQrkT>>
{
    using type = digest_generic_pusher<dsa_detail::verify_impl<HashQrkT>>;
};

}
