/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// ECDSA (FIPS 186-5, SEC 1) with the deterministic k of RFC 6979, and ECDH (the x-coordinate, SEC 1
// 3.3.1) over the short Weierstrass curves of weierstrass.hpp: P-256, P-384, P-521, secp256k1,
// brainpoolP256r1, brainpoolP384r1, brainpoolP512r1. The hash is any hash quark of the library (not
// SHAKE). Not constant-time.

#include <array>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "../quarks.hpp"
#include "../../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../../hashes/hmac.hpp"   // hmac_qrk, hmac_detail::hmac_impl, hash_traits, take_digest
#include "../ecc/weierstrass.hpp"
#include "../hashes/digest_generic_pusher.hpp"
#include "errors.hpp"
#include "random.hpp"
#include "der.hpp"

namespace dataforge {

enum class ecdsa_signature_format
{
    raw, // r || s, the size of n each (IEEE P1363; JWS, WebAuthn COSE)
    der  // SEQUENCE { r INTEGER, s INTEGER } (X.509, TLS, OpenSSL)
};

namespace ecdsa_detail {

using limb_t = ecc_detail::default_limb_t;

template <size_t BitsV, typename LimbT>
using curve_type = ecc_detail::weierstrass_curve<LimbT, (BitsV + 8 * sizeof(LimbT) - 1) / (8 * sizeof(LimbT))>;

// a curve: the parameters, the curve object built on first use
template <typename DerivedT, size_t BitsV>
struct curve_tag
{
    static constexpr size_t bits = BitsV;

    template <typename LimbT = limb_t>
    static curve_type<BitsV, LimbT> const& curve()
    {
        static const curve_type<BitsV, LimbT> c{ DerivedT::params };
        return c;
    }
};

}

// P-224 (FIPS 186-4, secp224r1): p = 1 (mod 4), a compressed point needs Tonelli-Shanks
struct ec_p224_t : ecdsa_detail::curve_tag<ec_p224_t, 224>
{
    static constexpr const char* name = "p224";
    static constexpr ecc_detail::curve_params params{
        "ffffffffffffffffffffffffffffffff000000000000000000000001",
        "fffffffffffffffffffffffffffffffefffffffffffffffffffffffe",
        "b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4",
        "b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21",
        "bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34",
        "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d"
    };
};
inline constexpr ec_p224_t ec_p224{};

struct ec_p256_t : ecdsa_detail::curve_tag<ec_p256_t, 256>
{
    static constexpr const char* name = "p256";
    static constexpr ecc_detail::curve_params params{
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
        "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
    };
};
inline constexpr ec_p256_t ec_p256{};

struct ec_p384_t : ecdsa_detail::curve_tag<ec_p384_t, 384>
{
    static constexpr const char* name = "p384";
    static constexpr ecc_detail::curve_params params{
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"
    };
};
inline constexpr ec_p384_t ec_p384{};

struct ec_p521_t : ecdsa_detail::curve_tag<ec_p521_t, 521>
{
    static constexpr const char* name = "p521";
    static constexpr ecc_detail::curve_params params{
        "1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc",
        "51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
        "c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
        "11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
        "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"
    };
};
inline constexpr ec_p521_t ec_p521{};

struct ec_secp256k1_t : ecdsa_detail::curve_tag<ec_secp256k1_t, 256>
{
    static constexpr const char* name = "secp256k1";
    static constexpr ecc_detail::curve_params params{
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
        "0",
        "7",
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
    };
};
inline constexpr ec_secp256k1_t ec_secp256k1{};

struct ec_brainpool_p256r1_t : ecdsa_detail::curve_tag<ec_brainpool_p256r1_t, 256>
{
    static constexpr const char* name = "brainpoolP256r1";
    static constexpr ecc_detail::curve_params params{
        "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377",
        "7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9",
        "26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6",
        "8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262",
        "547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
        "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7"
    };
};
inline constexpr ec_brainpool_p256r1_t ec_brainpool_p256r1{};

struct ec_brainpool_p384r1_t : ecdsa_detail::curve_tag<ec_brainpool_p384r1_t, 384>
{
    static constexpr const char* name = "brainpoolP384r1";
    static constexpr ecc_detail::curve_params params{
        "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53",
        "7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826",
        "4a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d57cb4390295dbc9943ab78696fa504c11",
        "1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e",
        "8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315",
        "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565"
    };
};
inline constexpr ec_brainpool_p384r1_t ec_brainpool_p384r1{};

struct ec_brainpool_p512r1_t : ecdsa_detail::curve_tag<ec_brainpool_p512r1_t, 512>
{
    static constexpr const char* name = "brainpoolP512r1";
    static constexpr ecc_detail::curve_params params{
        "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3",
        "7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca",
        "3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94cadc083e67984050b75ebae5dd2809bd638016f723",
        "81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822",
        "7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892",
        "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069"
    };
};
inline constexpr ec_brainpool_p512r1_t ec_brainpool_p512r1{};

namespace ecdsa_detail {

inline void wipe(void* p, size_t n) noexcept
{
    volatile unsigned char* v = static_cast<volatile unsigned char*>(p);
    while (n--) *v++ = 0;
}

template <typename TagT>
[[noreturn]] void fail(std::string const& what)
{
    throw std::invalid_argument(std::string(TagT::name) + ": " + what);
}

// the private key: scalar_size big-endian bytes in [1, n - 1]
template <typename TagT, typename CurveT>
typename CurveT::elem private_scalar(CurveT const& c, std::span<const unsigned char> key)
{
    using elem = typename CurveT::elem;
    if (key.size() != c.scalar_size()) fail<TagT>("wrong private key size, " + std::to_string(c.scalar_size()) + " bytes expected");
    const elem d = elem::from_be(key.data(), key.size());
    if (d.is_zero() || compare(d, c.fn().modulus()) >= 0) fail<TagT>("wrong private key, it must be in [1, n - 1]");
    return d;
}

template <typename TagT, typename CurveT>
typename CurveT::affine public_point(CurveT const& c, std::span<const unsigned char> key)
{
    typename CurveT::affine p;
    if (!c.decode(p, key)) fail<TagT>("wrong public key (04 || x || y, 02 / 03 || x or x || y on the curve expected)");
    return p;
}

// a random scalar in [1, n - 1]
template <typename CurveT>
typename CurveT::elem random_scalar(CurveT const& c, pubkey_random const& rng)
{
    using elem = typename CurveT::elem;
    const size_t len = c.scalar_size();
    const size_t bits = c.fn().bit_length();
    std::vector<unsigned char> buf(len);
    for (;;) {
        pubkey_detail::fill_random(rng, buf.data(), len);
        if (bits % 8) buf[0] &= static_cast<unsigned char>((1u << (bits % 8)) - 1);
        const elem k = elem::from_be(buf.data(), len);
        if (!k.is_zero() && compare(k, c.fn().modulus()) < 0) {
            wipe(buf.data(), len);
            return k;
        }
    }
}

// bits2int (RFC 6979 2.3.2): the leftmost qlen bits of the bytes as an integer
template <typename CurveT>
typename CurveT::elem bits2int(CurveT const& c, const unsigned char* p, size_t n) noexcept
{
    using elem = typename CurveT::elem;
    const size_t qlen = c.fn().bit_length();
    const size_t take = (std::min)(n, (qlen + 7) / 8);
    elem x = elem::from_be(p, take);
    for (size_t sh = 8 * take > qlen ? 8 * take - qlen : 0; sh; --sh) shr1(x, x);
    return x;
}

// x mod n for a plain x < 2^(wN)
template <typename CurveT>
typename CurveT::elem mod_n(CurveT const& c, typename CurveT::elem const& x) noexcept
{
    return c.fn().from_mont(c.fn().to_mont(x));
}

// HMAC_K(data...) with the hash of the signature
template <typename HashQrkT>
class hmac_k
{
public:
    explicit hmac_k(HashQrkT const& hash) : hash_{ hash } {}

    void set_key(std::span<const unsigned char> k) { key_.assign(k.begin(), k.end()); }

    template <typename... SpansT>
    std::vector<unsigned char> operator()(SpansT const&... parts) const
    {
        hmac_detail::hmac_impl<HashQrkT> h{ hmac_qrk<HashQrkT>{ hash_, cbyte_span_t{ key_.data(), key_.size() } } };
        (h.input(parts.data(), parts.size()), ...);
        h.finalize();
        auto d = h.digest_span();
        return { d.begin(), d.end() };
    }

    ~hmac_k() { if (!key_.empty()) wipe(key_.data(), key_.size()); }

private:
    HashQrkT hash_;
    std::vector<unsigned char> key_;
};

// the deterministic k of RFC 6979 3.2 for the private key d and the digest h1
template <typename CurveT, typename HashQrkT>
typename CurveT::elem rfc6979_k(CurveT const& c, HashQrkT const& hash, typename CurveT::elem const& d, std::span<const unsigned char> h1)
{
    using elem = typename CurveT::elem;
    const size_t rlen = c.scalar_size();
    const size_t hlen = h1.size();
    std::vector<unsigned char> x(rlen), hb(rlen);
    d.to_be(x.data(), rlen);
    mod_n(c, bits2int(c, h1.data(), h1.size())).to_be(hb.data(), rlen); // bits2octets(h1)
    std::vector<unsigned char> v(hlen, 0x01), k(hlen, 0x00);
    const std::array<unsigned char, 1> b0{ 0x00 }, b1{ 0x01 };
    hmac_k<HashQrkT> mac{ hash };
    mac.set_key(k);
    k = mac(v, b0, x, hb);
    mac.set_key(k);
    v = mac(v);
    k = mac(v, b1, x, hb);
    mac.set_key(k);
    v = mac(v);
    for (;;) {
        std::vector<unsigned char> t;
        while (t.size() < rlen) {
            v = mac(v);
            t.insert(t.end(), v.begin(), v.end());
        }
        const elem kk = bits2int(c, t.data(), t.size());
        wipe(t.data(), t.size());
        if (!kk.is_zero() && compare(kk, c.fn().modulus()) < 0) {
            wipe(x.data(), x.size());
            wipe(k.data(), k.size());
            return kk;
        }
        k = mac(v, b0);
        mac.set_key(k);
        v = mac(v);
    }
}

template <typename CurveT>
struct signature
{
    typename CurveT::elem r, s; // plain integers
};

// the signature of the digest; k from rng if it is given, by RFC 6979 otherwise
template <typename CurveT, typename HashQrkT>
signature<CurveT> sign_digest(CurveT const& c, HashQrkT const& hash, typename CurveT::elem const& d,
    std::span<const unsigned char> digest, pubkey_random const& rng)
{
    using elem = typename CurveT::elem;
    auto const& fn = c.fn();
    const elem em = fn.to_mont(bits2int(c, digest.data(), digest.size()));
    const elem dm = fn.to_mont(d);
    // r = 0 or s = 0 happen with the probability 2^-(bits of n): RFC 6979 would continue its HMAC loop,
    // here the same k comes again (no deterministic signature then)
    for (int attempt = 0;; ++attempt) {
        if (!rng && attempt) throw std::runtime_error("ecdsa: no signature with the deterministic k");
        const elem k = rng ? random_scalar(c, rng) : rfc6979_k(c, hash, d, digest);
        const auto p = c.to_affine(c.mul_base(k));
        const elem rm = fn.to_mont(c.fp().from_mont(p.x));     // r = x mod n
        if (rm.is_zero()) continue;
        elem t, ki;
        fn.mul(t, rm, dm);
        fn.add(t, t, em);                                      // e + r d
        fn.inv(ki, fn.to_mont(k));
        elem sm;
        fn.mul(sm, ki, t);                                     // s = k^-1 (e + r d)
        if (sm.is_zero()) continue;
        return { fn.from_mont(rm), fn.from_mont(sm) };
    }
}

template <typename CurveT>
bool verify_digest(CurveT const& c, typename CurveT::affine const& pub, std::span<const unsigned char> digest, signature<CurveT> const& sig)
{
    using elem = typename CurveT::elem;
    auto const& fn = c.fn();
    auto in_range = [&](elem const& x) { return !x.is_zero() && compare(x, fn.modulus()) < 0; };
    if (!in_range(sig.r) || !in_range(sig.s)) return false;
    const elem em = fn.to_mont(bits2int(c, digest.data(), digest.size()));
    elem w, u1, u2;
    fn.inv(w, fn.to_mont(sig.s));
    fn.mul(u1, em, w);
    fn.mul(u2, fn.to_mont(sig.r), w);
    const auto p = c.add(c.mul_base(fn.from_mont(u1)), c.mul(fn.from_mont(u2), pub));
    if (p.is_infinity()) return false;
    const auto a = c.to_affine(p);
    return mod_n(c, c.fp().from_mont(a.x)) == sig.r;
}

template <typename CurveT>
std::vector<unsigned char> encode_signature(CurveT const& c, signature<CurveT> const& sig, ecdsa_signature_format fmt)
{
    const size_t n = c.scalar_size();
    std::vector<unsigned char> r(n), s(n);
    sig.r.to_be(r.data(), n);
    sig.s.to_be(s.data(), n);
    if (fmt == ecdsa_signature_format::raw) {
        r.insert(r.end(), s.begin(), s.end());
        return r;
    }
    std::vector<unsigned char> content;
    der_detail::der_integer(content, r.data(), n);
    der_detail::der_integer(content, s.data(), n);
    return der_detail::der_sequence(content);
}

// false if malformed
template <typename CurveT>
bool decode_signature(CurveT const& c, std::span<const unsigned char> b, ecdsa_signature_format fmt, signature<CurveT>& sig)
{
    using elem = typename CurveT::elem;
    const size_t n = c.scalar_size();
    std::vector<unsigned char> r(n), s(n);
    if (fmt == ecdsa_signature_format::raw) {
        if (b.size() != 2 * n) return false;
        std::copy(b.begin(), b.begin() + n, r.begin());
        std::copy(b.begin() + n, b.end(), s.begin());
    } else {
        der_detail::der_reader outer{ b };
        std::span<const unsigned char> seq;
        if (!outer.next(0x30, seq) || !outer.s.empty()) return false;
        der_detail::der_reader in{ seq };
        if (!in.integer(r.data(), n) || !in.integer(s.data(), n) || !in.s.empty()) return false;
    }
    sig.r = elem::from_be(r.data(), n);
    sig.s = elem::from_be(s.data(), n);
    return true;
}

// the digest of the hash quark as bytes
template <typename HashQrkT>
class hasher
{
public:
    using impl_t = typename hmac_detail::hash_traits<HashQrkT>::impl_type;

    explicit hasher(HashQrkT const& q) : h_{ hmac_detail::make_hash<impl_t>(q) }, init_{ h_ }
    {
        if constexpr (requires { HashQrkT::is_xof; }) {
            static_assert(!HashQrkT::is_xof, "ecdsa: an extendable-output function (SHAKE) is not a hash for ECDSA");
        }
    }

    void input(const void* p, size_t n) { if (n) h_.input(p, n); }
    void reset() { h_ = init_; }
    std::vector<unsigned char> digest()
    {
        std::vector<unsigned char> d(128);
        d.resize(hmac_detail::take_digest(h_, d.data()));
        return d;
    }

private:
    impl_t h_, init_;
};

// the shared secret: the x-coordinate of d Q
template <typename TagT, typename CurveT>
std::vector<unsigned char> ecdh(CurveT const& c, std::span<const unsigned char> priv, std::span<const unsigned char> peer)
{
    const auto d = private_scalar<TagT>(c, priv);
    const auto q = public_point<TagT>(c, peer);
    const auto p = c.mul(d, q);
    if (p.is_infinity()) throw std::runtime_error(std::string(TagT::name) + ": the shared point is the infinity");
    std::vector<unsigned char> o(c.coord_size());
    c.fp().to_bytes(o.data(), c.to_affine(p).x, o.size());
    return o;
}

}

// the quarks: both hash the message as a stream
template <typename TagT, typename HashQrkT>
struct ecdsa_sign_qrk : cvt_qrk<void>
{
    HashQrkT hash;
    cbyte_span_t key;
    ecdsa_signature_format format;
    pubkey_random rng;
};

template <typename TagT, typename HashQrkT>
struct ecdsa_verify_qrk : cvt_qrk<void>
{
    HashQrkT hash;
    cbyte_span_t key;
    cbyte_span_t signature;
    ecdsa_signature_format format;
};

namespace ecdsa_detail {

template <typename TagT, typename HashQrkT>
class sign_impl
{
public:
    using curve_t = std::remove_cvref_t<decltype(TagT::template curve<>())>;
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit sign_impl(ecdsa_sign_qrk<TagT, HashQrkT> const& q)
        : hash_{ q.hash }, h_{ q.hash }, d_{ private_scalar<TagT>(TagT::curve(), q.key) }, format_{ q.format }, rng_{ q.rng }
    {}

    ~sign_impl() { d_ = curve_t::elem::zero(); }

    size_t digest_length() const noexcept { return sig_.size(); }
    std::span<digest_word_type> digest_span() noexcept { return { sig_.data(), sig_.size() }; }
    void input(const void* data, size_t len) { h_.input(data, len); }
    void reset() { h_.reset(); }

    void finalize()
    {
        auto const& c = TagT::curve();
        const auto e = h_.digest();
        sig_ = encode_signature(c, sign_digest(c, hash_, d_, e, rng_), format_);
    }

private:
    HashQrkT hash_;
    hasher<HashQrkT> h_;
    typename curve_t::elem d_;
    ecdsa_signature_format format_;
    pubkey_random rng_;
    std::vector<unsigned char> sig_;
};

template <typename TagT, typename HashQrkT>
class verify_impl
{
public:
    using curve_t = std::remove_cvref_t<decltype(TagT::template curve<>())>;
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit verify_impl(ecdsa_verify_qrk<TagT, HashQrkT> const& q)
        : h_{ q.hash }, pub_{ public_point<TagT>(TagT::curve(), q.key) }
    {
        valid_ = decode_signature(TagT::curve(), q.signature, q.format, sig_);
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
        const auto e = h_.digest();
        if (!valid_ || !verify_digest(TagT::curve(), pub_, e, sig_)) throw signature_verification_failed("ecdsa: signature verification failed");
    }

private:
    hasher<HashQrkT> h_;
    typename curve_t::affine pub_;
    signature<curve_t> sig_;
    bool valid_;
    bool done_ = false;
    unsigned char dummy_[1] = {};
};

}

template <IntegralBasedQuark<8> FromQuarkT, typename TagT, typename HashQrkT>
struct cvt_resolver<FromQuarkT, ecdsa_sign_qrk<TagT, HashQrkT>>
{
    using type = digest_generic_pusher<ecdsa_detail::sign_impl<TagT, HashQrkT>>;
};

template <IntegralBasedQuark<8> FromQuarkT, typename TagT, typename HashQrkT>
struct cvt_resolver<FromQuarkT, ecdsa_verify_qrk<TagT, HashQrkT>>
{
    using type = digest_generic_pusher<ecdsa_detail::verify_impl<TagT, HashQrkT>>;
};

}
