/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The key formats: PKCS#8 PrivateKeyInfo / OneAsymmetricKey (RFC 5208, RFC 5958), SubjectPublicKeyInfo
// (RFC 5280) and the ECPrivateKey of SEC 1 (RFC 5915), for the keys of curve25519.hpp and curve448.hpp
// (RFC 8410), ecdsa.hpp (RFC 5480), sm2.hpp (GB/T 35276, as OpenSSL) and gost3410.hpp (RFC 9215, the
// private key as the OpenSSL gost-engine); RSA (RFC 8017, RFC 3279), whose keys are the DER structures of
// PKCS#1, so that this header needs no arithmetic of RSA (rsa.hpp, C++23, has it). key_traits<TagT> knows one
// key type.

#include <algorithm>
#include <span>
#include <stdexcept>
#include <string>
#include <tuple>
#include <type_traits>
#include <vector>

#include "../../pubkey/curve25519.hpp"
#include "../../pubkey/curve448.hpp"
#include "../../pubkey/ecdsa.hpp"
#include "../../pubkey/gost3410.hpp"
#include "../../pubkey/sm2.hpp"
#include "../../pubkey/ml_dsa.hpp"
#include "../../pubkey/ml_kem.hpp"
#include "../../pubkey/slh_dsa.hpp"
#include "../../pubkey/xwing.hpp"
#include "composite.hpp"
#include "der.hpp"
#include "ffc.hpp"

namespace dataforge {

// the key types of curve25519.hpp, curve448.hpp and sm2.hpp; the curves of ecdsa.hpp and gost3410.hpp
// are key types too (ec_p256, gost_256_a, ...)
struct x25519_key_t { static constexpr const char* name = "x25519"; };
inline constexpr x25519_key_t x25519_key{};
struct x448_key_t { static constexpr const char* name = "x448"; };
inline constexpr x448_key_t x448_key{};
struct ed25519_key_t { static constexpr const char* name = "ed25519"; };
inline constexpr ed25519_key_t ed25519_key{};
struct ed448_key_t { static constexpr const char* name = "ed448"; };
inline constexpr ed448_key_t ed448_key{};
struct sm2_key_t { static constexpr const char* name = "sm2"; };
inline constexpr sm2_key_t sm2_key{};
// RSA: the private key is the RSAPrivateKey of PKCS#1 in DER, the public key the RSAPublicKey (rsa.hpp)
struct rsa_key_t { static constexpr const char* name = "rsa"; };
inline constexpr rsa_key_t rsa_key{};

// a key read from DER without knowing its type
struct key_info
{
    std::string algorithm;                  // the name of the key type: "ed25519", "p256", "sm2", "gost256a", "rsa", "dsa", "dh", "dhx", ...
    std::vector<unsigned char> private_key; // in the form the functions of the type take (empty for a public key)
    std::vector<unsigned char> public_key;  // in that form too; for a private key, computed from it (DSA, DH: only
                                            // if the key carries it, the arithmetic is in dsa.hpp, dh.hpp)
    std::vector<unsigned char> parameters;  // DSA, DH: the DER of the domain parameters (Dss-Parms, DHParameter,
                                            // DomainParameters); empty for the other types

    key_info() = default;
    key_info(key_info const&) = default;
    key_info(key_info&&) = default;
    key_info& operator=(key_info const&) = default;
    key_info& operator=(key_info&&) = default;
    ~key_info() { ecdsa_detail::wipe(private_key.data(), private_key.size()); }
};

namespace keys_detail {

using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;
using der_detail::der_bit_string;
using der_detail::der_integer;
using der_detail::der_octets;
using der_detail::der_oid;
using der_detail::der_reader;
using der_detail::der_sequence;
using der_detail::der_small_integer;
using der_detail::der_tlv;
using ecdsa_detail::wipe;

inline constexpr const char* oid_ec_public_key = "1.2.840.10045.2.1";
inline constexpr const char* oid_gost_256 = "1.2.643.7.1.1.1.1";
inline constexpr const char* oid_gost_512 = "1.2.643.7.1.1.1.2";
inline constexpr const char* oid_gost_2001 = "1.2.643.2.2.19";      // id-GostR3410-2001
inline constexpr const char* oid_gost_r3411_94 = "1.2.643.2.2.30.1"; // id-GostR3411-94-CryptoProParamSet
inline constexpr const char* oid_streebog_256 = "1.2.643.7.1.1.2.2";
inline constexpr const char* oid_streebog_512 = "1.2.643.7.1.1.2.3";

template <typename TagT>
[[noreturn]] void fail(std::string const& what)
{
    throw std::invalid_argument(std::string(TagT::name) + ": " + what);
}

[[noreturn]] inline void fail_format(std::string const& what)
{
    throw std::invalid_argument("key format: " + what);
}

inline bool same(cspan a, cspan b) noexcept
{
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}

inline void append(bytes& o, cspan s) { o.insert(o.end(), s.begin(), s.end()); }

// a private key read from its payload, with the public key it carries (empty if none)
struct private_parts
{
    bytes key;
    bytes public_key;

    private_parts() = default;
    private_parts(private_parts&&) = default;
    private_parts& operator=(private_parts&&) = default;
    ~private_parts() { wipe(key.data(), key.size()); }
};

template <typename TagT> struct key_traits;

// X25519, X448, Ed25519, Ed448 (RFC 8410): no parameters, the private key an OCTET STRING in the
// OCTET STRING of PKCS#8, the public key the bytes of the BIT STRING
template <typename TagT, size_t PrivV, size_t PubV>
struct rfc8410_traits
{
    static bytes oid() { return der_oid(key_traits<TagT>::oid); }
    static bytes algorithm() { return der_sequence(oid()); }
    static bool match(cspan oid_tlv, cspan params) { return params.empty() && same(oid_tlv, oid()); }

    static void check_private(cspan k)
    {
        if (k.size() != PrivV) fail<TagT>("wrong private key size, " + std::to_string(PrivV) + " bytes expected");
    }

    static bytes private_payload(cspan k)
    {
        check_private(k);
        bytes o;
        der_octets(o, k.data(), k.size());
        return o;
    }

    static private_parts read_private(cspan payload)
    {
        der_reader r{ payload };
        cspan c;
        if (!r.next(0x04, c) || !r.empty()) fail<TagT>("wrong private key (an OCTET STRING of RFC 8410 expected)");
        check_private(c);
        private_parts p;
        p.key.assign(c.begin(), c.end());
        return p;
    }

    static bytes public_bits(cspan pub)
    {
        if (pub.size() != PubV) fail<TagT>("wrong public key size, " + std::to_string(PubV) + " bytes expected");
        return bytes(pub.begin(), pub.end());
    }

    static bytes read_public(cspan bits) { return public_bits(bits); }
    static bytes canonical_public(cspan pub) { return public_bits(pub); }
};

template <> struct key_traits<x25519_key_t> : rfc8410_traits<x25519_key_t, 32, 32>
{
    static constexpr const char* oid = "1.3.101.110";
    static bytes public_of(cspan k) { check_private(k); auto p = x25519_public_key(k); return bytes(p.begin(), p.end()); }
};

template <> struct key_traits<x448_key_t> : rfc8410_traits<x448_key_t, 56, 56>
{
    static constexpr const char* oid = "1.3.101.111";
    static bytes public_of(cspan k) { check_private(k); auto p = x448_public_key(k); return bytes(p.begin(), p.end()); }
};

template <> struct key_traits<ed25519_key_t> : rfc8410_traits<ed25519_key_t, 32, 32>
{
    static constexpr const char* oid = "1.3.101.112";
    static bytes public_of(cspan k) { check_private(k); auto p = ed25519_public_key(k); return bytes(p.begin(), p.end()); }
};

template <> struct key_traits<ed448_key_t> : rfc8410_traits<ed448_key_t, 57, 57>
{
    static constexpr const char* oid = "1.3.101.113";
    static bytes public_of(cspan k) { check_private(k); auto p = ed448_public_key(k); return bytes(p.begin(), p.end()); }
};

// the curves of ecdsa.hpp and SM2 (RFC 5480, RFC 5915): id-ecPublicKey with the OID of the named curve;
// the private key big-endian, the public key 04 || x || y or 02 / 03 || x
template <typename TagT>
struct ec_traits
{
    static constexpr bool is_sm2 = std::is_same_v<TagT, sm2_key_t>;
    static constexpr bool sec1 = true; // has the ECPrivateKey form of its own

    static auto const& curve()
    {
        if constexpr (is_sm2) return sm2_detail::curve();
        else return TagT::curve();
    }

    static auto scalar(cspan k)
    {
        if constexpr (is_sm2) return sm2_detail::private_scalar(curve(), k);
        else return ecdsa_detail::private_scalar<TagT>(curve(), k);
    }

    static auto point(cspan p)
    {
        if constexpr (is_sm2) return sm2_detail::public_point(curve(), p);
        else return ecdsa_detail::public_point<TagT>(curve(), p);
    }

    static bytes curve_oid() { return der_oid(key_traits<TagT>::oid); }

    static bytes algorithm()
    {
        bytes c = der_oid(oid_ec_public_key);
        append(c, curve_oid());
        return der_sequence(c);
    }

    static bool match(cspan oid_tlv, cspan params) { return same(oid_tlv, der_oid(oid_ec_public_key)) && same(params, curve_oid()); }

    template <typename AffineT>
    static bytes encode_point(AffineT const& p)
    {
        auto const& c = curve();
        bytes o(2 * c.coord_size() + 1);
        c.encode(o.data(), p);
        return o;
    }

    static bytes public_of(cspan k)
    {
        auto const& c = curve();
        return encode_point(c.to_affine(c.mul_base(scalar(k))));
    }

    // ECPrivateKey: SEQUENCE { 1, privateKey OCTET STRING, [0] the curve (SEC 1 only), [1] publicKey }
    static bytes ec_private_key(cspan k, bool with_params)
    {
        bytes pub = public_of(k);
        bytes s;
        der_small_integer(s, 1);
        der_octets(s, k.data(), k.size());
        if (with_params) der_tlv(s, 0xa0, curve_oid());
        bytes bits;
        der_bit_string(bits, pub.data(), pub.size());
        der_tlv(s, 0xa1, bits);
        bytes r = der_sequence(s);
        wipe(s.data(), s.size());
        return r;
    }

    static bytes private_payload(cspan k) { return ec_private_key(k, false); }

    static private_parts read_private(cspan payload)
    {
        der_reader outer{ payload };
        cspan seq, key;
        unsigned v;
        if (!outer.next(0x30, seq) || !outer.empty()) fail<TagT>("wrong ECPrivateKey (RFC 5915)");
        der_reader r{ seq };
        if (!r.small_integer(v) || v != 1 || !r.next(0x04, key)) fail<TagT>("wrong ECPrivateKey (RFC 5915)");
        const size_t n = curve().scalar_size();
        while (key.size() > n && key[0] == 0) key = key.subspan(1);
        if (key.size() > n) fail<TagT>("wrong private key size in ECPrivateKey");
        private_parts out;
        out.key.assign(n - key.size(), 0);
        out.key.insert(out.key.end(), key.begin(), key.end());
        cspan c;
        if (r.peek() == 0xa0) {
            if (!r.next(0xa0, c)) fail<TagT>("wrong ECPrivateKey (RFC 5915)");
            if (!same(c, curve_oid())) fail<TagT>("the parameters of ECPrivateKey are not this curve");
        }
        if (r.peek() == 0xa1) {
            cspan bits;
            if (!r.next(0xa1, c)) fail<TagT>("wrong ECPrivateKey (RFC 5915)");
            der_reader pr{ c };
            if (!pr.bit_string(bits) || !pr.empty()) fail<TagT>("wrong public key in ECPrivateKey");
            out.public_key = read_public(bits);
        }
        if (!r.empty()) fail<TagT>("wrong ECPrivateKey (RFC 5915)");
        scalar(out.key);
        return out;
    }

    // the public key as SEC 1 encodes it; x || y gets the 04
    static bytes public_bits(cspan pub)
    {
        point(pub);
        bytes o;
        if (pub.size() == 2 * curve().coord_size()) o.push_back(4);
        append(o, pub);
        return o;
    }

    static bytes read_public(cspan bits)
    {
        const size_t n = curve().coord_size();
        const bool sec1_form = (bits.size() == 2 * n + 1 && bits[0] == 4) || (bits.size() == n + 1 && (bits[0] == 2 || bits[0] == 3));
        if (!sec1_form) fail<TagT>("wrong public key (04 || x || y or 02 / 03 || x expected)");
        point(bits);
        return bytes(bits.begin(), bits.end());
    }

    static bytes canonical_public(cspan pub) { return encode_point(point(pub)); }
};

template <> struct key_traits<ec_p224_t> : ec_traits<ec_p224_t> { static constexpr const char* oid = "1.3.132.0.33"; };
template <> struct key_traits<ec_p256_t> : ec_traits<ec_p256_t> { static constexpr const char* oid = "1.2.840.10045.3.1.7"; };
template <> struct key_traits<ec_p384_t> : ec_traits<ec_p384_t> { static constexpr const char* oid = "1.3.132.0.34"; };
template <> struct key_traits<ec_p521_t> : ec_traits<ec_p521_t> { static constexpr const char* oid = "1.3.132.0.35"; };
template <> struct key_traits<ec_secp256k1_t> : ec_traits<ec_secp256k1_t> { static constexpr const char* oid = "1.3.132.0.10"; };
template <> struct key_traits<ec_brainpool_p256r1_t> : ec_traits<ec_brainpool_p256r1_t> { static constexpr const char* oid = "1.3.36.3.3.2.8.1.1.7"; };
template <> struct key_traits<ec_brainpool_p384r1_t> : ec_traits<ec_brainpool_p384r1_t> { static constexpr const char* oid = "1.3.36.3.3.2.8.1.1.11"; };
template <> struct key_traits<ec_brainpool_p512r1_t> : ec_traits<ec_brainpool_p512r1_t> { static constexpr const char* oid = "1.3.36.3.3.2.8.1.1.13"; };
template <> struct key_traits<sm2_key_t> : ec_traits<sm2_key_t> { static constexpr const char* oid = "1.2.156.10197.1.301"; };

// GOST R 34.10-2012 (RFC 9215): id-tc26-gost3410-12-256 / 512 with SEQUENCE { publicKeyParamSet,
// digestParamSet OPTIONAL }; the public key an OCTET STRING LE(x) || LE(y) in the BIT STRING. The private
// key is written as gost-engine writes it (the LE bytes as the content of the PKCS#8 OCTET STRING) and read
// in its forms: those bytes, an OCTET STRING of them, an INTEGER (big-endian), a masked key
// (k || m1 || ... : k m1 ... mod q), a SEQUENCE of the masked key and the public key.
template <typename TagT>
struct gost_traits
{
    static constexpr bool big = TagT::bits > 256;
    static constexpr bool v2001 = gost_detail::is_2001<TagT>;

    static auto const& curve() { return TagT::curve(); }
    static bytes key_oid() { return der_oid(v2001 ? oid_gost_2001 : big ? oid_gost_512 : oid_gost_256); }
    static bytes digest_oid() { return der_oid(v2001 ? oid_gost_r3411_94 : big ? oid_streebog_512 : oid_streebog_256); }

    static bytes algorithm()
    {
        bytes p = der_oid(key_traits<TagT>::paramset);
        if (key_traits<TagT>::with_digest) append(p, digest_oid());
        bytes c = key_oid();
        append(c, der_sequence(p));
        return der_sequence(c);
    }

    static bool match(cspan oid_tlv, cspan params)
    {
        if (!same(oid_tlv, key_oid())) return false;
        der_reader outer{ params };
        cspan seq, c, ps, d;
        if (!outer.next(0x30, seq) || !outer.empty()) return false;
        der_reader r{ seq };
        if (!r.next(0x06, c, ps)) return false;
        bool known = same(ps, der_oid(key_traits<TagT>::paramset));
        for (const char* alt : key_traits<TagT>::aliases) known = known || (alt && same(ps, der_oid(alt)));
        if (!known) return false;
        if (!r.empty() && (!r.next(0x06, c, d) || !same(d, digest_oid()))) return false;
        if (!r.empty() && !r.next(0x06, c)) return false; // encryptionParamSet (GOST R 34.10-2001 keys)
        return r.empty();
    }

    static bytes public_of(cspan k) { return gost_public_key(TagT{}, k); }

    static bytes private_payload(cspan k)
    {
        gost_detail::private_scalar<TagT>(curve(), k);
        return bytes(k.begin(), k.end());
    }

    // k m1 m2 ... mod q of little-endian numbers of n bytes
    static bytes unmask(cspan b, size_t n)
    {
        auto const& c = curve();
        bytes k(b.begin(), b.begin() + n);
        if (b.size() > n) {
            auto const& f = c.fn();
            auto acc = f.to_mont(gost_detail::reduce_le(c, b.first(n)));
            for (size_t pos = n; pos < b.size(); pos += n) {
                f.mul(acc, acc, f.to_mont(gost_detail::reduce_le(c, b.subspan(pos, n))));
            }
            f.from_mont(acc).to_le(k.data(), n);
        }
        return k;
    }

    static private_parts read_private(cspan payload)
    {
        auto const& c = curve();
        const size_t n = c.scalar_size();
        private_parts out;
        cspan v, pub;
        der_reader r{ payload };
        if (!payload.empty() && payload.size() % n == 0) {
            out.key = unmask(payload, n);
        } else if (r.peek() == 0x04) {
            if (!r.next(0x04, v) || !r.empty() || v.size() != n) fail<TagT>("wrong private key (an OCTET STRING of " + std::to_string(n) + " bytes expected)");
            out.key.assign(v.begin(), v.end());
        } else if (r.peek() == 0x02) {
            out.key.resize(n);
            if (!r.integer(out.key.data(), n) || !r.empty()) fail<TagT>("wrong private key (INTEGER)");
            std::reverse(out.key.begin(), out.key.end());
        } else if (r.peek() == 0x30) {
            cspan seq;
            const bool ok = r.next(0x30, seq);
            der_reader s{ seq };
            if (!ok || !r.empty() || !s.next(0x04, v) || v.empty() || v.size() % n) fail<TagT>("wrong private key (a masked key)");
            out.key = unmask(v, n);
            if (s.peek() == 0x04) {
                if (!s.next(0x04, pub)) fail<TagT>("wrong private key (a masked key)");
                out.public_key = read_public_octets(pub);
            }
            if (!s.empty()) fail<TagT>("wrong private key (a masked key)");
        } else {
            fail<TagT>("wrong private key (an unknown form)");
        }
        gost_detail::private_scalar<TagT>(c, out.key);
        return out;
    }

    static bytes public_bits(cspan pub)
    {
        auto const& c = curve();
        bytes le = gost_detail::encode_public(c, gost_detail::public_point<TagT>(c, pub));
        bytes o;
        der_octets(o, le.data(), le.size());
        return o;
    }

    static bytes read_public_octets(cspan v)
    {
        if (v.size() != 2 * curve().coord_size()) fail<TagT>("wrong public key size");
        gost_detail::public_point<TagT>(curve(), v);
        return bytes(v.begin(), v.end());
    }

    static bytes read_public(cspan bits)
    {
        der_reader r{ bits };
        cspan v;
        if (!r.next(0x04, v) || !r.empty()) fail<TagT>("wrong public key (an OCTET STRING of LE(x) || LE(y) expected)");
        return read_public_octets(v);
    }

    static bytes canonical_public(cspan pub)
    {
        auto const& c = curve();
        return gost_detail::encode_public(c, gost_detail::public_point<TagT>(c, pub));
    }
};

// the 256-bit sets of CryptoPro are written with their GOST R 34.10-2001 OIDs and the digest (as gost-engine,
// which does not know the TC26 aliases; RFC 9215 4.2 allows both)
template <> struct key_traits<gost_256_test_t> : gost_traits<gost_256_test_t>
{
    static constexpr const char* paramset = "1.2.643.2.2.35.0";
    static constexpr bool with_digest = true;
    static constexpr const char* aliases[1] = { nullptr };
};
template <> struct key_traits<gost_256_a_t> : gost_traits<gost_256_a_t>
{
    static constexpr const char* paramset = "1.2.643.7.1.2.1.1.1";
    static constexpr bool with_digest = false;
    static constexpr const char* aliases[1] = { nullptr };
};
template <> struct key_traits<gost_256_b_t> : gost_traits<gost_256_b_t> // CryptoPro-A, TC26 B, CryptoPro-XchA
{
    static constexpr const char* paramset = "1.2.643.2.2.35.1";
    static constexpr bool with_digest = true;
    static constexpr const char* aliases[2] = { "1.2.643.7.1.2.1.1.2", "1.2.643.2.2.36.0" };
};
template <> struct key_traits<gost_256_c_t> : gost_traits<gost_256_c_t> // CryptoPro-B, TC26 C
{
    static constexpr const char* paramset = "1.2.643.2.2.35.2";
    static constexpr bool with_digest = true;
    static constexpr const char* aliases[1] = { "1.2.643.7.1.2.1.1.3" };
};
template <> struct key_traits<gost_256_d_t> : gost_traits<gost_256_d_t> // CryptoPro-C, TC26 D, CryptoPro-XchB
{
    static constexpr const char* paramset = "1.2.643.2.2.35.3";
    static constexpr bool with_digest = true;
    static constexpr const char* aliases[2] = { "1.2.643.7.1.2.1.1.4", "1.2.643.2.2.36.1" };
};
template <> struct key_traits<gost_512_test_t> : gost_traits<gost_512_test_t>
{
    static constexpr const char* paramset = "1.2.643.7.1.2.1.2.0";
    static constexpr bool with_digest = false;
    static constexpr const char* aliases[1] = { nullptr };
};
template <> struct key_traits<gost_512_a_t> : gost_traits<gost_512_a_t>
{
    static constexpr const char* paramset = "1.2.643.7.1.2.1.2.1";
    static constexpr bool with_digest = false;
    static constexpr const char* aliases[1] = { nullptr };
};
template <> struct key_traits<gost_512_b_t> : gost_traits<gost_512_b_t>
{
    static constexpr const char* paramset = "1.2.643.7.1.2.1.2.2";
    static constexpr bool with_digest = false;
    static constexpr const char* aliases[1] = { nullptr };
};
template <> struct key_traits<gost_512_c_t> : gost_traits<gost_512_c_t>
{
    static constexpr const char* paramset = "1.2.643.7.1.2.1.2.3";
    static constexpr bool with_digest = false;
    static constexpr const char* aliases[1] = { nullptr };
};

// GOST R 34.10-2001 (RFC 4491): id-GostR3410-2001 with SEQUENCE { publicKeyParamSet, digestParamSet (GOST R
// 34.11-94 CryptoPro), encryptionParamSet OPTIONAL }, the keys as for GOST R 34.10-2012 (as gost-engine)
template <> struct key_traits<gost2001_a_t> : gost_traits<gost2001_a_t> // CryptoPro-A, CryptoPro-XchA
{
    static constexpr const char* paramset = "1.2.643.2.2.35.1";
    static constexpr bool with_digest = true;
    static constexpr const char* aliases[1] = { "1.2.643.2.2.36.0" };
};
template <> struct key_traits<gost2001_b_t> : gost_traits<gost2001_b_t> // CryptoPro-B
{
    static constexpr const char* paramset = "1.2.643.2.2.35.2";
    static constexpr bool with_digest = true;
    static constexpr const char* aliases[1] = { nullptr };
};
template <> struct key_traits<gost2001_c_t> : gost_traits<gost2001_c_t> // CryptoPro-C, CryptoPro-XchB
{
    static constexpr const char* paramset = "1.2.643.2.2.35.3";
    static constexpr bool with_digest = true;
    static constexpr const char* aliases[1] = { "1.2.643.2.2.36.1" };
};

// RSA: rsaEncryption with NULL parameters (read also without them); the RSAPrivateKey in the OCTET STRING of
// PKCS#8, the RSAPublicKey in the BIT STRING of SubjectPublicKeyInfo

// the integers of an RSAPrivateKey (big-endian, without leading zeros)
struct rsa_private_view
{
    cspan n, e, d, p, q, dp, dq, qinv;
};

enum class rsa_parse { ok, malformed, multi_prime };

// RSAPrivateKey: SEQUENCE { version 0, n, e, d, p, q, d mod (p - 1), d mod (q - 1), q^-1 mod p } (version 1,
// multi-prime, is not read); n odd and e > 1. The values are not checked against each other here.
inline rsa_parse parse_rsa_private(cspan der, rsa_private_view& k) noexcept
{
    der_reader outer{ der };
    cspan seq;
    unsigned v;
    if (!outer.next(0x30, seq) || !outer.empty()) return rsa_parse::malformed;
    der_reader r{ seq };
    if (!r.small_integer(v) || v > 1) return rsa_parse::malformed;
    if (v == 1) return rsa_parse::multi_prime;
    for (cspan* f : { &k.n, &k.e, &k.d, &k.p, &k.q, &k.dp, &k.dq, &k.qinv }) {
        if (!r.unsigned_integer(*f) || f->empty()) return rsa_parse::malformed;
    }
    if (!r.empty() || !(k.n.back() & 1) || (k.e.size() == 1 && k.e[0] < 3)) return rsa_parse::malformed;
    return rsa_parse::ok;
}

// RSAPublicKey: SEQUENCE { n, e }; n odd and e > 1
inline bool parse_rsa_public(cspan der, cspan& n, cspan& e) noexcept
{
    der_reader outer{ der };
    cspan seq;
    if (!outer.next(0x30, seq) || !outer.empty()) return false;
    der_reader r{ seq };
    if (!r.unsigned_integer(n) || !r.unsigned_integer(e) || !r.empty()) return false;
    return !n.empty() && (n.back() & 1) && !e.empty() && !(e.size() == 1 && e[0] < 3);
}

inline bytes rsa_public_der(cspan n, cspan e)
{
    bytes c;
    der_integer(c, n.data(), n.size());
    der_integer(c, e.data(), e.size());
    return der_sequence(c);
}

template <> struct key_traits<rsa_key_t>
{
    static constexpr const char* oid = "1.2.840.113549.1.1.1";

    static bytes algorithm()
    {
        bytes c = der_oid(oid);
        c.push_back(0x05); // NULL
        c.push_back(0);
        return der_sequence(c);
    }

    static bool match(cspan oid_tlv, cspan params)
    {
        return same(oid_tlv, der_oid(oid)) && (params.empty() || (params.size() == 2 && params[0] == 0x05 && params[1] == 0));
    }

    static rsa_private_view view(cspan k)
    {
        rsa_private_view v;
        switch (parse_rsa_private(k, v)) {
        case rsa_parse::ok: return v;
        case rsa_parse::multi_prime: fail<rsa_key_t>("multi-prime RSAPrivateKey (version 1) is not supported");
        default: fail<rsa_key_t>("wrong RSAPrivateKey");
        }
    }

    static bytes private_payload(cspan k) { view(k); return bytes(k.begin(), k.end()); }

    static private_parts read_private(cspan payload)
    {
        view(payload);
        private_parts p;
        p.key.assign(payload.begin(), payload.end());
        return p;
    }

    static bytes public_bits(cspan pub)
    {
        cspan n, e;
        if (!parse_rsa_public(pub, n, e)) fail<rsa_key_t>("wrong RSAPublicKey");
        return bytes(pub.begin(), pub.end());
    }

    static bytes read_public(cspan bits) { return public_bits(bits); }
    static bytes canonical_public(cspan pub) { return public_bits(pub); }

    static bytes public_of(cspan k)
    {
        const rsa_private_view v = view(k);
        return rsa_public_der(v.n, v.e);
    }
};

// ML-KEM, ML-DSA (draft-ietf-lamps-kyber-certificates, draft-ietf-lamps-dilithium-certificates): no parameters;
// the private key a CHOICE { seed [0] OCTET STRING, expandedKey OCTET STRING, both SEQUENCE { seed, expandedKey } }
// in the OCTET STRING of PKCS#8 (written as both from a seed, as OpenSSL 3.5 writes it, as expandedKey from an
// expanded key), the public key the bytes of the BIT STRING
template <typename TagT, bool Kem>
struct ml_traits
{
    static bytes oid() { return der_oid(key_traits<TagT>::oid); }
    static bytes algorithm() { return der_sequence(oid()); }
    static bool match(cspan oid_tlv, cspan params) { return params.empty() && same(oid_tlv, oid()); }

    static bytes expanded(cspan k)
    {
        if constexpr (Kem) return ml_kem_expanded_private_key(TagT{}, k);
        else return ml_dsa_expanded_private_key(TagT{}, k);
    }

    static bytes private_payload(cspan k)
    {
        bytes o;
        if (k.size() == TagT::seed_size) {
            bytes c, e = expanded(k);
            der_octets(c, k.data(), k.size());
            der_octets(c, e.data(), e.size());
            o = der_sequence(c);
            wipe(c.data(), c.size());
            wipe(e.data(), e.size());
        } else {
            bytes e = expanded(k); // checked
            der_octets(o, e.data(), e.size());
            wipe(e.data(), e.size());
        }
        return o;
    }

    static private_parts read_private(cspan payload)
    {
        der_reader r{ payload };
        cspan seed, ex, seq;
        private_parts p;
        if (r.peek() == 0x80) {
            if (!r.next(0x80, seed) || !r.empty() || seed.size() != TagT::seed_size) fail<TagT>("wrong private key (seed)");
            p.key.assign(seed.begin(), seed.end());
        } else if (r.peek() == 0x04) {
            if (!r.next(0x04, ex) || !r.empty()) fail<TagT>("wrong private key (expandedKey)");
            p.key = expanded(ex);
        } else {
            if (!r.next(0x30, seq) || !r.empty()) fail<TagT>("wrong private key (seed, expandedKey or both expected)");
            der_reader b{ seq };
            if (!b.next(0x04, seed) || !b.next(0x04, ex) || !b.empty() || seed.size() != TagT::seed_size) fail<TagT>("wrong private key (both)");
            bytes e = expanded(seed);
            const bool consistent = same(e, ex);
            wipe(e.data(), e.size());
            if (!consistent) fail<TagT>("the expanded key does not match the seed");
            p.key.assign(seed.begin(), seed.end());
        }
        return p;
    }

    static bytes public_bits(cspan pub)
    {
        if (pub.size() != TagT::public_key_size) fail<TagT>("wrong public key size, " + std::to_string(TagT::public_key_size) + " bytes expected");
        if constexpr (Kem) {
            if (!ml_kem_check_public_key(TagT{}, pub)) fail<TagT>("wrong public key (the modulus check failed)");
        }
        return bytes(pub.begin(), pub.end());
    }

    static bytes read_public(cspan bits) { return public_bits(bits); }
    static bytes canonical_public(cspan pub) { return public_bits(pub); }

    static bytes public_of(cspan k)
    {
        if constexpr (Kem) return ml_kem_public_key(TagT{}, k);
        else return ml_dsa_public_key(TagT{}, k);
    }
};

template <> struct key_traits<ml_kem_512_t> : ml_traits<ml_kem_512_t, true> { static constexpr const char* oid = "2.16.840.1.101.3.4.4.1"; };
template <> struct key_traits<ml_kem_768_t> : ml_traits<ml_kem_768_t, true> { static constexpr const char* oid = "2.16.840.1.101.3.4.4.2"; };
template <> struct key_traits<ml_kem_1024_t> : ml_traits<ml_kem_1024_t, true> { static constexpr const char* oid = "2.16.840.1.101.3.4.4.3"; };
template <> struct key_traits<ml_dsa_44_t> : ml_traits<ml_dsa_44_t, false> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.17"; };
template <> struct key_traits<ml_dsa_65_t> : ml_traits<ml_dsa_65_t, false> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.18"; };
template <> struct key_traits<ml_dsa_87_t> : ml_traits<ml_dsa_87_t, false> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.19"; };

// SLH-DSA (draft-ietf-lamps-x509-slhdsa): no parameters; the private key SK.seed || SK.prf || PK.seed || PK.root
// itself in the OCTET STRING of PKCS#8 (as OpenSSL 3.5 writes it), the public key PK.seed || PK.root the bytes of
// the BIT STRING. PK.root is not recomputed on reading (slh_dsa_check_private_key does it)
template <typename TagT>
struct slh_traits
{
    static bytes oid() { return der_oid(key_traits<TagT>::oid); }
    static bytes algorithm() { return der_sequence(oid()); }
    static bool match(cspan oid_tlv, cspan params) { return params.empty() && same(oid_tlv, oid()); }

    static bytes private_payload(cspan k)
    {
        if (k.size() != TagT::private_key_size) fail<TagT>("wrong private key size, " + std::to_string(TagT::private_key_size) + " bytes expected");
        return bytes(k.begin(), k.end());
    }

    static private_parts read_private(cspan payload)
    {
        private_parts p;
        p.key = private_payload(payload);
        return p;
    }

    static bytes public_bits(cspan pub)
    {
        if (pub.size() != TagT::public_key_size) fail<TagT>("wrong public key size, " + std::to_string(TagT::public_key_size) + " bytes expected");
        return bytes(pub.begin(), pub.end());
    }

    static bytes read_public(cspan bits) { return public_bits(bits); }
    static bytes canonical_public(cspan pub) { return public_bits(pub); }
    static bytes public_of(cspan k) { return slh_dsa_public_key(TagT{}, k); }
};

template <> struct key_traits<slh_dsa_sha2_128s_t> : slh_traits<slh_dsa_sha2_128s_t> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.20"; };
template <> struct key_traits<slh_dsa_sha2_128f_t> : slh_traits<slh_dsa_sha2_128f_t> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.21"; };
template <> struct key_traits<slh_dsa_sha2_192s_t> : slh_traits<slh_dsa_sha2_192s_t> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.22"; };
template <> struct key_traits<slh_dsa_sha2_192f_t> : slh_traits<slh_dsa_sha2_192f_t> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.23"; };
template <> struct key_traits<slh_dsa_sha2_256s_t> : slh_traits<slh_dsa_sha2_256s_t> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.24"; };
template <> struct key_traits<slh_dsa_sha2_256f_t> : slh_traits<slh_dsa_sha2_256f_t> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.25"; };
template <> struct key_traits<slh_dsa_shake_128s_t> : slh_traits<slh_dsa_shake_128s_t> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.26"; };
template <> struct key_traits<slh_dsa_shake_128f_t> : slh_traits<slh_dsa_shake_128f_t> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.27"; };
template <> struct key_traits<slh_dsa_shake_192s_t> : slh_traits<slh_dsa_shake_192s_t> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.28"; };
template <> struct key_traits<slh_dsa_shake_192f_t> : slh_traits<slh_dsa_shake_192f_t> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.29"; };
template <> struct key_traits<slh_dsa_shake_256s_t> : slh_traits<slh_dsa_shake_256s_t> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.30"; };
template <> struct key_traits<slh_dsa_shake_256f_t> : slh_traits<slh_dsa_shake_256f_t> { static constexpr const char* oid = "2.16.840.1.101.3.4.3.31"; };

// X-Wing (draft-connolly-cfrg-xwing-kem): the OID 1.3.6.1.4.1.62253.25722 without parameters, the 32-byte seed
// itself in the OCTET STRING of PKCS#8, the 1216-byte key the bytes of the BIT STRING
template <> struct key_traits<xwing_t>
{
    static constexpr const char* oid = "1.3.6.1.4.1.62253.25722";
    static bytes algorithm() { return der_sequence(der_oid(oid)); }
    static bool match(cspan oid_tlv, cspan params) { return params.empty() && same(oid_tlv, der_oid(oid)); }

    static bytes private_payload(cspan k)
    {
        if (k.size() != xwing_t::private_key_size) fail<xwing_t>("wrong private key size, 32 bytes expected");
        return bytes(k.begin(), k.end());
    }

    static private_parts read_private(cspan payload)
    {
        private_parts p;
        p.key = private_payload(payload);
        return p;
    }

    static bytes public_bits(cspan pub)
    {
        if (pub.size() != xwing_t::public_key_size) fail<xwing_t>("wrong public key size, 1216 bytes expected");
        return bytes(pub.begin(), pub.end());
    }

    static bytes read_public(cspan bits) { return public_bits(bits); }
    static bytes canonical_public(cspan pub) { return public_bits(pub); }
    static bytes public_of(cspan k) { return xwing_public_key(k); }
};

// The composite ML-DSA (RFC 10073) and ML-KEM (draft-ietf-lamps-pq-composite-kem-24): the OID 1.3.6.1.5.5.7.6.N
// without parameters, the composite keys themselves in the OCTET STRING of PKCS#8 and in the BIT STRING: the
// private key the ML seed || the traditional private key, the public key the ML key || the traditional key (the
// RSAPrivateKey / RSAPublicKey of PKCS#1, an ECPrivateKey with the curve and without the public key / the
// uncompressed point, the raw keys of Ed25519, Ed448, X25519, X448)
namespace composite_keys {

using composite_detail::part_kind;

// the number of bits of a big-endian magnitude
inline size_t bit_length(cspan n) noexcept
{
    while (!n.empty() && n[0] == 0) n = n.subspan(1);
    if (n.empty()) return 0;
    size_t b = 8 * (n.size() - 1);
    for (unsigned v = n[0]; v; v >>= 1) ++b;
    return b;
}

template <typename TagT, typename PartT>
void check_rsa_bits(cspan n)
{
    if (bit_length(n) != PartT::bits) fail<TagT>("the RSA key must be of " + std::to_string(PartT::bits) + " bits");
}

// the scalar of the traditional private key (EC), the checked key (RSA, the raw keys)
template <typename TagT, typename PartT>
bytes part_private(cspan k)
{
    if constexpr (PartT::kind == part_kind::rsa_pss || PartT::kind == part_kind::rsa_pkcs15 || PartT::kind == part_kind::rsa_oaep) {
        check_rsa_bits<TagT, PartT>(key_traits<rsa_key_t>::view(k).n);
        return bytes(k.begin(), k.end());
    } else if constexpr (PartT::kind == part_kind::ecdsa || PartT::kind == part_kind::ecdh) {
        return key_traits<typename PartT::curve_type>::read_private(k).key;
    } else {
        if (k.size() != PartT::private_size) fail<TagT>("wrong size of the traditional private key, " + std::to_string(PartT::private_size) + " bytes expected");
        return bytes(k.begin(), k.end());
    }
}

// ECPrivateKey { 1, the scalar, [0] the curve } without the public key
template <typename CurveT>
bytes ec_private_key(cspan scalar)
{
    bytes s;
    der_small_integer(s, 1);
    der_octets(s, scalar.data(), scalar.size());
    der_tlv(s, 0xa0, key_traits<CurveT>::curve_oid());
    bytes r = der_sequence(s);
    wipe(s.data(), s.size());
    return r;
}

template <typename TagT, typename PartT>
void check_part_public(cspan pub)
{
    if constexpr (PartT::kind == part_kind::rsa_pss || PartT::kind == part_kind::rsa_pkcs15 || PartT::kind == part_kind::rsa_oaep) {
        cspan n, e;
        if (!parse_rsa_public(pub, n, e)) fail<TagT>("wrong RSAPublicKey");
        check_rsa_bits<TagT, PartT>(n);
    } else if constexpr (PartT::kind == part_kind::ecdsa || PartT::kind == part_kind::ecdh) {
        using curve = typename PartT::curve_type;
        if (pub.size() != 2 * curve::curve().coord_size() + 1 || pub[0] != 4) fail<TagT>("wrong traditional public key (an uncompressed point expected)");
        key_traits<curve>::point(pub);
    } else {
        if (pub.size() != PartT::public_size) fail<TagT>("wrong size of the traditional public key, " + std::to_string(PartT::public_size) + " bytes expected");
    }
}

template <typename PartT>
bytes part_public_of(cspan k) // k checked by part_private
{
    if constexpr (PartT::kind == part_kind::rsa_pss || PartT::kind == part_kind::rsa_pkcs15 || PartT::kind == part_kind::rsa_oaep) {
        return key_traits<rsa_key_t>::public_of(k);
    } else if constexpr (PartT::kind == part_kind::ecdsa || PartT::kind == part_kind::ecdh) {
        bytes d = key_traits<typename PartT::curve_type>::read_private(k).key;
        bytes o = key_traits<typename PartT::curve_type>::public_of(d);
        wipe(d.data(), d.size());
        return o;
    } else {
        if constexpr (PartT::kind == part_kind::ed25519) { auto a = ed25519_public_key(k); return bytes(a.begin(), a.end()); }
        else if constexpr (PartT::kind == part_kind::ed448) { auto a = ed448_public_key(k); return bytes(a.begin(), a.end()); }
        else if constexpr (PartT::kind == part_kind::x25519) { auto a = x25519_public_key(k); return bytes(a.begin(), a.end()); }
        else { auto a = x448_public_key(k); return bytes(a.begin(), a.end()); }
    }
}

// the parts of a composite private key, public key, signature or ciphertext
template <typename TagT>
std::pair<cspan, cspan> split_private(cspan k)
{
    if (k.size() <= TagT::ml_private_size) fail<TagT>("wrong private key (too short)");
    return { k.first(TagT::ml_private_size), k.subspan(TagT::ml_private_size) };
}

template <typename TagT>
std::pair<cspan, cspan> split_public(cspan k)
{
    if (k.size() <= TagT::ml_public_size) fail<TagT>("wrong public key (too short)");
    return { k.first(TagT::ml_public_size), k.subspan(TagT::ml_public_size) };
}

template <typename TagT>
void check_private(cspan k)
{
    const auto [ml, trad] = split_private<TagT>(k);
    bytes t = part_private<TagT, typename TagT::part_type>(trad);
    wipe(t.data(), t.size());
}

template <typename TagT>
void check_public(cspan pub)
{
    const auto [ml, trad] = split_public<TagT>(pub);
    if constexpr (TagT::is_kem) {
        if (!ml_kem_check_public_key(typename TagT::ml_type{}, ml)) fail<TagT>("wrong ML-KEM public key (the modulus check failed)");
    }
    check_part_public<TagT, typename TagT::part_type>(trad);
}

template <typename TagT>
bytes public_of(cspan k)
{
    const auto [ml, trad] = split_private<TagT>(k);
    bytes o;
    if constexpr (TagT::is_kem) o = ml_kem_public_key(typename TagT::ml_type{}, ml);
    else o = ml_dsa_public_key(typename TagT::ml_type{}, ml);
    bytes t = part_private<TagT, typename TagT::part_type>(trad);
    wipe(t.data(), t.size());
    append(o, part_public_of<typename TagT::part_type>(trad));
    return o;
}

template <typename TagT>
struct traits
{
    static std::string oid_string() { return "1.3.6.1.5.5.7.6." + std::to_string(TagT::oid_arc); }
    static bytes oid() { return der_oid(oid_string()); }
    static bytes algorithm() { return der_sequence(oid()); }
    static bool match(cspan oid_tlv, cspan params) { return params.empty() && same(oid_tlv, oid()); }

    static bytes private_payload(cspan k) { check_private<TagT>(k); return bytes(k.begin(), k.end()); }

    static private_parts read_private(cspan payload)
    {
        private_parts p;
        p.key = private_payload(payload);
        return p;
    }

    static bytes public_bits(cspan pub) { check_public<TagT>(pub); return bytes(pub.begin(), pub.end()); }
    static bytes read_public(cspan bits) { return public_bits(bits); }
    static bytes canonical_public(cspan pub) { return public_bits(pub); }
    static bytes public_of(cspan k) { return composite_keys::public_of<TagT>(k); }
};

}

template <typename TagT>
requires composite_detail::CompositeType<TagT>
struct key_traits<TagT> : composite_keys::traits<TagT> {};

template <typename TagT>
concept KeyType = requires { key_traits<TagT>::algorithm(); };

template <typename TagT>
concept EcKeyType = KeyType<TagT> && requires { key_traits<TagT>::sec1; };

using all_key_types = std::tuple<
    x25519_key_t, x448_key_t, ed25519_key_t, ed448_key_t,
    ec_p224_t, ec_p256_t, ec_p384_t, ec_p521_t, ec_secp256k1_t, ec_brainpool_p256r1_t, ec_brainpool_p384r1_t, ec_brainpool_p512r1_t,
    sm2_key_t,
    gost_256_test_t, gost_256_a_t, gost_256_b_t, gost_256_c_t, gost_256_d_t,
    gost_512_test_t, gost_512_a_t, gost_512_b_t, gost_512_c_t,
    gost2001_a_t, gost2001_b_t, gost2001_c_t,
    rsa_key_t,
    ml_kem_512_t, ml_kem_768_t, ml_kem_1024_t, ml_dsa_44_t, ml_dsa_65_t, ml_dsa_87_t,
    slh_dsa_sha2_128s_t, slh_dsa_sha2_128f_t, slh_dsa_sha2_192s_t, slh_dsa_sha2_192f_t, slh_dsa_sha2_256s_t, slh_dsa_sha2_256f_t,
    slh_dsa_shake_128s_t, slh_dsa_shake_128f_t, slh_dsa_shake_192s_t, slh_dsa_shake_192f_t, slh_dsa_shake_256s_t, slh_dsa_shake_256f_t,
    xwing_t,
    mldsa44_rsa2048_pss_sha256_t, mldsa44_rsa2048_pkcs15_sha256_t, mldsa44_ed25519_sha512_t, mldsa44_ecdsa_p256_sha256_t,
    mldsa65_rsa3072_pss_sha512_t, mldsa65_rsa3072_pkcs15_sha512_t, mldsa65_rsa4096_pss_sha512_t, mldsa65_rsa4096_pkcs15_sha512_t,
    mldsa65_ecdsa_p256_sha512_t, mldsa65_ecdsa_p384_sha512_t, mldsa65_ecdsa_brainpool_p256r1_sha512_t, mldsa65_ed25519_sha512_t,
    mldsa87_ecdsa_p384_sha512_t, mldsa87_ecdsa_brainpool_p384r1_sha512_t, mldsa87_ed448_shake256_t, mldsa87_rsa3072_pss_sha512_t,
    mldsa87_rsa4096_pss_sha512_t, mldsa87_ecdsa_p521_sha512_t,
    mlkem768_rsa2048_sha3_256_t, mlkem768_rsa3072_sha3_256_t, mlkem768_rsa4096_sha3_256_t, mlkem768_x25519_sha3_256_t,
    mlkem768_ecdh_p256_sha3_256_t, mlkem768_ecdh_p384_sha3_256_t, mlkem768_ecdh_brainpool_p256r1_sha3_256_t,
    mlkem1024_rsa3072_sha3_256_t, mlkem1024_ecdh_p384_sha3_256_t, mlkem1024_ecdh_brainpool_p384r1_sha3_256_t,
    mlkem1024_x448_sha3_256_t, mlkem1024_ecdh_p521_sha3_256_t>;

// calls f(TagT{}) for the first key type the AlgorithmIdentifier names; false if none
template <typename F>
bool with_key_type(cspan oid_tlv, cspan params, F&& f)
{
    return std::apply([&](auto... tags) {
        return ((key_traits<decltype(tags)>::match(oid_tlv, params) ? (f(tags), true) : false) || ...);
    }, all_key_types{});
}

// "the key is of another type (p256)"
inline std::string other_type(cspan oid_tlv, cspan params)
{
    std::string name = "unknown";
    with_key_type(oid_tlv, params, [&](auto tag) { name = decltype(tag)::name; });
    return "the key is of another type (" + name + ")";
}

// AlgorithmIdentifier: the OID (the whole element) and the rest (the parameters, if any)
struct algorithm_id
{
    cspan oid;
    cspan params;
};

inline bool read_algorithm(der_reader& r, algorithm_id& a) noexcept
{
    cspan seq, c;
    if (!r.next(0x30, seq)) return false;
    der_reader in{ seq };
    if (!in.next(0x06, c, a.oid)) return false;
    a.params = in.s;
    return true;
}

// PKCS#8 PrivateKeyInfo / OneAsymmetricKey: version 0 or 1, the algorithm, the private key, [0] attributes,
// [1] the public key (version 1)
struct pkcs8_parts
{
    algorithm_id alg;
    cspan payload;
    cspan public_bits;
    bool has_public = false;
};

inline bool is_pkcs8(cspan der) noexcept
{
    der_reader outer{ der };
    cspan seq;
    unsigned v;
    if (!outer.next(0x30, seq)) return false;
    der_reader r{ seq };
    return r.small_integer(v) && r.peek() == 0x30;
}

inline pkcs8_parts parse_pkcs8(cspan der)
{
    pkcs8_parts p;
    der_reader outer{ der };
    cspan seq, c;
    unsigned v;
    if (!outer.next(0x30, seq) || !outer.empty()) fail_format("wrong PKCS#8 PrivateKeyInfo");
    der_reader r{ seq };
    if (!r.small_integer(v) || v > 1) fail_format("wrong PKCS#8 version");
    if (!read_algorithm(r, p.alg) || !r.next(0x04, p.payload)) fail_format("wrong PKCS#8 PrivateKeyInfo");
    if (r.peek() == 0xa0 && !r.next(0xa0, c)) fail_format("wrong PKCS#8 attributes");
    if (v == 1 && r.peek() == 0x81) {
        if (!r.next(0x81, c) || c.empty() || c[0] != 0) fail_format("wrong public key in PKCS#8");
        p.public_bits = c.subspan(1);
        p.has_public = true;
    }
    if (!r.empty()) fail_format("wrong PKCS#8 PrivateKeyInfo");
    return p;
}

struct spki_parts
{
    algorithm_id alg;
    cspan bits;
};

inline spki_parts parse_spki(cspan der)
{
    spki_parts p;
    der_reader outer{ der };
    cspan seq;
    if (!outer.next(0x30, seq) || !outer.empty()) fail_format("wrong SubjectPublicKeyInfo");
    der_reader r{ seq };
    if (!read_algorithm(r, p.alg) || !r.bit_string(p.bits) || !r.empty()) fail_format("wrong SubjectPublicKeyInfo");
    return p;
}

// the curve an ECPrivateKey of SEC 1 names in its [0] (empty if none); false if not an ECPrivateKey
inline bool sec1_curve(cspan der, cspan& curve_oid) noexcept
{
    der_reader outer{ der };
    cspan seq, key;
    unsigned v;
    if (!outer.next(0x30, seq)) return false;
    der_reader r{ seq };
    if (!r.small_integer(v) || v != 1 || !r.next(0x04, key)) return false;
    curve_oid = {};
    return r.peek() != 0xa0 || r.next(0xa0, curve_oid);
}

template <typename TagT>
void check_public_matches(bytes const& priv, cspan pub)
{
    using T = key_traits<TagT>;
    bytes expected = T::public_of(priv);
    if (!same(T::canonical_public(pub), T::canonical_public(expected))) fail<TagT>("the public key does not match the private key");
}

template <typename TagT>
bytes to_pkcs8(cspan priv)
{
    using T = key_traits<TagT>;
    bytes payload = T::private_payload(priv);
    bytes c;
    der_small_integer(c, 0);
    append(c, T::algorithm());
    der_octets(c, payload.data(), payload.size());
    bytes r = der_sequence(c);
    wipe(payload.data(), payload.size());
    wipe(c.data(), c.size());
    return r;
}

template <typename TagT>
bytes to_spki(cspan pub)
{
    using T = key_traits<TagT>;
    bytes c = T::algorithm();
    bytes bits = T::public_bits(pub);
    der_bit_string(c, bits.data(), bits.size());
    return der_sequence(c);
}

// the private key of a PKCS#8 (or, for the EC types, SEC 1; for RSA, PKCS#1) key of the type; also its public key
template <typename TagT>
private_parts from_private_der(cspan der)
{
    using T = key_traits<TagT>;
    private_parts out;
    if (is_pkcs8(der)) {
        const pkcs8_parts p = parse_pkcs8(der);
        if (!T::match(p.alg.oid, p.alg.params)) fail<TagT>(other_type(p.alg.oid, p.alg.params));
        out = T::read_private(p.payload);
        if (p.has_public) {
            if (!out.public_key.empty() && !same(T::canonical_public(out.public_key), T::canonical_public(T::read_public(p.public_bits))))
                fail<TagT>("the public keys of PKCS#8 differ");
            out.public_key = T::read_public(p.public_bits);
        }
    } else if constexpr (EcKeyType<TagT>) {
        cspan curve_oid;
        if (!sec1_curve(der, curve_oid)) fail<TagT>("neither PKCS#8 nor ECPrivateKey");
        out = T::read_private(der);
    } else if constexpr (std::is_same_v<TagT, rsa_key_t>) {
        rsa_private_view v;
        if (parse_rsa_private(der, v) == rsa_parse::malformed) fail<TagT>("neither PKCS#8 nor RSAPrivateKey");
        out = T::read_private(der);
    } else {
        fail<TagT>("not PKCS#8");
    }
    if (!out.public_key.empty()) check_public_matches<TagT>(out.key, out.public_key);
    return out;
}

template <typename TagT>
bytes from_public_der(cspan der)
{
    using T = key_traits<TagT>;
    if constexpr (std::is_same_v<TagT, rsa_key_t>) { // or the RSAPublicKey of PKCS#1
        cspan n, e;
        if (parse_rsa_public(der, n, e)) return bytes(der.begin(), der.end());
    }
    const spki_parts p = parse_spki(der);
    if (!T::match(p.alg.oid, p.alg.params)) fail<TagT>(other_type(p.alg.oid, p.alg.params));
    return T::read_public(p.bits);
}

inline key_info read_private(cspan der)
{
    key_info info;
    auto fill = [&](auto tag) {
        using tag_t = decltype(tag);
        private_parts pp = from_private_der<tag_t>(der);
        info.algorithm = tag_t::name;
        info.private_key = std::move(pp.key);
        info.public_key = key_traits<tag_t>::public_of(info.private_key);
    };
    cspan curve_oid, dsa_y, dsa_x;
    rsa_private_view rsa;
    if (is_pkcs8(der)) {
        const pkcs8_parts p = parse_pkcs8(der);
        if (!with_key_type(p.alg.oid, p.alg.params, fill)) {
            ffc_detail::kind k;
            if (!ffc_detail::kind_of(p.alg.oid, k)) fail_format("an unknown key type");
            ffc_detail::params_view v;
            cspan x;
            if (!ffc_detail::parse_params_der(k, p.alg.params, v)) fail_format(std::string("wrong parameters of ") + ffc_detail::name_of(k));
            if (!ffc_detail::parse_key_integer(p.payload, x)) fail_format(std::string("wrong private key of ") + ffc_detail::name_of(k));
            info.algorithm = ffc_detail::name_of(k);
            info.private_key = k == ffc_detail::kind::dsa ? ffc_detail::padded(x, v.q.size()) : bytes(x.begin(), x.end());
            info.parameters = ffc_detail::params_der(k, v);
            if (p.has_public) {
                cspan y;
                if (!ffc_detail::parse_key_integer(p.public_bits, y)) fail_format(std::string("wrong public key of ") + ffc_detail::name_of(k));
                info.public_key = ffc_detail::padded(y, v.p.size());
            }
        }
    } else if (sec1_curve(der, curve_oid)) {
        if (curve_oid.empty()) fail_format("ECPrivateKey without the curve");
        const bytes ec = der_oid(oid_ec_public_key);
        if (!with_key_type(ec, curve_oid, fill)) fail_format("ECPrivateKey of an unknown curve");
    } else if (parse_rsa_private(der, rsa) != rsa_parse::malformed) {
        fill(rsa_key_t{});
    } else if (ffc_detail::params_view v; ffc_detail::parse_dsa_traditional(der, v, dsa_y, dsa_x)) {
        // the "DSA PRIVATE KEY" of OpenSSL: { 0, p, q, g, y, x }
        info.algorithm = "dsa";
        info.private_key = ffc_detail::padded(dsa_x, v.q.size());
        info.public_key = ffc_detail::padded(dsa_y, v.p.size());
        info.parameters = ffc_detail::params_der(ffc_detail::kind::dsa, v);
    } else {
        fail_format("neither PKCS#8 nor ECPrivateKey nor RSAPrivateKey nor DSAPrivateKey");
    }
    return info;
}

inline key_info read_public(cspan der)
{
    key_info info;
    cspan n, e;
    if (parse_rsa_public(der, n, e)) { // the RSAPublicKey of PKCS#1
        info.algorithm = rsa_key_t::name;
        info.public_key.assign(der.begin(), der.end());
        return info;
    }
    const spki_parts p = parse_spki(der);
    if (!with_key_type(p.alg.oid, p.alg.params, [&](auto tag) {
        using tag_t = decltype(tag);
        info.algorithm = tag_t::name;
        info.public_key = key_traits<tag_t>::read_public(p.bits);
    })) {
        ffc_detail::kind k;
        if (!ffc_detail::kind_of(p.alg.oid, k)) fail_format("an unknown key type");
        ffc_detail::params_view v;
        cspan y;
        if (!ffc_detail::parse_params_der(k, p.alg.params, v)) fail_format(std::string("wrong parameters of ") + ffc_detail::name_of(k));
        if (!ffc_detail::parse_key_integer(p.bits, y)) fail_format(std::string("wrong public key of ") + ffc_detail::name_of(k));
        info.algorithm = ffc_detail::name_of(k);
        info.public_key = ffc_detail::padded(y, v.p.size());
        info.parameters = ffc_detail::params_der(k, v);
    }
    return info;
}

}

}
