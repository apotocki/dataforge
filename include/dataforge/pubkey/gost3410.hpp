/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// GOST R 34.10-2012 (RFC 7091): the signature with GOST R 34.11-2012 (Streebog-256 for the 256-bit
// curves, Streebog-512 for the 512-bit ones), and the key agreement VKO_GOSTR3410_2012 (RFC 7836). The
// curves (RFC 7836, RFC 4357; the TC26 names):
//     gost_256_a (id-tc26-gost-3410-12-256-paramSetA, twisted Edwards, cofactor 4),
//     gost_256_b, gost_256_c, gost_256_d (paramSetB, C, D = CryptoPro A, B, C of GOST R 34.10-2001),
//     gost_512_a, gost_512_b, gost_512_c (paramSetC: twisted Edwards, cofactor 4),
//     gost_256_test, gost_512_test (the examples of the standard; for tests only).
//
//     auto priv = gost_generate_private_key(gost_256_a);      // 32 bytes, little-endian
//     auto pub = gost_public_key(gost_256_a, priv);           // LE(x) || LE(y), 64 bytes (RFC 9215)
//     int8 | gost_sign(gost_256_a, priv)                      // BE(s) || BE(r), 64 bytes (RFC 9215)
//     int8 | gost_verify(gost_256_a, pub, signature)          // nothing; throws if wrong
//     auto kek = gost_vko(gost_512_a, priv, peer_pub, ukm);   // 32 bytes (VKO_GOSTR3410_2012_256)
//     auto keys = gost_keg(gost_256_a, priv, peer_pub, ukm32); // 64 bytes (KEG, R 1323565.1.020-2018)
//
// The byte orders are those of RFC 9215 and the GOST libraries (OpenSSL gost-engine, CryptoPro):
// the private key little-endian, the public key LE(x) || LE(y) (04 || BE(x) || BE(y) is read too), the
// digest read as a little-endian number, the signature BE(s) || BE(r) (gost_signature_format::r_s gives
// BE(r) || BE(s)). k is random (the standard has no deterministic k). Also gost_sign_message,
// gost_verify_message (-> bool), gost_sign_digest, gost_verify_digest. Wrong keys throw
// std::invalid_argument. Not constant-time: the arithmetic is written for correctness, not hardened
// against timing or other side channels.

#include "../detail/pubkey/gost3410.hpp"
#include "../hashes/gost_kdf.hpp" // KDF_TREE (KEG)

namespace dataforge {

// a random private key in [1, q - 1], little-endian
template <typename TagT>
std::vector<unsigned char> gost_generate_private_key(TagT const&, pubkey_random const& rng = {})
{
    auto const& c = TagT::curve();
    std::vector<unsigned char> k(c.scalar_size());
    ecdsa_detail::random_scalar(c, rng).to_le(k.data(), k.size());
    return k;
}

// LE(x) || LE(y) of d P
template <typename TagT, SpanConvertible KT>
std::vector<unsigned char> gost_public_key(TagT const&, KT&& priv)
{
    auto const& c = TagT::curve();
    const auto d = gost_detail::private_scalar<TagT>(c, cipher_detail::as_byte_span(std::forward<KT>(priv)));
    return gost_detail::encode_public(c, c.to_affine(c.mul_base(d)));
}

template <typename TagT, SpanConvertible KT>
auto gost_sign(TagT const&, KT&& priv, gost_signature_format format = gost_signature_format::s_r, pubkey_random rng = {})
{
    return gost_sign_qrk<TagT>{ {}, cipher_detail::as_byte_span(std::forward<KT>(priv)), format, std::move(rng) } / int8;
}

template <typename TagT, SpanConvertible PT, SpanConvertible ST>
auto gost_verify(TagT const&, PT&& pub, ST&& signature, gost_signature_format format = gost_signature_format::s_r)
{
    return gost_verify_qrk<TagT>{ {}, cipher_detail::as_byte_span(std::forward<PT>(pub)),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), format } / int8;
}

// the signature of a digest computed elsewhere (its little-endian value is e)
template <typename TagT, SpanConvertible KT, SpanConvertible DT>
std::vector<unsigned char> gost_sign_digest(TagT const&, KT&& priv, DT&& digest, gost_signature_format format = gost_signature_format::s_r,
    pubkey_random const& rng = {})
{
    auto const& c = TagT::curve();
    const auto d = gost_detail::private_scalar<TagT>(c, cipher_detail::as_byte_span(std::forward<KT>(priv)));
    return gost_detail::encode_signature(c, gost_detail::sign_digest(c, d, cipher_detail::as_byte_span(std::forward<DT>(digest)), rng), format);
}

template <typename TagT, SpanConvertible PT, SpanConvertible DT, SpanConvertible ST>
bool gost_verify_digest(TagT const&, PT&& pub, DT&& digest, ST&& signature, gost_signature_format format = gost_signature_format::s_r)
{
    auto const& c = TagT::curve();
    const auto q = gost_detail::public_point<TagT>(c, cipher_detail::as_byte_span(std::forward<PT>(pub)));
    gost_detail::signature<std::remove_cvref_t<decltype(c)>> sig;
    if (!gost_detail::decode_signature(c, cipher_detail::as_byte_span(std::forward<ST>(signature)), format, sig)) return false;
    return gost_detail::verify_digest(c, q, cipher_detail::as_byte_span(std::forward<DT>(digest)), sig);
}

template <typename TagT, SpanConvertible KT, SpanConvertible MT>
std::vector<unsigned char> gost_sign_message(TagT const& tag, KT&& priv, MT&& msg, gost_signature_format format = gost_signature_format::s_r,
    pubkey_random const& rng = {})
{
    ecdsa_detail::hasher<gost_detail::hash_qrk_t<TagT>> h{ gost_detail::hash_of<TagT>() };
    const auto m = cipher_detail::as_byte_span(std::forward<MT>(msg));
    h.input(m.data(), m.size());
    return gost_sign_digest(tag, std::forward<KT>(priv), h.digest(), format, rng);
}

template <typename TagT, SpanConvertible PT, SpanConvertible MT, SpanConvertible ST>
bool gost_verify_message(TagT const& tag, PT&& pub, MT&& msg, ST&& signature, gost_signature_format format = gost_signature_format::s_r)
{
    ecdsa_detail::hasher<gost_detail::hash_qrk_t<TagT>> h{ gost_detail::hash_of<TagT>() };
    const auto m = cipher_detail::as_byte_span(std::forward<MT>(msg));
    h.input(m.data(), m.size());
    return gost_verify_digest(tag, std::forward<PT>(pub), h.digest(), std::forward<ST>(signature), format);
}

// VKO_GOSTR3410_2012_256 / _512 (RFC 7836 4.3): Streebog of the shared point; the UKM is a
// little-endian number (empty: 1)
template <typename TagT, SpanConvertible KT, SpanConvertible PT, SpanConvertible UT>
std::vector<unsigned char> gost_vko(TagT const&, KT&& priv, PT&& peer_public, UT&& ukm, size_t out_bits = 256)
{
    return gost_detail::vko<TagT>(TagT::curve(), cipher_detail::as_byte_span(std::forward<KT>(priv)),
        cipher_detail::as_byte_span(std::forward<PT>(peer_public)), cipher_detail::as_byte_span(std::forward<UT>(ukm)), out_bits);
}


// KEG (R 1323565.1.020-2018 6.4.5.1; RFC 9189, RFC 9337), 64 bytes from a 32-byte UKM source: UKM = its first 16
// bytes read big-endian (all zero: the bytes 00 .. 00 01 read little-endian, as gost-engine); the 512-bit curves:
// VKO_GOSTR3410_2012_512; the 256-bit ones: KDF_TREE_GOSTR3411_2012_256(VKO_GOSTR3410_2012_256, "kdf tree", the
// bytes 16 to 23 of the source, 64 bytes)
template <typename TagT, SpanConvertible KT, SpanConvertible PT, SpanConvertible UT>
std::vector<unsigned char> gost_keg(TagT const& tag, KT&& priv, PT&& peer_public, UT&& ukm_source)
{
    static_assert(!gost_detail::is_2001<TagT>, "gost_keg: a curve of GOST R 34.10-2012 is expected");
    const auto u = cipher_detail::as_byte_span(std::forward<UT>(ukm_source));
    if (u.size() != 32) gost_detail::fail<TagT>("the UKM of KEG must be 32 bytes");
    std::vector<unsigned char> ukm(16, 0);
    if (std::all_of(u.begin(), u.begin() + 16, [](unsigned char c) { return c == 0; })) ukm[15] = 1;
    else std::reverse_copy(u.begin(), u.begin() + 16, ukm.begin());
    if constexpr (TagT::bits > 256) {
        return gost_vko(tag, std::forward<KT>(priv), std::forward<PT>(peer_public), ukm, 512);
    } else {
        auto k = gost_vko(tag, std::forward<KT>(priv), std::forward<PT>(peer_public), ukm, 256);
        static constexpr unsigned char label[] = { 'k', 'd', 'f', ' ', 't', 'r', 'e', 'e' };
        auto out = kdf_tree_gostr3411_2012_256(k, std::span<const unsigned char>{ label, 8 }, u.subspan(16, 8), 64, 1);
        std::fill(k.begin(), k.end(), static_cast<unsigned char>(0));
        return out;
    }
}

}
