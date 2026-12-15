/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// RSA (RFC 8017, FIPS 186-5): signatures with PKCS#1 v1.5 and PSS, encryption with OAEP and PKCS#1 v1.5, key
// generation. Needs C++23 and numetron (https://github.com/apotocki/numetron), whose integers it computes with;
// the rest of the library is C++20 and does not need them. The keys are the DER of PKCS#1: the private key an
// RSAPrivateKey, the public key an RSAPublicKey (keys.hpp puts them into PKCS#8 and SubjectPublicKeyInfo).
//
//     auto priv = rsa_generate_private_key(3072);              // RSAPrivateKey (e = 65537)
//     auto pub = rsa_public_key(priv);                         // RSAPublicKey
//     int8 | rsa_sign(priv, sha256)                            // PKCS#1 v1.5, the size of n
//     int8 | rsa_sign(priv, sha256, { rsa_signature_scheme::pss }) // PSS, MGF1 with the same hash
//     int8 | rsa_verify(pub, signature, sha256)                // nothing; throws if wrong
//     auto c = rsa_encrypt(pub, msg, rsa_oaep(sha256));        // OAEP; rsa_oaep(sha256, sha1, label): MGF1-SHA1
//     auto m = rsa_decrypt(priv, c, rsa_oaep(sha256));         // also rsa_pkcs1_v15_encryption
//     auto [ss, ct] = rsa_kem_encapsulate(pub, sha256, 16);    // RSA-KEM (ISO 18033-2, RFC 9690), KDF3 by default
//     auto ss2 = rsa_kem_decapsulate(priv, ct, sha256, 16);
//
// Also rsa_sign_message, rsa_verify_message (-> bool), rsa_sign_digest, rsa_verify_digest (a digest computed
// elsewhere), rsa_private_key_components and rsa_private_key_from_components (the integers; p and q are found
// from n, e, d if not given), rsa_public_key_components, rsa_public_key_from_components. The quarks hash the
// message as a stream. PSS: the salt is as long as the digest unless rsa_signature_options says otherwise;
// verification takes any salt length unless it is given. PKCS#1 v1.5 signatures take MD5, SHA-1, SHA-2 and
// SHA-3 (they need the OID of the hash); PSS any hash. The private key operation uses the CRT and checks its
// result with the public key. The generated keys: two random probable primes of half the size, the two top
// bits set (n has exactly the bits asked), |p - q| > 2^(bits/2 - 100), d = e^-1 mod lcm(p - 1, q - 1); the
// smallest key is 512 bits (2048 and more for real use). Wrong keys throw std::invalid_argument; a failed
// decryption throws std::runtime_error("rsa: decryption error") whatever went wrong. Progress (detail/progress.hpp): the
// private key operations (rsa_signature_options::progress, the last parameter of rsa_decrypt and rsa_kem_decapsulate)
// report three steps, the two exponentiations of the CRT and the check; false cancels (operation_cancelled).
//
// Not constant-time, and the PKCS#1 v1.5 decryption is open to Bleichenbacher's attack when its errors can be
// observed: the arithmetic is written for correctness, not hardened against timing or other side channels, and
// the big integers of the keys are not wiped from memory.

#if (defined(_MSVC_LANG) ? _MSVC_LANG : __cplusplus) <= 202002L
#   error "dataforge/pubkey/rsa.hpp needs C++23 (it computes with numetron)"
#endif

#include <string_view>
#include <vector>

#include "../detail/pubkey/rsa.hpp"
#include "../detail/hashes/kdf.hpp" // x9_kdf (RSA-KEM)

namespace dataforge {

// an RSAPrivateKey of a new key: n of `bits` bits, e (odd, at least 3; 65537 by default). progress
// (detail/progress.hpp): a step per prime candidate and per Miller-Rabin round, the total unknown;
// false cancels (operation_cancelled)
inline std::vector<unsigned char> rsa_generate_private_key(size_t bits = 3072, pubkey_random const& rng = {}, unsigned long e = 65537,
    progress_callback const& progress = {})
{
    return rsa_detail::generate(bits, e, rng, progress);
}

// the RSAPublicKey of an RSAPrivateKey
template <SpanConvertible KT>
std::vector<unsigned char> rsa_public_key(KT&& priv)
{
    return keys_detail::key_traits<rsa_key_t>::public_of(cipher_detail::as_byte_span(std::forward<KT>(priv)));
}

// the size of n in bits, of an RSAPrivateKey or an RSAPublicKey
template <SpanConvertible KT>
size_t rsa_key_bits(KT&& key)
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(key));
    std::span<const unsigned char> n, e;
    keys_detail::rsa_private_view v;
    if (keys_detail::parse_rsa_public(k, n, e)) return numetron::bit_width(rsa_detail::to_int(n));
    if (keys_detail::parse_rsa_private(k, v) == keys_detail::rsa_parse::ok) return numetron::bit_width(rsa_detail::to_int(v.n));
    rsa_detail::fail("neither RSAPrivateKey nor RSAPublicKey");
}

// the integers of an RSAPrivateKey (checked against each other)
template <SpanConvertible KT>
rsa_key_components rsa_private_key_components(KT&& priv)
{
    const rsa_detail::private_key k = rsa_detail::load_private(cipher_detail::as_byte_span(std::forward<KT>(priv)));
    rsa_key_components c;
    c.n = rsa_detail::to_bytes(k.n); c.e = rsa_detail::to_bytes(k.e); c.d = rsa_detail::to_bytes(k.d);
    c.p = rsa_detail::to_bytes(k.p); c.q = rsa_detail::to_bytes(k.q);
    c.dp = rsa_detail::to_bytes(k.dp); c.dq = rsa_detail::to_bytes(k.dq); c.qinv = rsa_detail::to_bytes(k.qinv);
    return c;
}

// an RSAPrivateKey of n, e, d and, if given, p and q (otherwise found from n, e, d); dp, dq, qinv are computed
// (given ones are ignored), p > q
inline std::vector<unsigned char> rsa_private_key_from_components(rsa_key_components const& c, pubkey_random const& rng = {})
{
    using rsa_detail::to_int;
    if (c.n.empty() || c.e.empty() || c.d.empty()) rsa_detail::fail("n, e and d are needed");
    rsa_detail::private_key k;
    k.n = to_int(c.n); k.e = to_int(c.e); k.d = to_int(c.d);
    rsa_detail::set_size(k);
    if (c.p.empty() != c.q.empty()) rsa_detail::fail("p and q go together");
    if (c.p.empty()) {
        rsa_detail::random_generator g{ rng };
        rsa_detail::factor(k, g);
    } else {
        k.p = to_int(c.p); k.q = to_int(c.q);
    }
    rsa_detail::complete(k);
    auto der = rsa_detail::private_der(k);
    rsa_detail::load_private(der); // the values checked against each other
    return der;
}

// n and e of an RSAPublicKey
template <SpanConvertible PT>
rsa_key_components rsa_public_key_components(PT&& pub)
{
    const rsa_detail::public_key k = rsa_detail::load_public(cipher_detail::as_byte_span(std::forward<PT>(pub)));
    rsa_key_components c;
    c.n = rsa_detail::to_bytes(k.n);
    c.e = rsa_detail::to_bytes(k.e);
    return c;
}

template <SpanConvertible NT, SpanConvertible ET>
std::vector<unsigned char> rsa_public_key_from_components(NT&& n, ET&& e)
{
    const rsa_detail::bigint ni = rsa_detail::to_int(cipher_detail::as_byte_span(std::forward<NT>(n)));
    const rsa_detail::bigint ei = rsa_detail::to_int(cipher_detail::as_byte_span(std::forward<ET>(e)));
    auto der = keys_detail::rsa_public_der(rsa_detail::to_bytes(ni), rsa_detail::to_bytes(ei));
    rsa_detail::load_public(der);
    return der;
}

// signatures

template <SpanConvertible KT, typename HashT>
auto rsa_sign(KT&& priv, HashT const& hash, rsa_signature_options const& options = {}, pubkey_random rng = {})
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return rsa_sign_qrk<hash_qrk_t>{ {}, as_start(hash), cipher_detail::as_byte_span(std::forward<KT>(priv)), options, std::move(rng) } / int8;
}

template <SpanConvertible PT, SpanConvertible ST, typename HashT>
auto rsa_verify(PT&& pub, ST&& signature, HashT const& hash, rsa_signature_options const& options = {})
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return rsa_verify_qrk<hash_qrk_t>{ {}, as_start(hash), cipher_detail::as_byte_span(std::forward<PT>(pub)),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), options } / int8;
}

// the signature of a digest computed elsewhere with the hash
template <SpanConvertible KT, SpanConvertible DT, typename HashT>
std::vector<unsigned char> rsa_sign_digest(KT&& priv, DT&& digest, HashT const& hash, rsa_signature_options const& options = {},
    pubkey_random const& rng = {})
{
    const auto k = rsa_detail::load_private(cipher_detail::as_byte_span(std::forward<KT>(priv)));
    return rsa_detail::sign_digest(k, as_start(hash), cipher_detail::as_byte_span(std::forward<DT>(digest)), options, rng);
}

template <SpanConvertible PT, SpanConvertible DT, SpanConvertible ST, typename HashT>
bool rsa_verify_digest(PT&& pub, DT&& digest, ST&& signature, HashT const& hash, rsa_signature_options const& options = {})
{
    const auto k = rsa_detail::load_public(cipher_detail::as_byte_span(std::forward<PT>(pub)));
    return rsa_detail::verify_digest(k, as_start(hash), cipher_detail::as_byte_span(std::forward<DT>(digest)),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), options);
}

template <SpanConvertible KT, SpanConvertible MT, typename HashT>
std::vector<unsigned char> rsa_sign_message(KT&& priv, MT&& msg, HashT const& hash, rsa_signature_options const& options = {},
    pubkey_random const& rng = {})
{
    rsa_detail::hasher<cvt_start_quark_t<HashT>> h{ as_start(hash) };
    return rsa_sign_digest(std::forward<KT>(priv), h.of(cipher_detail::as_byte_span(std::forward<MT>(msg))), hash, options, rng);
}

template <SpanConvertible PT, SpanConvertible MT, SpanConvertible ST, typename HashT>
bool rsa_verify_message(PT&& pub, MT&& msg, ST&& signature, HashT const& hash, rsa_signature_options const& options = {})
{
    rsa_detail::hasher<cvt_start_quark_t<HashT>> h{ as_start(hash) };
    return rsa_verify_digest(std::forward<PT>(pub), h.of(cipher_detail::as_byte_span(std::forward<MT>(msg))),
        std::forward<ST>(signature), hash, options);
}

// encryption

template <typename HashQrkT, typename MgfQrkT>
struct rsa_oaep_padding
{
    HashQrkT hash;
    MgfQrkT mgf_hash;
    std::vector<unsigned char> label;
};

// OAEP with the hash, MGF1 with the same hash (or mgf_hash), and the label (empty by default)
template <typename HashT>
auto rsa_oaep(HashT const& hash, std::span<const unsigned char> label = {})
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return rsa_oaep_padding<hash_qrk_t, hash_qrk_t>{ as_start(hash), as_start(hash), { label.begin(), label.end() } };
}

template <typename HashT, typename MgfT>
requires (!SpanConvertible<MgfT>)
auto rsa_oaep(HashT const& hash, MgfT const& mgf_hash, std::span<const unsigned char> label = {})
{
    return rsa_oaep_padding<cvt_start_quark_t<HashT>, cvt_start_quark_t<MgfT>>{ as_start(hash), as_start(mgf_hash), { label.begin(), label.end() } };
}

struct rsa_pkcs1_v15_encryption_t {};
inline constexpr rsa_pkcs1_v15_encryption_t rsa_pkcs1_v15_encryption{};

template <SpanConvertible PT, SpanConvertible MT, typename HashQrkT, typename MgfQrkT>
std::vector<unsigned char> rsa_encrypt(PT&& pub, MT&& msg, rsa_oaep_padding<HashQrkT, MgfQrkT> const& padding, pubkey_random const& rng = {})
{
    const auto k = rsa_detail::load_public(cipher_detail::as_byte_span(std::forward<PT>(pub)));
    return rsa_detail::oaep_encrypt(k, padding.hash, padding.mgf_hash, padding.label, cipher_detail::as_byte_span(std::forward<MT>(msg)), rng);
}

template <SpanConvertible KT, SpanConvertible CT, typename HashQrkT, typename MgfQrkT>
std::vector<unsigned char> rsa_decrypt(KT&& priv, CT&& ciphertext, rsa_oaep_padding<HashQrkT, MgfQrkT> const& padding,
    progress_callback const& progress = {})
{
    const auto k = rsa_detail::load_private(cipher_detail::as_byte_span(std::forward<KT>(priv)));
    return rsa_detail::oaep_decrypt(k, padding.hash, padding.mgf_hash, padding.label, cipher_detail::as_byte_span(std::forward<CT>(ciphertext)),
        progress);
}

template <SpanConvertible PT, SpanConvertible MT>
std::vector<unsigned char> rsa_encrypt(PT&& pub, MT&& msg, rsa_pkcs1_v15_encryption_t, pubkey_random const& rng = {})
{
    const auto k = rsa_detail::load_public(cipher_detail::as_byte_span(std::forward<PT>(pub)));
    return rsa_detail::pkcs1_v15_encrypt(k, cipher_detail::as_byte_span(std::forward<MT>(msg)), rng);
}

template <SpanConvertible KT, SpanConvertible CT>
std::vector<unsigned char> rsa_decrypt(KT&& priv, CT&& ciphertext, rsa_pkcs1_v15_encryption_t, progress_callback const& progress = {})
{
    const auto k = rsa_detail::load_private(cipher_detail::as_byte_span(std::forward<KT>(priv)));
    return rsa_detail::pkcs1_v15_decrypt(k, cipher_detail::as_byte_span(std::forward<CT>(ciphertext)), progress);
}


// RSA-KEM (ISO/IEC 18033-2, ANSI X9.44, RFC 9690): z random in [0, n), ciphertext = z^e mod n (the size of n),
// the shared secret KDF(Z, size) with Z = z of the size of n; KDF3 (RFC 9690) or KDF2 (RFC 5990) over the hash

enum class rsa_kem_kdf { kdf2, kdf3 };

struct rsa_kem_encapsulation
{
    std::vector<unsigned char> shared_secret;
    std::vector<unsigned char> ciphertext;
};

namespace rsa_detail {

template <typename HashT>
bytes kem_kdf(HashT const& hash, cspan z, size_t size, rsa_kem_kdf kdf)
{
    return kdf_detail::x9_kdf(as_start(hash), z, {}, size, kdf == rsa_kem_kdf::kdf3);
}

}

template <SpanConvertible PT, typename HashT>
rsa_kem_encapsulation rsa_kem_encapsulate(PT&& pub, HashT const& hash, size_t size, rsa_kem_kdf kdf = rsa_kem_kdf::kdf3, pubkey_random const& rng = {})
{
    const auto k = rsa_detail::load_public(cipher_detail::as_byte_span(std::forward<PT>(pub)));
    bigint_detail::random_generator g{ rng };
    const bigint_detail::bigint z = numetron::random_below(k.n, g);
    auto zb = bigint_detail::to_bytes(z, k.k);
    rsa_kem_encapsulation r;
    r.ciphertext = bigint_detail::to_bytes(rsa_detail::encrypt_primitive(k, z), k.k);
    r.shared_secret = rsa_detail::kem_kdf(hash, zb, size, kdf);
    rsa_detail::wipe(zb.data(), zb.size());
    return r;
}

// the ciphertext must be of the size of n and below n ("rsa: decryption error" otherwise)
template <SpanConvertible KT, SpanConvertible CT, typename HashT>
std::vector<unsigned char> rsa_kem_decapsulate(KT&& priv, CT&& ciphertext, HashT const& hash, size_t size, rsa_kem_kdf kdf = rsa_kem_kdf::kdf3,
    progress_callback const& progress = {})
{
    const auto k = rsa_detail::load_private(cipher_detail::as_byte_span(std::forward<KT>(priv)));
    const auto c = cipher_detail::as_byte_span(std::forward<CT>(ciphertext));
    if (c.size() != k.k) rsa_detail::decryption_error();
    const bigint_detail::bigint ci = bigint_detail::to_int(c);
    if (ci >= k.n) rsa_detail::decryption_error();
    auto zb = bigint_detail::to_bytes(rsa_detail::decrypt_primitive(k, ci, progress), k.k);
    auto ss = rsa_detail::kem_kdf(hash, zb, size, kdf);
    rsa_detail::wipe(zb.data(), zb.size());
    return ss;
}

}
