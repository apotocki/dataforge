/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The hybrid key exchanges of TLS 1.3 (RFC 10024): ECDHE and ML-KEM together, as one KEM. The groups
// x25519_mlkem768 (X25519MLKEM768, 0x11EC), secp256r1_mlkem768 (SecP256r1MLKEM768, 0x11EB), secp384r1_mlkem1024
// (SecP384r1MLKEM1024, 0x11ED) and x448_mlkem1024 (X448MLKEM1024 of OpenSSL 3.5, not in the RFC). C++20.
//
//     auto priv = hybrid_kem_generate_private_key(x25519_mlkem768);           // the seeds: 64 + 32 bytes
//     auto pub = hybrid_kem_public_key(x25519_mlkem768, priv);                // the client's key share, 1216 bytes
//     auto [secret, ct] = hybrid_kem_encapsulate(x25519_mlkem768, pub);       // 64 bytes; the server's share, 1120
//     auto secret2 = hybrid_kem_decapsulate(x25519_mlkem768, priv, ct);       // the same 64 bytes
//
// The shares and the secret are the concatenations of the RFC: for X25519MLKEM768 and X448MLKEM1024 the ML-KEM
// part first (ek || X25519 share, ciphertext || X25519 share, ML-KEM secret || X25519 secret), for the NIST curves
// the ECDHE part first (the uncompressed point, the x-coordinate). The private key is the parts in the same order:
// the ML-KEM private key (the seed d || z, 64 bytes, or the expanded dk) and the X25519 / X448 key or the EC scalar.
// The checks of the RFC: the size of each share, the ML-KEM encapsulation key (FIPS 203 7.2), the point on the
// curve, the all-zero X25519 / X448 secret. Wrong sizes and keys throw std::invalid_argument, a zero X25519 /
// X448 secret std::runtime_error. Not constant-time.

#include <span>
#include <string>
#include <vector>

#include "curve25519.hpp"
#include "curve448.hpp"
#include "ecdsa.hpp"
#include "ml_kem.hpp"

namespace dataforge {

namespace hybrid_kem_detail {

using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;

// the classical part: the private key, the share (public key), the secret
struct x25519_part
{
    static constexpr size_t private_size = 32, share_size = 32, secret_size = 32;
    static bytes generate(pubkey_random const& rng) { auto k = x25519_generate_private_key(rng); return bytes(k.begin(), k.end()); }
    static bytes share(cspan priv) { auto p = x25519_public_key(priv); return bytes(p.begin(), p.end()); }
    static bytes secret(cspan priv, cspan peer) { auto s = x25519(priv, peer); return bytes(s.begin(), s.end()); }
};

struct x448_part
{
    static constexpr size_t private_size = 56, share_size = 56, secret_size = 56;
    static bytes generate(pubkey_random const& rng) { auto k = x448_generate_private_key(rng); return bytes(k.begin(), k.end()); }
    static bytes share(cspan priv) { auto p = x448_public_key(priv); return bytes(p.begin(), p.end()); }
    static bytes secret(cspan priv, cspan peer) { auto s = x448(priv, peer); return bytes(s.begin(), s.end()); }
};

// the uncompressed point of TLS (04 || x || y), the x-coordinate as the secret
template <typename CurveT, size_t Size>
struct ec_part
{
    static constexpr size_t private_size = Size, share_size = 2 * Size + 1, secret_size = Size;
    static bytes generate(pubkey_random const& rng) { return ec_generate_private_key(CurveT{}, rng); }
    static bytes share(cspan priv) { return ec_public_key(CurveT{}, priv); }
    static bytes secret(cspan priv, cspan peer)
    {
        if (peer.empty() || peer[0] != 0x04) throw std::invalid_argument(std::string(CurveT::name) + ": wrong public key (an uncompressed point expected)");
        return ecdh(CurveT{}, priv, peer);
    }
};

}

template <typename KemT, typename PartT, bool KemFirst>
struct hybrid_kem_params
{
    using kem_type = KemT;
    using part_type = PartT;
    static constexpr bool kem_first = KemFirst;
    static constexpr size_t public_key_size = KemT::public_key_size + PartT::share_size;
    static constexpr size_t ciphertext_size = KemT::ciphertext_size + PartT::share_size;
    static constexpr size_t shared_secret_size = 32 + PartT::secret_size;
    static constexpr size_t private_key_size = 64 + PartT::private_size; // with the ML-KEM seed
};

struct x25519_mlkem768_t : hybrid_kem_params<ml_kem_768_t, hybrid_kem_detail::x25519_part, true>
{
    static constexpr const char* name = "x25519mlkem768";
    static constexpr unsigned tls_group = 0x11EC;
};
struct secp256r1_mlkem768_t : hybrid_kem_params<ml_kem_768_t, hybrid_kem_detail::ec_part<ec_p256_t, 32>, false>
{
    static constexpr const char* name = "secp256r1mlkem768";
    static constexpr unsigned tls_group = 0x11EB;
};
struct secp384r1_mlkem1024_t : hybrid_kem_params<ml_kem_1024_t, hybrid_kem_detail::ec_part<ec_p384_t, 48>, false>
{
    static constexpr const char* name = "secp384r1mlkem1024";
    static constexpr unsigned tls_group = 0x11ED;
};
struct x448_mlkem1024_t : hybrid_kem_params<ml_kem_1024_t, hybrid_kem_detail::x448_part, true>
{
    static constexpr const char* name = "x448mlkem1024";
    static constexpr unsigned tls_group = 0; // OpenSSL's, no codepoint of the RFC
};

inline constexpr x25519_mlkem768_t x25519_mlkem768{};
inline constexpr secp256r1_mlkem768_t secp256r1_mlkem768{};
inline constexpr secp384r1_mlkem1024_t secp384r1_mlkem1024{};
inline constexpr x448_mlkem1024_t x448_mlkem1024{};

struct hybrid_kem_encapsulation
{
    std::vector<unsigned char> shared_secret;
    std::vector<unsigned char> ciphertext; // the server's key share
};

namespace hybrid_kem_detail {

template <typename TagT>
[[noreturn]] void fail(std::string const& what) { throw std::invalid_argument(std::string(TagT::name) + ": " + what); }

// the ML-KEM and the classical parts of a concatenation (in the order of the group)
template <typename TagT>
std::pair<cspan, cspan> split(cspan v, size_t classical_size)
{
    const size_t kem_size = v.size() - classical_size;
    if constexpr (TagT::kem_first) return { v.first(kem_size), v.subspan(kem_size) };
    else return { v.subspan(classical_size), v.first(classical_size) };
}

template <typename TagT>
bytes join(cspan kem, cspan classical)
{
    bytes o;
    o.reserve(kem.size() + classical.size());
    if constexpr (TagT::kem_first) { o.assign(kem.begin(), kem.end()); o.insert(o.end(), classical.begin(), classical.end()); }
    else { o.assign(classical.begin(), classical.end()); o.insert(o.end(), kem.begin(), kem.end()); }
    return o;
}

// the parts of a private key: the ML-KEM seed (64 bytes) or expanded key, and the classical key
template <typename TagT>
std::pair<cspan, cspan> private_parts(cspan priv)
{
    using kem = typename TagT::kem_type;
    using part = typename TagT::part_type;
    if (priv.size() != 64 + part::private_size && priv.size() != kem::expanded_private_key_size + part::private_size) {
        fail<TagT>("wrong private key size, " + std::to_string(64 + part::private_size) + " (with the ML-KEM seed) or " +
            std::to_string(kem::expanded_private_key_size + part::private_size) + " bytes expected");
    }
    return split<TagT>(priv, part::private_size);
}

inline void wipe(bytes& b) { std::fill(b.begin(), b.end(), static_cast<unsigned char>(0)); }

}

template <typename TagT>
std::vector<unsigned char> hybrid_kem_generate_private_key(TagT const&, pubkey_random const& rng = {})
{
    auto kem = ml_kem_generate_private_key(typename TagT::kem_type{}, rng);
    auto classical = TagT::part_type::generate(rng);
    auto k = hybrid_kem_detail::join<TagT>(kem, classical);
    hybrid_kem_detail::wipe(kem);
    hybrid_kem_detail::wipe(classical);
    return k;
}

// the client's key share
template <typename TagT, SpanConvertible KT>
std::vector<unsigned char> hybrid_kem_public_key(TagT const&, KT&& priv)
{
    const auto [kem, classical] = hybrid_kem_detail::private_parts<TagT>(cipher_detail::as_byte_span(std::forward<KT>(priv)));
    return hybrid_kem_detail::join<TagT>(ml_kem_public_key(typename TagT::kem_type{}, kem), TagT::part_type::share(classical));
}

// the server's side: an ephemeral classical key and an ML-KEM encapsulation to the client's share
template <typename TagT, SpanConvertible PT>
hybrid_kem_encapsulation hybrid_kem_encapsulate(TagT const&, PT&& pub, pubkey_random const& rng = {})
{
    using part = typename TagT::part_type;
    const auto p = cipher_detail::as_byte_span(std::forward<PT>(pub));
    if (p.size() != TagT::public_key_size) hybrid_kem_detail::fail<TagT>("wrong public key size, " + std::to_string(TagT::public_key_size) + " bytes expected");
    const auto [ek, peer] = hybrid_kem_detail::split<TagT>(p, part::share_size);
    auto eph = part::generate(rng);
    auto classical_secret = part::secret(eph, peer);
    auto r = ml_kem_encapsulate(typename TagT::kem_type{}, ek, rng);
    hybrid_kem_encapsulation o;
    o.ciphertext = hybrid_kem_detail::join<TagT>(r.ciphertext, part::share(eph));
    o.shared_secret = hybrid_kem_detail::join<TagT>(r.shared_secret, classical_secret);
    hybrid_kem_detail::wipe(eph);
    hybrid_kem_detail::wipe(classical_secret);
    hybrid_kem_detail::wipe(r.shared_secret);
    return o;
}

// the client's side: the shared secret of the server's share
template <typename TagT, SpanConvertible KT, SpanConvertible CT>
std::vector<unsigned char> hybrid_kem_decapsulate(TagT const&, KT&& priv, CT&& ciphertext)
{
    using part = typename TagT::part_type;
    const auto [kem, classical] = hybrid_kem_detail::private_parts<TagT>(cipher_detail::as_byte_span(std::forward<KT>(priv)));
    const auto c = cipher_detail::as_byte_span(std::forward<CT>(ciphertext));
    if (c.size() != TagT::ciphertext_size) hybrid_kem_detail::fail<TagT>("wrong ciphertext size, " + std::to_string(TagT::ciphertext_size) + " bytes expected");
    const auto [ct, peer] = hybrid_kem_detail::split<TagT>(c, part::share_size);
    auto classical_secret = part::secret(classical, peer);
    auto kem_secret = ml_kem_decapsulate(typename TagT::kem_type{}, kem, ct);
    auto s = hybrid_kem_detail::join<TagT>(kem_secret, classical_secret);
    hybrid_kem_detail::wipe(classical_secret);
    hybrid_kem_detail::wipe(kem_secret);
    return s;
}

}
