/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The composite algorithms of LAMPS: the types of the composite ML-DSA signatures (RFC 10073) and of the composite
// ML-KEM (draft-ietf-lamps-pq-composite-kem-24), with what each one is made of: the ML-DSA or ML-KEM set, the
// traditional part, the pre-hash, the label, the OID (1.3.6.1.5.5.7.6.N). Only the description; the key formats
// are in keys.hpp, the operations in pubkey/composite.hpp.

#include <cstddef>
#include <string_view>

#include "ecdsa.hpp"
#include "ml_dsa.hpp"
#include "ml_kem.hpp"

namespace dataforge {

namespace composite_detail {

// the hashes: the pre-hash PH of a composite signature and the hash of an RSA or ECDSA part
enum class hash_id { sha256, sha384, sha512, shake256 }; // SHAKE256 to 64 bytes

// the traditional parts
enum class part_kind { rsa_pss, rsa_pkcs15, rsa_oaep, ecdsa, ecdh, ed25519, ed448, x25519, x448 };

// RSASSA-PSS (MGF1 with the same hash, the salt as long as the digest), RSASSA-PKCS1-v1_5, RSAES-OAEP (SHA-256,
// MGF1-SHA-256, the empty label; a secret of 32 bytes) with an n of Bits bits; the keys are the RSAPrivateKey and
// RSAPublicKey of PKCS#1
template <part_kind K, size_t Bits, hash_id H = hash_id::sha256>
struct rsa_part
{
    static constexpr part_kind kind = K;
    static constexpr size_t bits = Bits;
    static constexpr hash_id hash = H;
    static constexpr size_t salt = H == hash_id::sha256 ? 32 : H == hash_id::sha384 ? 48 : 64;
};

// ECDSA (the signature as Ecdsa-Sig-Value in DER) and ECDH (the ciphertext an ephemeral public key, the secret
// the x-coordinate): the private key an ECPrivateKey with the curve and without the public key, the public key
// the uncompressed point
template <part_kind K, typename CurveT, hash_id H = hash_id::sha256>
struct ec_part
{
    static constexpr part_kind kind = K;
    using curve_type = CurveT;
    static constexpr hash_id hash = H;
};

// Ed25519, Ed448 (pure, without a context), X25519, X448: the raw keys
template <part_kind K>
struct raw_part
{
    static constexpr part_kind kind = K;
    static constexpr size_t private_size = K == part_kind::ed25519 || K == part_kind::x25519 ? 32 : K == part_kind::ed448 ? 57 : 56;
    static constexpr size_t public_size = K == part_kind::ed448 ? 57 : private_size;
};

template <typename MlT, typename PartT, hash_id PH, unsigned Arc>
struct sig_params
{
    using ml_type = MlT;
    using part_type = PartT;
    static constexpr bool is_kem = false;
    static constexpr hash_id prehash = PH;
    static constexpr unsigned oid_arc = Arc;
    static constexpr size_t ml_private_size = MlT::seed_size;     // the seed xi
    static constexpr size_t ml_public_size = MlT::public_key_size;
    static constexpr size_t ml_output_size = MlT::signature_size;
};

template <typename MlT, typename PartT, unsigned Arc>
struct kem_params
{
    using ml_type = MlT;
    using part_type = PartT;
    static constexpr bool is_kem = true;
    static constexpr unsigned oid_arc = Arc;
    static constexpr size_t ml_private_size = MlT::seed_size;     // d || z
    static constexpr size_t ml_public_size = MlT::public_key_size;
    static constexpr size_t ml_output_size = MlT::ciphertext_size;
};

template <size_t Bits, hash_id H> using rsa_pss_part = rsa_part<part_kind::rsa_pss, Bits, H>;
template <size_t Bits, hash_id H> using rsa_pkcs15_part = rsa_part<part_kind::rsa_pkcs15, Bits, H>;
template <size_t Bits> using rsa_oaep_part = rsa_part<part_kind::rsa_oaep, Bits>;
template <typename CurveT, hash_id H> using ecdsa_part = ec_part<part_kind::ecdsa, CurveT, H>;
template <typename CurveT> using ecdh_part = ec_part<part_kind::ecdh, CurveT>;
using ed25519_part = raw_part<part_kind::ed25519>;
using ed448_part = raw_part<part_kind::ed448>;
using x25519_part = raw_part<part_kind::x25519>;
using x448_part = raw_part<part_kind::x448>;

}

#define DATAFORGE_COMPOSITE(TYPE, NAME, LABEL, ...) \
    struct TYPE##_t : __VA_ARGS__ \
    { \
        static constexpr const char* name = NAME; \
        static constexpr std::string_view label = LABEL; \
    }; \
    inline constexpr TYPE##_t TYPE{};

namespace composite_detail { using h = hash_id; }

// the composite ML-DSA signatures (RFC 10073): the ML-DSA set, the traditional part, PH, the last arc of the OID
DATAFORGE_COMPOSITE(mldsa44_rsa2048_pss_sha256, "mldsa44-rsa2048-pss-sha256", "COMPSIG-MLDSA44-RSA2048-PSS-SHA256",
    composite_detail::sig_params<ml_dsa_44_t, composite_detail::rsa_pss_part<2048, composite_detail::h::sha256>, composite_detail::h::sha256, 37>)
DATAFORGE_COMPOSITE(mldsa44_rsa2048_pkcs15_sha256, "mldsa44-rsa2048-pkcs15-sha256", "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256",
    composite_detail::sig_params<ml_dsa_44_t, composite_detail::rsa_pkcs15_part<2048, composite_detail::h::sha256>, composite_detail::h::sha256, 38>)
DATAFORGE_COMPOSITE(mldsa44_ed25519_sha512, "mldsa44-ed25519-sha512", "COMPSIG-MLDSA44-Ed25519-SHA512",
    composite_detail::sig_params<ml_dsa_44_t, composite_detail::ed25519_part, composite_detail::h::sha512, 39>)
DATAFORGE_COMPOSITE(mldsa44_ecdsa_p256_sha256, "mldsa44-ecdsa-p256-sha256", "COMPSIG-MLDSA44-ECDSA-P256-SHA256",
    composite_detail::sig_params<ml_dsa_44_t, composite_detail::ecdsa_part<ec_p256_t, composite_detail::h::sha256>, composite_detail::h::sha256, 40>)
DATAFORGE_COMPOSITE(mldsa65_rsa3072_pss_sha512, "mldsa65-rsa3072-pss-sha512", "COMPSIG-MLDSA65-RSA3072-PSS-SHA512",
    composite_detail::sig_params<ml_dsa_65_t, composite_detail::rsa_pss_part<3072, composite_detail::h::sha256>, composite_detail::h::sha512, 41>)
DATAFORGE_COMPOSITE(mldsa65_rsa3072_pkcs15_sha512, "mldsa65-rsa3072-pkcs15-sha512", "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512",
    composite_detail::sig_params<ml_dsa_65_t, composite_detail::rsa_pkcs15_part<3072, composite_detail::h::sha256>, composite_detail::h::sha512, 42>)
DATAFORGE_COMPOSITE(mldsa65_rsa4096_pss_sha512, "mldsa65-rsa4096-pss-sha512", "COMPSIG-MLDSA65-RSA4096-PSS-SHA512",
    composite_detail::sig_params<ml_dsa_65_t, composite_detail::rsa_pss_part<4096, composite_detail::h::sha384>, composite_detail::h::sha512, 43>)
DATAFORGE_COMPOSITE(mldsa65_rsa4096_pkcs15_sha512, "mldsa65-rsa4096-pkcs15-sha512", "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512",
    composite_detail::sig_params<ml_dsa_65_t, composite_detail::rsa_pkcs15_part<4096, composite_detail::h::sha384>, composite_detail::h::sha512, 44>)
DATAFORGE_COMPOSITE(mldsa65_ecdsa_p256_sha512, "mldsa65-ecdsa-p256-sha512", "COMPSIG-MLDSA65-ECDSA-P256-SHA512",
    composite_detail::sig_params<ml_dsa_65_t, composite_detail::ecdsa_part<ec_p256_t, composite_detail::h::sha256>, composite_detail::h::sha512, 45>)
DATAFORGE_COMPOSITE(mldsa65_ecdsa_p384_sha512, "mldsa65-ecdsa-p384-sha512", "COMPSIG-MLDSA65-ECDSA-P384-SHA512",
    composite_detail::sig_params<ml_dsa_65_t, composite_detail::ecdsa_part<ec_p384_t, composite_detail::h::sha384>, composite_detail::h::sha512, 46>)
DATAFORGE_COMPOSITE(mldsa65_ecdsa_brainpool_p256r1_sha512, "mldsa65-ecdsa-brainpoolp256r1-sha512", "COMPSIG-MLDSA65-ECDSA-BP256-SHA512",
    composite_detail::sig_params<ml_dsa_65_t, composite_detail::ecdsa_part<ec_brainpool_p256r1_t, composite_detail::h::sha256>, composite_detail::h::sha512, 47>)
DATAFORGE_COMPOSITE(mldsa65_ed25519_sha512, "mldsa65-ed25519-sha512", "COMPSIG-MLDSA65-Ed25519-SHA512",
    composite_detail::sig_params<ml_dsa_65_t, composite_detail::ed25519_part, composite_detail::h::sha512, 48>)
DATAFORGE_COMPOSITE(mldsa87_ecdsa_p384_sha512, "mldsa87-ecdsa-p384-sha512", "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
    composite_detail::sig_params<ml_dsa_87_t, composite_detail::ecdsa_part<ec_p384_t, composite_detail::h::sha384>, composite_detail::h::sha512, 49>)
DATAFORGE_COMPOSITE(mldsa87_ecdsa_brainpool_p384r1_sha512, "mldsa87-ecdsa-brainpoolp384r1-sha512", "COMPSIG-MLDSA87-ECDSA-BP384-SHA512",
    composite_detail::sig_params<ml_dsa_87_t, composite_detail::ecdsa_part<ec_brainpool_p384r1_t, composite_detail::h::sha384>, composite_detail::h::sha512, 50>)
DATAFORGE_COMPOSITE(mldsa87_ed448_shake256, "mldsa87-ed448-shake256", "COMPSIG-MLDSA87-Ed448-SHAKE256",
    composite_detail::sig_params<ml_dsa_87_t, composite_detail::ed448_part, composite_detail::h::shake256, 51>)
DATAFORGE_COMPOSITE(mldsa87_rsa3072_pss_sha512, "mldsa87-rsa3072-pss-sha512", "COMPSIG-MLDSA87-RSA3072-PSS-SHA512",
    composite_detail::sig_params<ml_dsa_87_t, composite_detail::rsa_pss_part<3072, composite_detail::h::sha256>, composite_detail::h::sha512, 52>)
DATAFORGE_COMPOSITE(mldsa87_rsa4096_pss_sha512, "mldsa87-rsa4096-pss-sha512", "COMPSIG-MLDSA87-RSA4096-PSS-SHA512",
    composite_detail::sig_params<ml_dsa_87_t, composite_detail::rsa_pss_part<4096, composite_detail::h::sha384>, composite_detail::h::sha512, 53>)
DATAFORGE_COMPOSITE(mldsa87_ecdsa_p521_sha512, "mldsa87-ecdsa-p521-sha512", "COMPSIG-MLDSA87-ECDSA-P521-SHA512",
    composite_detail::sig_params<ml_dsa_87_t, composite_detail::ecdsa_part<ec_p521_t, composite_detail::h::sha512>, composite_detail::h::sha512, 54>)

// the composite ML-KEM (draft-ietf-lamps-pq-composite-kem-24; the label of X25519 is the bytes 5c 2e 2f 2f 5e 5c)
DATAFORGE_COMPOSITE(mlkem768_rsa2048_sha3_256, "mlkem768-rsa2048-sha3-256", "MLKEM768-RSAOAEP2048",
    composite_detail::kem_params<ml_kem_768_t, composite_detail::rsa_oaep_part<2048>, 55>)
DATAFORGE_COMPOSITE(mlkem768_rsa3072_sha3_256, "mlkem768-rsa3072-sha3-256", "MLKEM768-RSAOAEP3072",
    composite_detail::kem_params<ml_kem_768_t, composite_detail::rsa_oaep_part<3072>, 56>)
DATAFORGE_COMPOSITE(mlkem768_rsa4096_sha3_256, "mlkem768-rsa4096-sha3-256", "MLKEM768-RSAOAEP4096",
    composite_detail::kem_params<ml_kem_768_t, composite_detail::rsa_oaep_part<4096>, 57>)
DATAFORGE_COMPOSITE(mlkem768_x25519_sha3_256, "mlkem768-x25519-sha3-256", "\\.//^\\",
    composite_detail::kem_params<ml_kem_768_t, composite_detail::x25519_part, 58>)
DATAFORGE_COMPOSITE(mlkem768_ecdh_p256_sha3_256, "mlkem768-ecdh-p256-sha3-256", "MLKEM768-P256",
    composite_detail::kem_params<ml_kem_768_t, composite_detail::ecdh_part<ec_p256_t>, 59>)
DATAFORGE_COMPOSITE(mlkem768_ecdh_p384_sha3_256, "mlkem768-ecdh-p384-sha3-256", "MLKEM768-P384",
    composite_detail::kem_params<ml_kem_768_t, composite_detail::ecdh_part<ec_p384_t>, 60>)
DATAFORGE_COMPOSITE(mlkem768_ecdh_brainpool_p256r1_sha3_256, "mlkem768-ecdh-brainpoolp256r1-sha3-256", "MLKEM768-BP256",
    composite_detail::kem_params<ml_kem_768_t, composite_detail::ecdh_part<ec_brainpool_p256r1_t>, 61>)
DATAFORGE_COMPOSITE(mlkem1024_rsa3072_sha3_256, "mlkem1024-rsa3072-sha3-256", "MLKEM1024-RSAOAEP3072",
    composite_detail::kem_params<ml_kem_1024_t, composite_detail::rsa_oaep_part<3072>, 62>)
DATAFORGE_COMPOSITE(mlkem1024_ecdh_p384_sha3_256, "mlkem1024-ecdh-p384-sha3-256", "MLKEM1024-P384",
    composite_detail::kem_params<ml_kem_1024_t, composite_detail::ecdh_part<ec_p384_t>, 63>)
DATAFORGE_COMPOSITE(mlkem1024_ecdh_brainpool_p384r1_sha3_256, "mlkem1024-ecdh-brainpoolp384r1-sha3-256", "MLKEM1024-BP384",
    composite_detail::kem_params<ml_kem_1024_t, composite_detail::ecdh_part<ec_brainpool_p384r1_t>, 64>)
DATAFORGE_COMPOSITE(mlkem1024_x448_sha3_256, "mlkem1024-x448-sha3-256", "MLKEM1024-X448",
    composite_detail::kem_params<ml_kem_1024_t, composite_detail::x448_part, 65>)
DATAFORGE_COMPOSITE(mlkem1024_ecdh_p521_sha3_256, "mlkem1024-ecdh-p521-sha3-256", "MLKEM1024-P521",
    composite_detail::kem_params<ml_kem_1024_t, composite_detail::ecdh_part<ec_p521_t>, 66>)

#undef DATAFORGE_COMPOSITE

namespace composite_detail {

template <typename TagT>
concept CompositeType = requires { typename TagT::ml_type; typename TagT::part_type; TagT::label; TagT::oid_arc; };

template <typename TagT>
concept CompositeSigType = CompositeType<TagT> && !TagT::is_kem;

template <typename TagT>
concept CompositeKemType = CompositeType<TagT> && TagT::is_kem;

}

}
