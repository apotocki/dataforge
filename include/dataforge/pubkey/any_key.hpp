/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The keys of keys.hpp with the type known at run time, by the name of key_info::algorithm: writing, generation,
// the description of the components, the kind of a DER container. For a tool that takes any key file.
//
//     key_info k = read_private_key(der);                                // any type (keys.hpp)
//     auto pkcs8 = private_key_to_der(k);                                // PKCS#8, as OpenSSL 3 writes it
//     auto spki = public_key_to_der(k);                                  // SubjectPublicKeyInfo of its public key
//     auto sec1 = traditional_private_key_to_der(k);                     // "EC PRIVATE KEY", "RSA PRIVATE KEY", ...
//     std::string label = traditional_pem_label(k);
//     key_info g = generate_private_key("ml-dsa-65");                    // or "p256", "rsa", "dsa", "dh", ...
//     key_info r = generate_private_key("rsa", { .bits = 3072, .progress = cb });
//     key_details d = describe_key(k);                                   // "RSA 2048 bits", 2048, n, e, d, p, ...
//     for (auto const& t : key_types()) ...                              // t.algorithm, t.display, t.family
//     key_container c = detect_key_container(der);                       // pkcs8, spki, sec1, ...
//
// The types are those of keys.hpp (key_types() lists them; the names are those of key_info::algorithm) and DSA,
// DH (PKCS#3, "dh") and X9.42 DH ("dhx"). RSA, DSA and DH compute with numetron and need C++23: without them the
// generation of RSA, DSA, DH and of the composite types with RSA throws std::invalid_argument, as do the public
// key and the traditional form of a DSA or DH private key that does not carry its public key; the rest works in
// C++20. The randomness is the pubkey_random of the options (the system generator by default). The long
// generations (RSA, DSA parameters, SLH-DSA, the composite types with RSA) report to the progress callback of the
// options (detail/progress.hpp); false cancels: operation_cancelled. Wrong keys and unknown names throw
// std::invalid_argument. Not constant-time. The operations of the keys (signatures, encryption, agreement, KEM):
// any_pubkey.hpp.

#include <algorithm>
#include <array>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "keys.hpp"
#include "composite.hpp" // DATAFORGE_COMPOSITE_RSA: C++23 and numetron; includes rsa.hpp then
#include "slh_dsa.hpp"
#include "../detail/progress.hpp"

#if DATAFORGE_COMPOSITE_RSA
#   define DATAFORGE_ANY_KEY_BIGINT 1
#   include "dh.hpp"
#   include "dsa.hpp"
#else
#   define DATAFORGE_ANY_KEY_BIGINT 0
#endif

namespace dataforge {

struct key_type_info
{
    std::string_view algorithm; // key_info::algorithm: "p256", "ed25519", "rsa", "ml-dsa-65", ...
    std::string_view display;   // "P-256", "Ed25519", "RSA", "ML-DSA-65", ...
    std::string_view family;    // "Montgomery", "Edwards", "EC", "SM2", "GOST", "RSA", "FFC", "ML-KEM", "ML-DSA",
                                // "SLH-DSA", "X-Wing", "Composite"
};

struct key_generation_options
{
    size_t bits = 0;                            // RSA: the modulus (2048 by default); DSA: L (2048 by default);
                                                // DH: the group ffdhe<bits> when no group is named
    size_t qbits = 0;                           // DSA: N; 0: by L as FIPS 186-4 (1024: 160, 2048 and 3072: 256)
    std::string_view group = {};                // DH: "ffdhe2048" ... "ffdhe8192" (ffdhe2048 by default)
    std::span<const unsigned char> parameters = {}; // DSA, DH, DHX: existing domain parameters (DER: Dss-Parms,
                                                // DHParameter, DomainParameters); DSA without them: new parameters
    progress_callback progress = {};
    pubkey_random rng = {};
};

// a component of a key; the values are big-endian integers or the bytes of the type's form
struct key_component
{
    std::string_view name = {}; // "n", "e", "d", "p", "q", "x", "y", "seed", "pk", ...
    std::vector<unsigned char> value = {};
    bool secret = false;
};

struct key_details
{
    std::string display;                    // "RSA 2048 bits", "P-256", "ML-DSA-65", "DSA 2048/256"
    size_t bits = 0;                        // the size that matters for security (modulus, curve); 0 if none
    std::vector<key_component> components;  // the public ones first; the secret ones are wiped by the destructor

    key_details() = default;
    key_details(key_details const&) = default;
    key_details(key_details&&) = default;
    key_details& operator=(key_details const&) = default;
    key_details& operator=(key_details&&) = default;
    ~key_details()
    {
        for (auto& c : components) {
            if (c.secret) ecdsa_detail::wipe(c.value.data(), c.value.size());
        }
    }
};

// the container of a DER key; for PEM the label of pem_decode_all says it
enum class key_container
{
    pkcs8,              // PrivateKeyInfo / OneAsymmetricKey: read_private_key
    encrypted_pkcs8,    // EncryptedPrivateKeyInfo: decrypt_private_key, read_encrypted_key_scheme
    spki,               // SubjectPublicKeyInfo: read_public_key
    sec1,               // ECPrivateKey: read_private_key
    pkcs1_private,      // RSAPrivateKey: read_private_key
    pkcs1_public,       // RSAPublicKey: read_public_key
    dsa_traditional,    // the "DSA PRIVATE KEY" of OpenSSL: read_private_key
    dsa_params,         // Dss-Parms: dsa_params_from_der
    dh_params,          // DHParameter or DomainParameters of X9.42: dh_params_from_der
    sm9,                // an SM9 key of sm9_keys.hpp (PKCS#8 of an SM9 OID, a master public key)
    unknown
};

namespace any_key_detail {

using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;
using keys_detail::key_traits;
using keys_detail::wipe;
using ffc_detail::kind;

struct type_row
{
    std::string_view algorithm, display, family;
    unsigned bits;
};

inline constexpr type_row type_rows[] = {
    { "x25519", "X25519", "Montgomery", 255 },
    { "x448", "X448", "Montgomery", 448 },
    { "ed25519", "Ed25519", "Edwards", 255 },
    { "ed448", "Ed448", "Edwards", 448 },
    { "p224", "P-224", "EC", 224 },
    { "p256", "P-256", "EC", 256 },
    { "p384", "P-384", "EC", 384 },
    { "p521", "P-521", "EC", 521 },
    { "secp256k1", "secp256k1", "EC", 256 },
    { "brainpoolP256r1", "brainpoolP256r1", "EC", 256 },
    { "brainpoolP384r1", "brainpoolP384r1", "EC", 384 },
    { "brainpoolP512r1", "brainpoolP512r1", "EC", 512 },
    { "sm2", "SM2", "SM2", 256 },
    { "gost256test", "GOST R 34.10-2012 256 (test)", "GOST", 256 },
    { "gost256a", "GOST R 34.10-2012 256 TC26-A", "GOST", 256 },
    { "gost256b", "GOST R 34.10-2012 256 CryptoPro-A", "GOST", 256 },
    { "gost256c", "GOST R 34.10-2012 256 CryptoPro-B", "GOST", 256 },
    { "gost256d", "GOST R 34.10-2012 256 CryptoPro-C", "GOST", 256 },
    { "gost512test", "GOST R 34.10-2012 512 (test)", "GOST", 512 },
    { "gost512a", "GOST R 34.10-2012 512 TC26-A", "GOST", 512 },
    { "gost512b", "GOST R 34.10-2012 512 TC26-B", "GOST", 512 },
    { "gost512c", "GOST R 34.10-2012 512 TC26-C", "GOST", 512 },
    { "gost2001a", "GOST R 34.10-2001 CryptoPro-A", "GOST", 256 },
    { "gost2001b", "GOST R 34.10-2001 CryptoPro-B", "GOST", 256 },
    { "gost2001c", "GOST R 34.10-2001 CryptoPro-C", "GOST", 256 },
    { "rsa", "RSA", "RSA", 0 },
    { "dsa", "DSA", "FFC", 0 },
    { "dh", "DH", "FFC", 0 },
    { "dhx", "DH X9.42", "FFC", 0 },
    { "ml-kem-512", "ML-KEM-512", "ML-KEM", 0 },
    { "ml-kem-768", "ML-KEM-768", "ML-KEM", 0 },
    { "ml-kem-1024", "ML-KEM-1024", "ML-KEM", 0 },
    { "ml-dsa-44", "ML-DSA-44", "ML-DSA", 0 },
    { "ml-dsa-65", "ML-DSA-65", "ML-DSA", 0 },
    { "ml-dsa-87", "ML-DSA-87", "ML-DSA", 0 },
    { "slh-dsa-sha2-128s", "SLH-DSA-SHA2-128s", "SLH-DSA", 0 },
    { "slh-dsa-sha2-128f", "SLH-DSA-SHA2-128f", "SLH-DSA", 0 },
    { "slh-dsa-sha2-192s", "SLH-DSA-SHA2-192s", "SLH-DSA", 0 },
    { "slh-dsa-sha2-192f", "SLH-DSA-SHA2-192f", "SLH-DSA", 0 },
    { "slh-dsa-sha2-256s", "SLH-DSA-SHA2-256s", "SLH-DSA", 0 },
    { "slh-dsa-sha2-256f", "SLH-DSA-SHA2-256f", "SLH-DSA", 0 },
    { "slh-dsa-shake-128s", "SLH-DSA-SHAKE-128s", "SLH-DSA", 0 },
    { "slh-dsa-shake-128f", "SLH-DSA-SHAKE-128f", "SLH-DSA", 0 },
    { "slh-dsa-shake-192s", "SLH-DSA-SHAKE-192s", "SLH-DSA", 0 },
    { "slh-dsa-shake-192f", "SLH-DSA-SHAKE-192f", "SLH-DSA", 0 },
    { "slh-dsa-shake-256s", "SLH-DSA-SHAKE-256s", "SLH-DSA", 0 },
    { "slh-dsa-shake-256f", "SLH-DSA-SHAKE-256f", "SLH-DSA", 0 },
    { "x-wing", "X-Wing", "X-Wing", 0 },
    { "mldsa44-rsa2048-pss-sha256", "MLDSA44-RSA2048-PSS-SHA256", "Composite", 0 },
    { "mldsa44-rsa2048-pkcs15-sha256", "MLDSA44-RSA2048-PKCS15-SHA256", "Composite", 0 },
    { "mldsa44-ed25519-sha512", "MLDSA44-Ed25519-SHA512", "Composite", 0 },
    { "mldsa44-ecdsa-p256-sha256", "MLDSA44-ECDSA-P256-SHA256", "Composite", 0 },
    { "mldsa65-rsa3072-pss-sha512", "MLDSA65-RSA3072-PSS-SHA512", "Composite", 0 },
    { "mldsa65-rsa3072-pkcs15-sha512", "MLDSA65-RSA3072-PKCS15-SHA512", "Composite", 0 },
    { "mldsa65-rsa4096-pss-sha512", "MLDSA65-RSA4096-PSS-SHA512", "Composite", 0 },
    { "mldsa65-rsa4096-pkcs15-sha512", "MLDSA65-RSA4096-PKCS15-SHA512", "Composite", 0 },
    { "mldsa65-ecdsa-p256-sha512", "MLDSA65-ECDSA-P256-SHA512", "Composite", 0 },
    { "mldsa65-ecdsa-p384-sha512", "MLDSA65-ECDSA-P384-SHA512", "Composite", 0 },
    { "mldsa65-ecdsa-brainpoolp256r1-sha512", "MLDSA65-ECDSA-brainpoolP256r1-SHA512", "Composite", 0 },
    { "mldsa65-ed25519-sha512", "MLDSA65-Ed25519-SHA512", "Composite", 0 },
    { "mldsa87-ecdsa-p384-sha512", "MLDSA87-ECDSA-P384-SHA512", "Composite", 0 },
    { "mldsa87-ecdsa-brainpoolp384r1-sha512", "MLDSA87-ECDSA-brainpoolP384r1-SHA512", "Composite", 0 },
    { "mldsa87-ed448-shake256", "MLDSA87-Ed448-SHAKE256", "Composite", 0 },
    { "mldsa87-rsa3072-pss-sha512", "MLDSA87-RSA3072-PSS-SHA512", "Composite", 0 },
    { "mldsa87-rsa4096-pss-sha512", "MLDSA87-RSA4096-PSS-SHA512", "Composite", 0 },
    { "mldsa87-ecdsa-p521-sha512", "MLDSA87-ECDSA-P521-SHA512", "Composite", 0 },
    { "mlkem768-rsa2048-sha3-256", "MLKEM768-RSA2048-SHA3-256", "Composite", 0 },
    { "mlkem768-rsa3072-sha3-256", "MLKEM768-RSA3072-SHA3-256", "Composite", 0 },
    { "mlkem768-rsa4096-sha3-256", "MLKEM768-RSA4096-SHA3-256", "Composite", 0 },
    { "mlkem768-x25519-sha3-256", "MLKEM768-X25519-SHA3-256", "Composite", 0 },
    { "mlkem768-ecdh-p256-sha3-256", "MLKEM768-ECDH-P256-SHA3-256", "Composite", 0 },
    { "mlkem768-ecdh-p384-sha3-256", "MLKEM768-ECDH-P384-SHA3-256", "Composite", 0 },
    { "mlkem768-ecdh-brainpoolp256r1-sha3-256", "MLKEM768-ECDH-brainpoolP256r1-SHA3-256", "Composite", 0 },
    { "mlkem1024-rsa3072-sha3-256", "MLKEM1024-RSA3072-SHA3-256", "Composite", 0 },
    { "mlkem1024-ecdh-p384-sha3-256", "MLKEM1024-ECDH-P384-SHA3-256", "Composite", 0 },
    { "mlkem1024-ecdh-brainpoolp384r1-sha3-256", "MLKEM1024-ECDH-brainpoolP384r1-SHA3-256", "Composite", 0 },
    { "mlkem1024-x448-sha3-256", "MLKEM1024-X448-SHA3-256", "Composite", 0 },
    { "mlkem1024-ecdh-p521-sha3-256", "MLKEM1024-ECDH-P521-SHA3-256", "Composite", 0 },
};

inline constexpr auto type_infos = [] {
    std::array<key_type_info, std::size(type_rows)> a{};
    for (size_t i = 0; i < a.size(); ++i) a[i] = { type_rows[i].algorithm, type_rows[i].display, type_rows[i].family };
    return a;
}();

inline type_row const* row_of(std::string_view name) noexcept
{
    for (auto const& r : type_rows) {
        if (r.algorithm == name) return &r;
    }
    return nullptr;
}

[[noreturn]] inline void fail(std::string_view algorithm, std::string const& what)
{
    throw std::invalid_argument(std::string(algorithm) + ": " + what);
}

[[noreturn]] inline void fail_unknown(std::string_view algorithm)
{
    keys_detail::fail_format("an unknown key type (" + std::string(algorithm) + ")");
}

// the families of the tags
template <typename T> inline constexpr bool is_rfc8410 = std::is_same_v<T, x25519_key_t> || std::is_same_v<T, x448_key_t> ||
    std::is_same_v<T, ed25519_key_t> || std::is_same_v<T, ed448_key_t>;
template <typename T> inline constexpr bool is_ec = std::is_base_of_v<keys_detail::ec_traits<T>, key_traits<T>>;
template <typename T> inline constexpr bool is_gost = std::is_base_of_v<keys_detail::gost_traits<T>, key_traits<T>>;
template <typename T> inline constexpr bool is_ml_kem = std::is_base_of_v<keys_detail::ml_traits<T, true>, key_traits<T>>;
template <typename T> inline constexpr bool is_ml_dsa = std::is_base_of_v<keys_detail::ml_traits<T, false>, key_traits<T>>;
template <typename T> inline constexpr bool is_slh = std::is_base_of_v<keys_detail::slh_traits<T>, key_traits<T>>;
template <typename T> inline constexpr bool is_composite = composite_detail::CompositeType<T>;
template <typename T> inline constexpr bool is_rsa = std::is_same_v<T, rsa_key_t>;

// calls f(TagT{}) for the key type of keys.hpp of that name; false if none
template <typename F>
bool with_tag(std::string_view name, F&& f)
{
    return std::apply([&](auto... tags) {
        return ((name == decltype(tags)::name ? (f(tags), true) : false) || ...);
    }, keys_detail::all_key_types{});
}

// DSA, DH, DHX
inline bool ffc_kind(std::string_view name, kind& k) noexcept
{
    if (name == "dsa") k = kind::dsa;
    else if (name == "dh") k = kind::dh;
    else if (name == "dhx") k = kind::dhx;
    else return false;
    return true;
}

inline ffc_detail::params_view ffc_params(key_info const& info, kind k)
{
    ffc_detail::params_view v;
    if (!ffc_detail::parse_params_der(k, info.parameters, v)) fail(info.algorithm, "wrong domain parameters");
    return v;
}

inline bytes take(auto&& a) // an array of a generator, wiped
{
    bytes o(a.begin(), a.end());
    std::fill(a.begin(), a.end(), static_cast<unsigned char>(0));
    return o;
}

// the public key y of a DSA or DH key: the one it carries, or g^x
inline bytes ffc_public(key_info const& info, kind k)
{
    if (!info.public_key.empty()) return info.public_key;
    if (info.private_key.empty()) fail(info.algorithm, "no key");
#if DATAFORGE_ANY_KEY_BIGINT
    if (k == kind::dsa) return dsa_public_key(dsa_params_from_der(info.parameters), info.private_key);
    return dh_public_key(dh_params_from_der(info.parameters, k == kind::dhx), info.private_key);
#else
    (void)k;
    fail(info.algorithm, "the public key is not in the key (computing it needs C++23 and numetron)");
#endif
}

// the key of a type of keys.hpp as the type's form for its public key
template <typename T>
bytes public_of(key_info const& info)
{
    if (!info.public_key.empty()) return info.public_key;
    if (info.private_key.empty()) fail(info.algorithm, "no key");
    return key_traits<T>::public_of(info.private_key);
}

[[noreturn]] inline void no_bigint(std::string_view algorithm)
{
    fail(algorithm, "the generation needs C++23 and numetron");
}

// ---- generation

template <typename T>
bytes generate(key_generation_options const& o)
{
    if constexpr (std::is_same_v<T, x25519_key_t>) return take(x25519_generate_private_key(o.rng));
    else if constexpr (std::is_same_v<T, x448_key_t>) return take(x448_generate_private_key(o.rng));
    else if constexpr (std::is_same_v<T, ed25519_key_t>) return take(ed25519_generate_private_key(o.rng));
    else if constexpr (std::is_same_v<T, ed448_key_t>) return take(ed448_generate_private_key(o.rng));
    else if constexpr (std::is_same_v<T, sm2_key_t>) return take(sm2_generate_private_key(o.rng));
    else if constexpr (is_ec<T>) return ec_generate_private_key(T{}, o.rng);
    else if constexpr (is_gost<T>) return gost_generate_private_key(T{}, o.rng);
    else if constexpr (is_rsa<T>) {
#if DATAFORGE_ANY_KEY_BIGINT
        return rsa_generate_private_key(o.bits ? o.bits : 2048, o.rng, 65537, o.progress);
#else
        no_bigint(T::name);
#endif
    }
    else if constexpr (is_ml_kem<T>) return ml_kem_generate_private_key(T{}, o.rng);
    else if constexpr (is_ml_dsa<T>) return ml_dsa_generate_private_key(T{}, o.rng);
    else if constexpr (is_slh<T>) return slh_dsa_generate_private_key(T{}, o.rng, o.progress);
    else if constexpr (std::is_same_v<T, xwing_t>) return xwing_generate_private_key(o.rng);
    else {
        static_assert(is_composite<T>);
        if constexpr (composite_detail::is_rsa<typename T::part_type> && !DATAFORGE_COMPOSITE_RSA) {
            no_bigint(T::name);
        } else {
            return composite_generate_private_key(T{}, o.rng, o.progress);
        }
    }
}

#if DATAFORGE_ANY_KEY_BIGINT

inline key_info generate_dsa(key_generation_options const& o)
{
    if (!o.group.empty()) fail("dsa", "no named groups (give the parameters or the sizes)");
    dsa_params p;
    if (!o.parameters.empty()) {
        p = dsa_params_from_der(o.parameters);
    } else {
        const size_t L = o.bits ? o.bits : 2048;
        p = dsa_generate_params(L, o.qbits ? o.qbits : L == 1024 ? 160 : 256, o.rng, o.progress);
    }
    key_info r;
    r.algorithm = "dsa";
    r.private_key = dsa_generate_private_key(p, o.rng);
    r.public_key = dsa_public_key(p, r.private_key);
    r.parameters = dsa_params_to_der(p);
    return r;
}

inline dh_params dh_group_by_name(std::string_view g)
{
    constexpr std::string_view names[] = { "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192" };
    for (size_t i = 0; i < std::size(names); ++i) {
        if (names[i] == g) return dh_group_params(static_cast<dh_group>(i));
    }
    fail("dh", "an unknown group (ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144 or ffdhe8192 expected)");
}

// the kind as the parameters are written (dhx with the q of a safe prime is written as dh, as OpenSSL does)
inline key_info generate_dh(kind k, key_generation_options const& o)
{
    dh_params p;
    if (!o.parameters.empty()) p = dh_params_from_der(o.parameters, k == kind::dhx);
    else if (!o.group.empty()) p = dh_group_by_name(o.group);
    else p = dh_group_by_name("ffdhe" + std::to_string(o.bits ? o.bits : 2048));
    const kind written_kind = dh_detail::kind_of(p);
    key_info r;
    r.algorithm = ffc_detail::name_of(written_kind);
    r.private_key = dh_generate_private_key(p, o.rng);
    r.public_key = dh_public_key(p, r.private_key);
    auto v = dh_detail::written(p, written_kind);
    v.length = 0; // as the keys are written
    r.parameters = ffc_detail::params_der(written_kind, v);
    return r;
}

#endif

// ---- description

inline void put(key_details& d, std::string_view name, cspan v, bool secret)
{
    d.components.push_back({ name, bytes(v.begin(), v.end()), secret });
}

inline bytes reversed(cspan v)
{
    return bytes(v.rbegin(), v.rend());
}

template <typename T>
void describe_typed(bool priv, cspan k, bytes const& pub, key_details& d)
{
    if constexpr (is_rfc8410<T> || std::is_same_v<T, xwing_t>) {
        put(d, "pk", pub, false);
        if (priv) put(d, is_rfc8410<T> ? "sk" : "seed", k, true);
    } else if constexpr (is_ec<T>) {
        put(d, "point", key_traits<T>::canonical_public(pub), false);
        if (priv) put(d, "d", k, true);
    } else if constexpr (is_gost<T>) {
        const bytes xy = key_traits<T>::canonical_public(pub); // LE(x) || LE(y)
        const size_t n = xy.size() / 2;
        put(d, "x", reversed(cspan{ xy }.first(n)), false);
        put(d, "y", reversed(cspan{ xy }.subspan(n)), false);
        if (priv) {
            bytes big = reversed(k);
            put(d, "d", big, true);
            wipe(big.data(), big.size());
        }
    } else if constexpr (is_ml_kem<T> || is_ml_dsa<T>) {
        put(d, is_ml_kem<T> ? "ek" : "pk", pub, false);
        if (priv) {
            if (k.size() == T::seed_size) put(d, "seed", k, true);
            bytes e = key_traits<T>::expanded(k);
            put(d, is_ml_kem<T> ? "dk" : "sk", e, true);
            wipe(e.data(), e.size());
        }
    } else if constexpr (is_slh<T>) {
        const cspan p = pub;
        put(d, "PK.seed", p.first(T::n), false);
        put(d, "PK.root", p.subspan(T::n), false);
        if (priv) {
            put(d, "SK.seed", k.first(T::n), true);
            put(d, "SK.prf", k.subspan(T::n, T::n), true);
        }
    } else {
        static_assert(is_composite<T>);
        const auto [ml_pk, trad_pk] = keys_detail::composite_keys::split_public<T>(pub);
        put(d, T::is_kem ? "ml_ek" : "ml_pk", ml_pk, false);
        put(d, "trad_pk", trad_pk, false);
        if (priv) {
            const auto [ml_sk, trad_sk] = keys_detail::composite_keys::split_private<T>(k);
            put(d, "ml_seed", ml_sk, true);
            put(d, "trad_sk", trad_sk, true);
        }
    }
}

template <typename T>
void describe(key_info const& info, key_details& d)
{
    const bool priv = !info.private_key.empty();
    const cspan k = info.private_key;
    if constexpr (is_rsa<T>) {
        if (priv) {
            const auto v = key_traits<rsa_key_t>::view(k);
            d.bits = keys_detail::composite_keys::bit_length(v.n);
            put(d, "n", v.n, false); put(d, "e", v.e, false);
            put(d, "d", v.d, true); put(d, "p", v.p, true); put(d, "q", v.q, true);
            put(d, "dp", v.dp, true); put(d, "dq", v.dq, true); put(d, "qinv", v.qinv, true);
        } else {
            cspan n, e;
            if (!keys_detail::parse_rsa_public(info.public_key, n, e)) fail(info.algorithm, "wrong RSAPublicKey");
            d.bits = keys_detail::composite_keys::bit_length(n);
            put(d, "n", n, false); put(d, "e", e, false);
        }
        d.display = "RSA " + std::to_string(d.bits) + " bits";
    } else {
        describe_typed<T>(priv, k, public_of<T>(info), d);
    }
}

inline void describe_ffc(key_info const& info, kind k, key_details& d)
{
    const auto v = ffc_params(info, k);
    const size_t L = keys_detail::composite_keys::bit_length(v.p);
    const size_t N = keys_detail::composite_keys::bit_length(v.q);
    d.bits = L;
    if (k == kind::dsa) {
        d.display = "DSA " + std::to_string(L) + "/" + std::to_string(N);
    } else if (k == kind::dhx) {
        d.display = "DH X9.42 " + std::to_string(L) + "/" + std::to_string(N);
    } else {
        d.display = "DH " + std::to_string(L) + " bits";
#if DATAFORGE_ANY_KEY_BIGINT
        if (const int g = dh_detail::group_of(v.p); g >= 0) d.display = "DH ffdhe" + std::to_string(L);
#endif
    }
    put(d, "p", v.p, false);
    if (!v.q.empty()) put(d, "q", v.q, false);
    put(d, "g", v.g, false);
    bytes y;
    if (!info.public_key.empty() || DATAFORGE_ANY_KEY_BIGINT) y = ffc_public(info, k);
    if (!y.empty()) put(d, "y", ffc_detail::trimmed(y), false);
    if (!info.private_key.empty()) put(d, "x", ffc_detail::trimmed(info.private_key), true);
}

// ---- containers

inline bool is_oid_prefix(cspan oid_tlv, const char* dotted)
{
    const bytes o = der_detail::der_oid(dotted); // 06 len content: compare the content as a prefix
    const cspan pc = cspan{ o }.subspan(2), oc = oid_tlv.size() >= 2 ? oid_tlv.subspan(2) : cspan{};
    return oc.size() >= pc.size() && std::equal(pc.begin(), pc.end(), oc.begin());
}

}

// every type the readers and writers know, in a stable order
inline std::span<const key_type_info> key_types() noexcept
{
    return any_key_detail::type_infos;
}

// PKCS#8 PrivateKeyInfo, as OpenSSL 3 writes it
inline std::vector<unsigned char> private_key_to_der(key_info const& info)
{
    using namespace any_key_detail;
    if (info.private_key.empty()) fail(info.algorithm, "not a private key");
    bytes r;
    if (with_tag(info.algorithm, [&](auto tag) { r = keys_detail::to_pkcs8<decltype(tag)>(info.private_key); })) return r;
    kind k;
    if (!ffc_kind(info.algorithm, k)) fail_unknown(info.algorithm);
#if DATAFORGE_ANY_KEY_BIGINT
    if (k == kind::dsa) return dsa_private_key_to_der(dsa_params_from_der(info.parameters), info.private_key);
    return dh_private_key_to_der(dh_params_from_der(info.parameters, k == kind::dhx), info.private_key);
#else
    auto v = ffc_params(info, k);
    v.length = 0;
    const cspan x = ffc_detail::trimmed(info.private_key);
    if (x.empty()) fail(info.algorithm, "wrong private key");
    return ffc_detail::pkcs8(k, v, x);
#endif
}

// SubjectPublicKeyInfo of the public key (of a private key: the one it carries, or computed)
inline std::vector<unsigned char> public_key_to_der(key_info const& info)
{
    using namespace any_key_detail;
    bytes r;
    if (with_tag(info.algorithm, [&](auto tag) {
        using T = decltype(tag);
        r = keys_detail::to_spki<T>(public_of<T>(info));
    })) return r;
    kind k;
    if (!ffc_kind(info.algorithm, k)) fail_unknown(info.algorithm);
    const bytes y = ffc_public(info, k);
#if DATAFORGE_ANY_KEY_BIGINT
    if (k == kind::dsa) return dsa_public_key_to_der(dsa_params_from_der(info.parameters), y);
    return dh_public_key_to_der(dh_params_from_der(info.parameters, k == kind::dhx), y);
#else
    auto v = ffc_params(info, k);
    v.length = 0;
    const cspan t = ffc_detail::trimmed(y);
    if (t.empty()) fail(info.algorithm, "wrong public key");
    return ffc_detail::spki(k, v, t);
#endif
}

// the traditional form of a private key: the ECPrivateKey of SEC 1 with the curve and the public key (the EC types,
// SM2), the RSAPrivateKey of PKCS#1, the DSAPrivateKey of OpenSSL; std::invalid_argument for the other types
inline std::vector<unsigned char> traditional_private_key_to_der(key_info const& info)
{
    using namespace any_key_detail;
    if (info.private_key.empty()) fail(info.algorithm, "not a private key");
    bytes r;
    bool has = false;
    if (with_tag(info.algorithm, [&](auto tag) {
        using T = decltype(tag);
        if constexpr (keys_detail::EcKeyType<T>) {
            r = key_traits<T>::ec_private_key(info.private_key, true);
            has = true;
        } else if constexpr (is_rsa<T>) {
            key_traits<T>::view(info.private_key);
            r = info.private_key;
            has = true;
        }
    })) {
        if (!has) fail(info.algorithm, "no traditional form of the private key (PKCS#8 only)");
        return r;
    }
    kind k;
    if (!ffc_kind(info.algorithm, k)) fail_unknown(info.algorithm);
    if (k != kind::dsa) fail(info.algorithm, "no traditional form of the private key (PKCS#8 only)");
    const auto v = ffc_params(info, k);
    const bytes y = ffc_public(info, k);
#if DATAFORGE_ANY_KEY_BIGINT
    dsa_detail::private_value(dsa_detail::load(dsa_detail::from_view(v)), info.private_key);
#endif
    return ffc_detail::dsa_traditional(v, ffc_detail::trimmed(y), ffc_detail::trimmed(info.private_key));
}

// the PEM label of traditional_private_key_to_der: "EC PRIVATE KEY" (also SM2), "RSA PRIVATE KEY", "DSA PRIVATE KEY"
inline std::string traditional_pem_label(key_info const& info)
{
    using namespace any_key_detail;
    std::string label;
    if (with_tag(info.algorithm, [&](auto tag) {
        using T = decltype(tag);
        if constexpr (keys_detail::EcKeyType<T>) label = "EC PRIVATE KEY";
        else if constexpr (is_rsa<T>) label = "RSA PRIVATE KEY";
    })) {
        if (label.empty()) fail(info.algorithm, "no traditional form of the private key (PKCS#8 only)");
        return label;
    }
    kind k;
    if (!ffc_kind(info.algorithm, k)) fail_unknown(info.algorithm);
    if (k != kind::dsa) fail(info.algorithm, "no traditional form of the private key (PKCS#8 only)");
    return "DSA PRIVATE KEY";
}

// a new private key of the type: its private key as read_private_key gives it from the written PKCS#8, the public
// key, the parameters (DSA, DH). DH: a group of RFC 7919 or the given parameters; written (and named) "dh" when q
// is none or (p - 1) / 2, "dhx" otherwise, as OpenSSL writes them
inline key_info generate_private_key(std::string_view algorithm, key_generation_options const& options = {})
{
    using namespace any_key_detail;
    key_info r;
    if (with_tag(algorithm, [&](auto tag) {
        using T = decltype(tag);
        r.algorithm = T::name;
        r.private_key = generate<T>(options);
        r.public_key = key_traits<T>::public_of(r.private_key);
    })) return r;
    kind k;
    if (!ffc_kind(algorithm, k)) fail_unknown(algorithm);
#if DATAFORGE_ANY_KEY_BIGINT
    return k == kind::dsa ? generate_dsa(options) : generate_dh(k, options);
#else
    no_bigint(algorithm);
#endif
}

// the components of a key, for display
inline key_details describe_key(key_info const& info)
{
    using namespace any_key_detail;
    key_details d;
    if (info.private_key.empty() && info.public_key.empty()) fail(info.algorithm, "no key");
    if (with_tag(info.algorithm, [&](auto tag) { describe<decltype(tag)>(info, d); })) {
        if (d.display.empty()) {
            auto const* row = row_of(info.algorithm);
            d.display = std::string(row->display);
            d.bits = row->bits;
        }
    } else {
        kind k;
        if (!ffc_kind(info.algorithm, k)) fail_unknown(info.algorithm);
        describe_ffc(info, k, d);
    }
    std::stable_partition(d.components.begin(), d.components.end(), [](key_component const& c) { return !c.secret; });
    return d;
}

// the kind of a DER key by its structure (the values are not checked: the reader does it). A SEQUENCE of two
// INTEGERs is an RSAPublicKey when both are odd (n, e), a DHParameter otherwise; three are Dss-Parms when the second
// (q) has 160 to 256 bits and the third (g) more
template <SpanConvertible DT>
key_container detect_key_container(DT&& der_in)
{
    using namespace any_key_detail;
    using der_detail::der_reader;
    const cspan der = cipher_detail::as_byte_span(std::forward<DT>(der_in));
    der_reader outer{ der };
    cspan seq;
    if (!outer.next(0x30, seq) || !outer.empty()) return key_container::unknown;
    der_reader r{ seq };
    cspan c, oid;
    switch (r.peek()) {
    case 0x30: {
        if (!r.next(0x30, c)) return key_container::unknown;
        der_reader a{ c };
        if (a.peek() != 0x06) return key_container::unknown;
        if (r.peek() == 0x04 && r.next(0x04, c) && r.empty()) return key_container::encrypted_pkcs8;
        if (r.peek() == 0x03 && r.bit_string(c) && r.empty()) return key_container::spki;
        return key_container::unknown;
    }
    case 0x03:
        return r.bit_string(c) && r.empty() ? key_container::sm9 : key_container::unknown;
    case 0x02:
        break;
    default:
        return key_container::unknown;
    }
    if (keys_detail::is_pkcs8(der)) {
        der_reader p{ seq };
        unsigned v;
        keys_detail::algorithm_id alg;
        if (p.small_integer(v) && keys_detail::read_algorithm(p, alg) && is_oid_prefix(alg.oid, "1.2.156.10197.1.302"))
            return key_container::sm9;
        return key_container::pkcs8;
    }
    if (cspan curve; keys_detail::sec1_curve(der, curve)) return key_container::sec1;
    if (keys_detail::rsa_private_view v; keys_detail::parse_rsa_private(der, v) != keys_detail::rsa_parse::malformed)
        return key_container::pkcs1_private;
    if (ffc_detail::params_view v; ffc_detail::parse_dsa_traditional(der, v, c, oid)) return key_container::dsa_traditional;
    if (cspan n, e; keys_detail::parse_rsa_public(der, n, e) && (e.back() & 1)) return key_container::pkcs1_public;
    if (ffc_detail::params_view v; ffc_detail::parse_dsa_params(seq, v) && v.q.size() >= 20 && v.q.size() <= 32 && v.g.size() > 32)
        return key_container::dsa_params;
    if (ffc_detail::params_view v; ffc_detail::parse_dh_params(seq, v) || ffc_detail::parse_dhx_params(seq, v))
        return key_container::dh_params;
    return key_container::unknown;
}

}
