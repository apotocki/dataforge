/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The public-key operations with the key type known at run time (key_info::algorithm, as read_private_key and
// read_public_key give it): signatures as a stream, public-key encryption, key agreement, key encapsulation. For a
// tool that takes any key file; the typed headers (ecdsa.hpp, rsa.hpp, ...) do the work.
//
//     key_info k = read_private_key(der);
//     if (key_operations(k.algorithm) & unsigned(key_operation::sign)) ...
//     any_signer s = make_signer(k, { .hash = "sha384", .format = "raw" });
//     s.update(piece1); s.update(piece2);                               // the message, in pieces of any size
//     std::vector<unsigned char> sig = s.finish();
//     any_verifier v = make_verifier(pub, sig);                         // a public key, or a private one
//     v.update(message); v.finish();                                    // signature_verification_failed if wrong
//     auto c = public_encrypt(rsa_pub, msg, { .scheme = "oaep", .hash = "sha256" });
//     auto m = private_decrypt(rsa_priv, c, { .scheme = "oaep", .hash = "sha256" });
//     auto z = agree(my_x25519, peer_x25519);                           // the raw shared secret
//     kem_result r = encapsulate(ml_kem_pub);                           // r.secret, r.ciphertext
//     auto ss = decapsulate(ml_kem_priv, r.ciphertext);
//
// Signatures. The types: EC (ECDSA), Ed25519, Ed448, RSA, DSA, GOST R 34.10, SM2, ML-DSA, SLH-DSA, the composite
// ML-DSA. The options (signature_options) a type does not take must be left empty, else std::invalid_argument:
//     hash     ECDSA, DSA, RSA, HashML-DSA, HashSLH-DSA: a name of signature_hashes (default_signature_hash if empty);
//              the others have a fixed hash (EdDSA, GOST, SM2, ML-DSA, SLH-DSA, composite)
//     scheme   RSA: "pkcs1" (default) | "pss"; EdDSA: "pure" (default) | "ctx" | "ph" (Ed448: "pure" and "ctx" are
//              the same, Ed448 always has a context); ML-DSA, SLH-DSA: "pure" (default) | "hash" (HashML-DSA,
//              HashSLH-DSA)
//     format   ECDSA, DSA, SM2: "der" (default) | "raw" (r || s); GOST: "s_r" (default, RFC 9215) | "r_s"
//     context  Ed25519ctx, Ed25519ph, Ed448, ML-DSA, SLH-DSA, composite: at most 255 bytes
//     id       SM2: the user ID; none: "1234567812345678" (GM/T 0009, GmSSL); an empty span: the empty ID (the default of
//              openssl dgst / pkeyutl 3.x)
//     salt_length  PSS: the salt (size_t(-1): the size of the digest when signing, any when verifying)
//     deterministic  ML-DSA, SLH-DSA, composite (its ML-DSA); ECDSA and DSA are always deterministic (RFC 6979),
//              EdDSA and RSA PKCS#1 v1.5 are by nature; GOST, SM2 and PSS are randomized and refuse it
//     progress RSA (three steps: the halves of the CRT and the check), SLH-DSA, composite with RSA; false cancels
//              (operation_cancelled)
//     rng      the randomness where the scheme needs it (hedged ML-DSA and SLH-DSA, PSS salts, the k of GOST and SM2);
//              never the k of ECDSA and DSA
// The message is hashed as it comes, except where the scheme reads it twice: EdDSA pure and ctx, the SLH-DSA pure
// signature (not its verification) keep it until finish() (signer_collects_message says so). A signature that does
// not match throws signature_verification_failed (a std::runtime_error, also thrown by the typed verifications): a
// signature that cannot be one of the key (its size, its DER) throws it too, possibly at make_verifier already;
// wrong keys and options throw std::invalid_argument.
//
// Encryption (encryption_options): RSA "oaep" (default; hash and mgf1_hash of SHA-1, SHA-2, SHA-3, sha256 by
// default, MGF1 with the hash unless given; a label) | "pkcs1"; SM2 "c1c3c2" (default) | "c1c2c3" | "der"; X25519
// "sealed-box" (the default; crypto_box_seal of libsodium). A failed decryption throws std::runtime_error.
// Agreement: ECDH (the EC types; SM2 keys are refused: theirs is the interactive key exchange of sm2.hpp), X25519,
// X448, DH and DHX (the same domain parameters), GOST VKO ("vko256" default | "vko512"; the GOST R 34.10-2001 keys:
// vko256 only; the UKM). KEM (kem_options): ML-KEM, X-Wing, the composite ML-KEM, RSA-KEM (KDF3 with the hash,
// sha256 by default; key_length bytes, 32 by default).
//
// RSA, DSA and DH need C++23 and numetron as any_key.hpp: without them key_operations gives 0 for them and for the
// composite types with RSA, and the operations throw std::invalid_argument. Not constant-time.

#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "any_key.hpp"
#include "crypto_box.hpp"
#include "curve25519.hpp"
#include "curve448.hpp"
#include "ecdsa.hpp"
#include "gost3410.hpp"
#include "ml_dsa.hpp"
#include "ml_kem.hpp"
#include "slh_dsa.hpp"
#include "sm2.hpp"
#include "xwing.hpp"
#include "../hashes/sha1.hpp"
#include "../hashes/sha2.hpp"
#include "../hashes/sha3.hpp"
#include "../detail/pubkey/errors.hpp"
#include "../detail/pubkey/prehash.hpp"
#include "../detail/progress.hpp"
#include "../quark_push_iterator.hpp"

namespace dataforge {

enum class key_operation : unsigned
{
    sign = 1, verify = 2, encrypt = 4, decrypt = 8, agree = 16, encapsulate = 32, decapsulate = 64
};

struct signature_options
{
    std::string_view hash = {};                  // empty: default_signature_hash
    std::string_view scheme = {};                // RSA: "pkcs1" | "pss"; EdDSA: "pure" | "ctx" | "ph"; ML-DSA, SLH-DSA: "pure" | "hash"
    std::string_view format = {};                // ECDSA, DSA, SM2: "der" | "raw"; GOST: "s_r" | "r_s"
    std::span<const unsigned char> context = {}; // Ed25519ctx / ph, Ed448, ML-DSA, SLH-DSA, composite (at most 255 bytes)
    std::optional<std::span<const unsigned char>> id = {}; // SM2: the user ID (none: "1234567812345678"; empty: the empty ID)
    size_t salt_length = size_t(-1);             // PSS: size_t(-1): the size of the digest (any when verifying)
    bool deterministic = false;                  // ML-DSA, SLH-DSA, composite
    progress_callback progress = {};
    pubkey_random rng = {};
};

struct encryption_options
{
    std::string_view scheme = {};                // RSA: "oaep" | "pkcs1"; SM2: "c1c3c2" | "c1c2c3" | "der"; X25519: "sealed-box"
    std::string_view hash = {};                  // OAEP (default sha256)
    std::string_view mgf1_hash = {};             // OAEP; empty: the same as hash
    std::span<const unsigned char> label = {};   // OAEP
    progress_callback progress = {};             // RSA decryption
    pubkey_random rng = {};
};

struct agreement_options
{
    std::span<const unsigned char> ukm = {};     // GOST VKO
    std::string_view variant = {};               // GOST: "vko256" (default) | "vko512"
};

struct kem_options
{
    std::string_view hash = {};                  // RSA-KEM: the hash of KDF3 (default sha256)
    size_t key_length = 0;                       // RSA-KEM: the size of the secret (0: 32)
    progress_callback progress = {};             // RSA-KEM, composite with RSA: the decapsulation
    pubkey_random rng = {};
};

struct kem_result
{
    std::vector<unsigned char> secret;           // wiped by the destructor
    std::vector<unsigned char> ciphertext;

    kem_result() = default;
    kem_result(kem_result const&) = default;
    kem_result(kem_result&&) = default;
    kem_result& operator=(kem_result const&) = default;
    kem_result& operator=(kem_result&&) = default;
    ~kem_result() { ecdsa_detail::wipe(secret.data(), secret.size()); }
};

namespace any_pubkey_detail {

using any_key_detail::bytes;
using any_key_detail::cspan;
using any_key_detail::fail;
using any_key_detail::key_traits;
using any_key_detail::kind;

constexpr unsigned op(key_operation o) noexcept { return static_cast<unsigned>(o); }

inline void wipe(bytes& b) noexcept { ecdsa_detail::wipe(b.data(), b.size()); }

// bytes wiped when destroyed (copyable: held by std::function)
struct secret_bytes
{
    bytes b;
    secret_bytes() = default;
    explicit secret_bytes(cspan s) : b(s.begin(), s.end()) {}
    secret_bytes(secret_bytes const&) = default;
    secret_bytes(secret_bytes&&) = default;
    secret_bytes& operator=(secret_bytes const&) = default;
    secret_bytes& operator=(secret_bytes&&) = default;
    ~secret_bytes() { wipe(b); }
};

// ---- the hashes by name

// the hashes of ECDSA, DSA, RSA (with an OID for PKCS#1 v1.5 and OAEP)
inline constexpr std::string_view classic_hashes[] = {
    "sha1", "sha224", "sha256", "sha384", "sha512", "sha512-224", "sha512-256", "sha3-224", "sha3-256", "sha3-384", "sha3-512"
};
// the pre-hashes of HashML-DSA and HashSLH-DSA (FIPS 204 5.4, FIPS 205 10.2)
inline constexpr std::string_view prehash_hashes[] = {
    "sha224", "sha256", "sha384", "sha512", "sha512-224", "sha512-256", "sha3-224", "sha3-256", "sha3-384", "sha3-512",
    "shake128", "shake256"
};

inline size_t hash_size(std::string_view n) noexcept
{
    if (n == "sha1") return 20;
    if (n == "sha224" || n == "sha512-224" || n == "sha3-224") return 28;
    if (n == "sha256" || n == "sha512-256" || n == "sha3-256" || n == "shake128") return 32;
    if (n == "sha384" || n == "sha3-384") return 48;
    return 64;
}

// calls f(hash quark) for a name of classic_hashes; false if none
template <typename F>
bool with_classic_hash(std::string_view n, F&& f)
{
    if (n == "sha1") f(sha1);
    else if (n == "sha224") f(sha224);
    else if (n == "sha256") f(sha256);
    else if (n == "sha384") f(sha384);
    else if (n == "sha512") f(sha512);
    else if (n == "sha512-224") f(sha512_224);
    else if (n == "sha512-256") f(sha512_256);
    else if (n == "sha3-224") f(sha3_224);
    else if (n == "sha3-256") f(sha3_256);
    else if (n == "sha3-384") f(sha3_384);
    else if (n == "sha3-512") f(sha3_512);
    else return false;
    return true;
}

// the same for prehash_hashes (SHAKE128 of 256 bits, SHAKE256 of 512)
template <typename F>
bool with_prehash_hash(std::string_view n, F&& f)
{
    if (n == "sha224") f(sha224);
    else if (n == "sha256") f(sha256);
    else if (n == "sha384") f(sha384);
    else if (n == "sha512") f(sha512);
    else if (n == "sha512-224") f(sha512_224);
    else if (n == "sha512-256") f(sha512_256);
    else if (n == "sha3-224") f(sha3_224);
    else if (n == "sha3-256") f(sha3_256);
    else if (n == "sha3-384") f(sha3_384);
    else if (n == "sha3-512") f(sha3_512);
    else if (n == "shake128") f(shake_128(256));
    else if (n == "shake256") f(shake_256(512));
    else return false;
    return true;
}

// a hash of the message as it comes
struct hash_state
{
    virtual ~hash_state() = default;
    virtual void input(cspan d) = 0;
    virtual bytes digest() = 0;
};

template <typename HashQrkT>
class quark_hash_state final : public hash_state
{
public:
    explicit quark_hash_state(HashQrkT const& q) : h_{ q } {}
    void input(cspan d) override { h_.input(d.data(), d.size()); }
    bytes digest() override { return h_.digest(); }

private:
    pubkey_prehash_detail::hasher<HashQrkT> h_;
};

template <typename HashT>
std::unique_ptr<hash_state> hash_state_of(HashT const& hash)
{
    return std::make_unique<quark_hash_state<cvt_start_quark_t<HashT>>>(as_start(hash));
}

// the PH of Ed25519ph, Ed448ph
template <typename TraitsT>
class eddsa_hash_state final : public hash_state
{
public:
    void input(cspan d) override { h_.input(d.data(), d.size()); }
    bytes digest() override { bytes o(TraitsT::prehash_size); h_.final(o.data()); return o; }

private:
    typename TraitsT::prehash h_;
};

// ---- the signers and verifiers behind any_signer, any_verifier

struct signer_impl
{
    virtual ~signer_impl() = default;
    virtual void update(cspan d) = 0;
    virtual bytes finish() = 0;
};

struct verifier_impl
{
    virtual ~verifier_impl() = default;
    virtual void update(cspan d) = 0;
    virtual bool finish() = 0; // false or signature_verification_failed: no match
};

// what a quark reads: the key, the signature, the context, the ID (kept for the life of the pipeline)
struct held
{
    secret_bytes key;
    bytes signature, context, id;
};

template <typename QuarkT>
auto quark_pipeline(QuarkT&& q, bytes& out)
{
    return quark_push_iterator{ int8 | std::forward<QuarkT>(q), std::back_inserter(out) };
}

// a push pipeline of a typed quark: what it reads, its output (the signature; nothing for a verification), the iterator
template <typename BaseT, typename IterT>
class quark_impl final : public BaseT
{
public:
    quark_impl(std::unique_ptr<held> h, std::unique_ptr<bytes> out, IterT it)
        : h_{ std::move(h) }, out_{ std::move(out) }, it_{ std::move(it) }
    {}

    void update(cspan d) override { if (!d.empty()) it_ << d; }

    auto finish() -> decltype(std::declval<BaseT&>().finish()) override
    {
        it_.finish();
        if constexpr (std::is_same_v<BaseT, signer_impl>) return std::move(*out_);
        else return true; // a mismatch throws
    }

private:
    std::unique_ptr<held> h_;
    std::unique_ptr<bytes> out_;
    IterT it_;
};

// the signer or verifier (BaseT) of the quark make(held const&)
template <typename BaseT, typename MakeT>
std::unique_ptr<BaseT> quark_impl_of(std::unique_ptr<held> h, MakeT&& make)
{
    auto out = std::make_unique<bytes>();
    auto it = quark_pipeline(make(*h), *out);
    return std::make_unique<quark_impl<BaseT, decltype(it)>>(std::move(h), std::move(out), std::move(it));
}

template <typename MakeT>
std::unique_ptr<signer_impl> quark_signer(std::unique_ptr<held> h, MakeT&& make)
{
    return quark_impl_of<signer_impl>(std::move(h), std::forward<MakeT>(make));
}

template <typename MakeT>
std::unique_ptr<verifier_impl> quark_verifier(std::unique_ptr<held> h, MakeT&& make)
{
    return quark_impl_of<verifier_impl>(std::move(h), std::forward<MakeT>(make));
}

// a hash of the message, then a function of the digest
class digest_signer final : public signer_impl
{
public:
    digest_signer(std::unique_ptr<hash_state> h, std::function<bytes(cspan)> sign) : h_{ std::move(h) }, sign_{ std::move(sign) } {}
    void update(cspan d) override { h_->input(d); }
    bytes finish() override { bytes d = h_->digest(); return sign_(d); }

private:
    std::unique_ptr<hash_state> h_;
    std::function<bytes(cspan)> sign_;
};

class digest_verifier final : public verifier_impl
{
public:
    digest_verifier(std::unique_ptr<hash_state> h, std::function<bool(cspan)> verify) : h_{ std::move(h) }, verify_{ std::move(verify) } {}
    void update(cspan d) override { h_->input(d); }
    bool finish() override { bytes d = h_->digest(); return verify_(d); }

private:
    std::unique_ptr<hash_state> h_;
    std::function<bool(cspan)> verify_;
};

}

// a signature as a stream: update() with the pieces of the message, then finish() once
class any_signer
{
public:
    any_signer() = default;
    any_signer(std::string algorithm, std::unique_ptr<any_pubkey_detail::signer_impl> impl) noexcept
        : algorithm_{ std::move(algorithm) }, impl_{ std::move(impl) }
    {}

    void update(std::span<const unsigned char> data)
    {
        check();
        impl_->update(data);
    }

    std::vector<unsigned char> finish()
    {
        check();
        auto impl = std::move(impl_);
        return impl->finish();
    }

private:
    void check() const
    {
        if (!impl_) throw std::logic_error("any_signer: no signature in progress (finished or not made)");
    }

    std::string algorithm_;
    std::unique_ptr<any_pubkey_detail::signer_impl> impl_;
};

// a verification as a stream: update() with the pieces of the message, then finish() once; it throws
// signature_verification_failed when the signature does not match
class any_verifier
{
public:
    any_verifier() = default;
    any_verifier(std::string algorithm, std::unique_ptr<any_pubkey_detail::verifier_impl> impl) noexcept
        : algorithm_{ std::move(algorithm) }, impl_{ std::move(impl) }
    {}

    void update(std::span<const unsigned char> data)
    {
        check();
        impl_->update(data);
    }

    void finish()
    {
        check();
        auto impl = std::move(impl_);
        bool ok = false;
        try {
            ok = impl->finish();
        } catch (signature_verification_failed const&) {
            // of the typed verification: named by the key type below
        } catch (std::invalid_argument const&) {
            // the key and the options were checked when the verifier was made: the signature is not one of the key
        }
        if (!ok) throw signature_verification_failed(algorithm_ + ": signature verification failed");
    }

private:
    void check() const
    {
        if (!impl_) throw std::logic_error("any_verifier: no verification in progress (finished or not made)");
    }

    std::string algorithm_;
    std::unique_ptr<any_pubkey_detail::verifier_impl> impl_;
};

namespace any_pubkey_detail {

using any_key_detail::is_rfc8410;
using any_key_detail::is_ec;
using any_key_detail::is_gost;
using any_key_detail::is_ml_kem;
using any_key_detail::is_ml_dsa;
using any_key_detail::is_slh;
using any_key_detail::is_composite;
using any_key_detail::is_rsa;
using any_key_detail::with_tag;
using any_key_detail::ffc_kind;
using any_key_detail::public_of;

#if DATAFORGE_ANY_KEY_BIGINT
inline constexpr bool bigint = true;
#else
inline constexpr bool bigint = false;
#endif

[[noreturn]] inline void no_bigint(std::string_view algorithm)
{
    fail(algorithm, "the operation needs C++23 and numetron");
}

template <typename T>
constexpr bool needs_bigint() noexcept
{
    if constexpr (is_rsa<T>) return true;
    else if constexpr (is_composite<T>) return composite_detail::is_rsa<typename T::part_type>;
    else return false;
}

template <typename T>
constexpr unsigned operations_of() noexcept
{
    constexpr unsigned sv = op(key_operation::sign) | op(key_operation::verify);
    constexpr unsigned ed = op(key_operation::encrypt) | op(key_operation::decrypt);
    constexpr unsigned kem = op(key_operation::encapsulate) | op(key_operation::decapsulate);
    constexpr unsigned ag = op(key_operation::agree);
    if constexpr (needs_bigint<T>() && !bigint) return 0;
    else if constexpr (std::is_same_v<T, x25519_key_t>) return ag | ed;
    else if constexpr (std::is_same_v<T, x448_key_t>) return ag;
    else if constexpr (std::is_same_v<T, ed25519_key_t> || std::is_same_v<T, ed448_key_t>) return sv;
    else if constexpr (std::is_same_v<T, sm2_key_t>) return sv | ed;
    else if constexpr (is_ec<T> || is_gost<T>) return sv | ag;
    else if constexpr (is_rsa<T>) return sv | ed | kem;
    else if constexpr (is_ml_kem<T> || std::is_same_v<T, xwing_t>) return kem;
    else if constexpr (is_ml_dsa<T> || is_slh<T>) return sv;
    else {
        static_assert(is_composite<T>);
        return T::is_kem ? kem : sv;
    }
}

inline unsigned operations(std::string_view algorithm)
{
    kind k;
    if (ffc_kind(algorithm, k)) {
        if constexpr (!bigint) return 0;
        return k == kind::dsa ? op(key_operation::sign) | op(key_operation::verify) : op(key_operation::agree);
    }
    unsigned r = 0;
    if (!with_tag(algorithm, [&](auto tag) { r = operations_of<decltype(tag)>(); })) any_key_detail::fail_unknown(algorithm);
    return r;
}

inline void require(std::string_view algorithm, key_operation o, const char* what)
{
    if (!(operations(algorithm) & op(o))) {
        if (!bigint && (algorithm == "rsa" || algorithm == "dsa" || algorithm == "dh" || algorithm == "dhx" ||
            algorithm.find("rsa") != std::string_view::npos)) no_bigint(algorithm);
        fail(algorithm, std::string("this key type does not ") + what);
    }
}

// ---- the options of the signatures

enum class sig_kind { ecdsa, dsa, rsa, eddsa, sm2, gost, ml_dsa, slh_dsa, composite };

inline sig_kind sig_kind_of(std::string_view algorithm)
{
    if (algorithm == "dsa") return sig_kind::dsa;
    sig_kind r{};
    with_tag(algorithm, [&](auto tag) {
        using T = decltype(tag);
        if constexpr (std::is_same_v<T, sm2_key_t>) r = sig_kind::sm2;
        else if constexpr (is_ec<T>) r = sig_kind::ecdsa;
        else if constexpr (is_gost<T>) r = sig_kind::gost;
        else if constexpr (is_rsa<T>) r = sig_kind::rsa;
        else if constexpr (std::is_same_v<T, ed25519_key_t> || std::is_same_v<T, ed448_key_t>) r = sig_kind::eddsa;
        else if constexpr (is_ml_dsa<T>) r = sig_kind::ml_dsa;
        else if constexpr (is_slh<T>) r = sig_kind::slh_dsa;
        else if constexpr (is_composite<T>) r = sig_kind::composite;
    });
    return r;
}

// the scheme, checked; the default if empty
inline std::string_view sig_scheme(std::string_view algorithm, sig_kind k, std::string_view s)
{
    switch (k) {
    case sig_kind::rsa:
        if (s.empty()) return "pkcs1";
        if (s == "pkcs1" || s == "pss") return s;
        fail(algorithm, "an unknown signature scheme (pkcs1 or pss expected)");
    case sig_kind::eddsa:
        if (s.empty()) return "pure";
        if (s == "pure" || s == "ctx" || s == "ph") return s;
        fail(algorithm, "an unknown signature scheme (pure, ctx or ph expected)");
    case sig_kind::ml_dsa: case sig_kind::slh_dsa:
        if (s.empty()) return "pure";
        if (s == "pure" || s == "hash") return s;
        fail(algorithm, "an unknown signature scheme (pure or hash expected)");
    default:
        if (s.empty()) return s;
        fail(algorithm, "the key type has no signature schemes");
    }
}

inline bool takes_hash(sig_kind k, std::string_view scheme) noexcept
{
    return k == sig_kind::ecdsa || k == sig_kind::dsa || k == sig_kind::rsa ||
        ((k == sig_kind::ml_dsa || k == sig_kind::slh_dsa) && scheme == "hash");
}

inline std::span<const std::string_view> hashes_of(sig_kind k, std::string_view scheme) noexcept
{
    if (!takes_hash(k, scheme)) return {};
    if (k == sig_kind::ml_dsa || k == sig_kind::slh_dsa) return prehash_hashes;
    return classic_hashes;
}

inline std::string_view default_hash(std::string_view algorithm)
{
    if (algorithm == "rsa" || algorithm == "dsa") return "sha256";
    std::string_view r;
    with_tag(algorithm, [&](auto tag) {
        using T = decltype(tag);
        if constexpr (std::is_same_v<T, sm2_key_t>) {
        } else if constexpr (is_ec<T>) {
            const unsigned bits = any_key_detail::row_of(T::name)->bits;
            r = bits <= 224 ? "sha224" : bits <= 256 ? "sha256" : bits <= 384 ? "sha384" : "sha512";
        } else if constexpr (is_ml_dsa<T>) {
            r = "sha512";
        } else if constexpr (is_slh<T>) {
            const std::string_view n = T::name;
            // not `small`: a macro of the Windows SDK (rpcndr.h)
            const bool shake = n.find("shake") != std::string_view::npos, level1 = n.find("128") != std::string_view::npos;
            r = shake ? (level1 ? "shake128" : "shake256") : (level1 ? "sha256" : "sha512");
        }
    });
    return r;
}

struct sig_settings
{
    sig_kind kind;
    std::string_view scheme, hash;
};

// the options checked against the type; the defaults filled in
inline sig_settings check_signature_options(std::string_view algorithm, signature_options const& o)
{
    sig_settings s;
    s.kind = sig_kind_of(algorithm);
    s.scheme = sig_scheme(algorithm, s.kind, o.scheme);
    if (takes_hash(s.kind, s.scheme)) {
        s.hash = o.hash.empty() ? default_hash(algorithm) : o.hash;
        const auto list = hashes_of(s.kind, s.scheme);
        if (std::find(list.begin(), list.end(), s.hash) == list.end()) {
            fail(algorithm, "the hash " + std::string(s.hash) + " is not one of this signature");
        }
    } else if (!o.hash.empty()) {
        fail(algorithm, "the hash of this signature is fixed (no hash option)");
    }
    switch (s.kind) {
    case sig_kind::ecdsa: case sig_kind::dsa: case sig_kind::sm2:
        if (!o.format.empty() && o.format != "der" && o.format != "raw") fail(algorithm, "an unknown signature format (der or raw expected)");
        break;
    case sig_kind::gost:
        if (!o.format.empty() && o.format != "s_r" && o.format != "r_s") fail(algorithm, "an unknown signature format (s_r or r_s expected)");
        break;
    default:
        if (!o.format.empty()) fail(algorithm, "the key type has no signature formats");
    }
    const bool takes_context = s.kind == sig_kind::eddsa || s.kind == sig_kind::ml_dsa || s.kind == sig_kind::slh_dsa ||
        s.kind == sig_kind::composite;
    if (!o.context.empty() && !takes_context) fail(algorithm, "the signature takes no context");
    if (o.context.size() > 255) fail(algorithm, "the context is longer than 255 bytes");
    if (!o.context.empty() && algorithm == "ed25519" && s.scheme == "pure") fail(algorithm, "a context needs the scheme ctx or ph");
    if (o.id && s.kind != sig_kind::sm2) fail(algorithm, "only SM2 takes a user ID");
    if (o.salt_length != size_t(-1) && !(s.kind == sig_kind::rsa && s.scheme == "pss")) fail(algorithm, "only PSS takes a salt length");
    if (o.deterministic && (s.kind == sig_kind::gost || s.kind == sig_kind::sm2 || (s.kind == sig_kind::rsa && s.scheme == "pss" && o.salt_length != 0))) {
        fail(algorithm, "the signature is randomized (no deterministic variant)");
    }
    return s;
}

inline eddsa_variant eddsa_variant_of(std::string_view algorithm, std::string_view scheme)
{
    if (scheme == "ph") return eddsa_variant::ph;
    if (algorithm == "ed448" || scheme == "pure") return eddsa_variant::pure; // Ed448: the context is always there
    return eddsa_variant::ctx;
}

inline ecdsa_signature_format ecdsa_format(std::string_view f) { return f == "raw" ? ecdsa_signature_format::raw : ecdsa_signature_format::der; }
inline sm2_signature_format sm2_format(std::string_view f) { return f == "raw" ? sm2_signature_format::raw : sm2_signature_format::der; }
inline gost_signature_format gost_format(std::string_view f) { return f == "r_s" ? gost_signature_format::r_s : gost_signature_format::s_r; }

inline std::unique_ptr<held> hold(cspan key, signature_options const& o, cspan signature = {})
{
    auto h = std::make_unique<held>();
    h->key = secret_bytes{ key };
    h->signature.assign(signature.begin(), signature.end());
    h->context.assign(o.context.begin(), o.context.end());
    if (!o.id) {
        h->id.assign(sm2_default_id.begin(), sm2_default_id.end());
    } else {
        h->id.assign(o.id->begin(), o.id->end());
    }
    return h;
}

inline bytes vec(cspan s) { return bytes(s.begin(), s.end()); }

// ---- signers

template <typename T>
std::unique_ptr<signer_impl> typed_signer(key_info const& key, sig_settings const& s, signature_options const& o)
{
    const cspan priv = key.private_key;
    if constexpr (std::is_same_v<T, ed25519_key_t> || std::is_same_v<T, ed448_key_t>) {
        using traits = std::conditional_t<std::is_same_v<T, ed25519_key_t>, eddsa_detail::ed25519_traits, eddsa_detail::ed448_traits>;
        const eddsa_variant v = eddsa_variant_of(key.algorithm, s.scheme);
        eddsa_detail::check_params<traits>(v, o.context);
        (void)eddsa_detail::expand<traits>(priv);
        if (v == eddsa_variant::ph) {
            return std::make_unique<digest_signer>(std::make_unique<eddsa_hash_state<traits>>(),
                [k = secret_bytes{ priv }, ctx = vec(o.context)](cspan ph) {
                    return eddsa_detail::sign_representative<traits>(eddsa_detail::expand<traits>(k.b), eddsa_variant::ph, ctx, ph);
                });
        }
        return quark_signer(hold(priv, o), [v](held const& h) {
            if constexpr (std::is_same_v<T, ed25519_key_t>) return ed25519_sign(h.key.b, v, h.context);
            else return ed448_sign(h.key.b, v, h.context);
        });
    } else if constexpr (std::is_same_v<T, sm2_key_t>) {
        return quark_signer(hold(priv, o), [f = sm2_format(o.format), rng = o.rng](held const& h) {
            return sm2_sign(h.key.b, cspan{ h.id }, f, rng);
        });
    } else if constexpr (is_ec<T>) {
        (void)ecdsa_detail::private_scalar<T>(T::curve(), priv);
        std::unique_ptr<signer_impl> r;
        with_classic_hash(s.hash, [&](auto const& hash) {
            r = std::make_unique<digest_signer>(hash_state_of(hash), [k = secret_bytes{ priv }, hash, f = ecdsa_format(o.format)](cspan d) {
                return ecdsa_sign_digest(T{}, k.b, d, hash, f);
            });
        });
        return r;
    } else if constexpr (is_gost<T>) {
        return quark_signer(hold(priv, o), [f = gost_format(o.format), rng = o.rng](held const& h) {
            return gost_sign(T{}, h.key.b, f, rng);
        });
    } else if constexpr (is_rsa<T>) {
#if DATAFORGE_ANY_KEY_BIGINT
        (void)rsa_detail::load_private(priv);
        rsa_signature_options ro;
        ro.scheme = s.scheme == "pss" ? rsa_signature_scheme::pss : rsa_signature_scheme::pkcs1_v15;
        ro.salt_length = o.salt_length;
        ro.progress = o.progress;
        std::unique_ptr<signer_impl> r;
        with_classic_hash(s.hash, [&](auto const& hash) {
            r = std::make_unique<digest_signer>(hash_state_of(hash), [k = secret_bytes{ priv }, hash, ro, rng = o.rng](cspan d) {
                return rsa_sign_digest(k.b, d, hash, ro, rng);
            });
        });
        return r;
#else
        no_bigint(key.algorithm);
#endif
    } else if constexpr (is_ml_dsa<T>) {
        ml_dsa_options mo{ vec(o.context), o.deterministic };
        (void)ml_dsa_detail::load_private<T>(priv);
        if (s.scheme == "pure") {
            return quark_signer(hold(priv, o), [mo, rng = o.rng](held const& h) { return ml_dsa_sign(T{}, h.key.b, mo, rng); });
        }
        std::unique_ptr<signer_impl> r;
        with_prehash_hash(s.hash, [&](auto const& hash) {
            r = std::make_unique<digest_signer>(hash_state_of(hash), [k = secret_bytes{ priv }, hash, mo, rng = o.rng](cspan d) {
                return hash_ml_dsa_sign_digest(T{}, k.b, d, hash, mo, rng);
            });
        });
        return r;
    } else if constexpr (is_slh<T>) {
        slh_dsa_options so{ vec(o.context), o.deterministic, o.progress };
        (void)key_traits<T>::public_of(priv);
        if (s.scheme == "pure") {
            return quark_signer(hold(priv, o), [so, rng = o.rng](held const& h) { return slh_dsa_sign(T{}, h.key.b, so, rng); });
        }
        std::unique_ptr<signer_impl> r;
        with_prehash_hash(s.hash, [&](auto const& hash) {
            r = std::make_unique<digest_signer>(hash_state_of(hash), [k = secret_bytes{ priv }, hash, so, rng = o.rng](cspan d) {
                return hash_slh_dsa_sign_digest(T{}, k.b, d, hash, so, rng);
            });
        });
        return r;
    } else if constexpr (composite_detail::CompositeSigType<T>) {
        if constexpr (needs_bigint<T>() && !bigint) {
            no_bigint(key.algorithm);
        } else {
            composite_signature_options co{ vec(o.context), o.deterministic, o.progress };
            return quark_signer(hold(priv, o), [co, rng = o.rng](held const& h) { return composite_sign(T{}, h.key.b, co, rng); });
        }
    } else {
        fail(key.algorithm, "this key type does not sign");
    }
}

// the public key of a key (public or private), checked
template <typename T>
bytes checked_public(key_info const& key)
{
    if constexpr (needs_bigint<T>() && !bigint) {
        no_bigint(key.algorithm);
    } else {
        bytes p = public_of<T>(key);
        (void)key_traits<T>::canonical_public(p);
        return p;
    }
}

template <typename T>
std::unique_ptr<verifier_impl> typed_verifier(key_info const& key, cspan signature, sig_settings const& s, signature_options const& o)
{
    const bytes pub = checked_public<T>(key);
    if constexpr (std::is_same_v<T, ed25519_key_t> || std::is_same_v<T, ed448_key_t>) {
        using traits = std::conditional_t<std::is_same_v<T, ed25519_key_t>, eddsa_detail::ed25519_traits, eddsa_detail::ed448_traits>;
        const eddsa_variant v = eddsa_variant_of(key.algorithm, s.scheme);
        eddsa_detail::check_params<traits>(v, o.context);
        return quark_verifier(hold(pub, o, signature), [v](held const& h) {
            if constexpr (std::is_same_v<T, ed25519_key_t>) return ed25519_verify(h.key.b, h.signature, v, h.context);
            else return ed448_verify(h.key.b, h.signature, v, h.context);
        });
    } else if constexpr (std::is_same_v<T, sm2_key_t>) {
        return quark_verifier(hold(pub, o, signature), [f = sm2_format(o.format)](held const& h) {
            return sm2_verify(h.key.b, h.signature, cspan{ h.id }, f);
        });
    } else if constexpr (is_ec<T>) {
        std::unique_ptr<verifier_impl> r;
        with_classic_hash(s.hash, [&](auto const& hash) {
            r = std::make_unique<digest_verifier>(hash_state_of(hash), [pub, sig = vec(signature), f = ecdsa_format(o.format)](cspan d) {
                return ecdsa_verify_digest(T{}, pub, d, sig, f);
            });
        });
        return r;
    } else if constexpr (is_gost<T>) {
        return quark_verifier(hold(pub, o, signature), [f = gost_format(o.format)](held const& h) {
            return gost_verify(T{}, h.key.b, h.signature, f);
        });
    } else if constexpr (is_rsa<T>) {
#if DATAFORGE_ANY_KEY_BIGINT
        rsa_signature_options ro;
        ro.scheme = s.scheme == "pss" ? rsa_signature_scheme::pss : rsa_signature_scheme::pkcs1_v15;
        ro.salt_length = o.salt_length;
        std::unique_ptr<verifier_impl> r;
        with_classic_hash(s.hash, [&](auto const& hash) {
            r = std::make_unique<digest_verifier>(hash_state_of(hash), [pub, sig = vec(signature), hash, ro](cspan d) {
                return rsa_verify_digest(pub, d, sig, hash, ro);
            });
        });
        return r;
#else
        no_bigint(key.algorithm);
#endif
    } else if constexpr (is_ml_dsa<T>) {
        ml_dsa_options mo{ vec(o.context), false };
        if (s.scheme == "pure") {
            return quark_verifier(hold(pub, o, signature), [mo](held const& h) { return ml_dsa_verify(T{}, h.key.b, h.signature, mo); });
        }
        std::unique_ptr<verifier_impl> r;
        with_prehash_hash(s.hash, [&](auto const& hash) {
            r = std::make_unique<digest_verifier>(hash_state_of(hash), [pub, sig = vec(signature), hash, mo](cspan d) {
                return hash_ml_dsa_verify_digest(T{}, pub, d, sig, hash, mo);
            });
        });
        return r;
    } else if constexpr (is_slh<T>) {
        slh_dsa_options so{ vec(o.context), false, {} };
        if (s.scheme == "pure") {
            return quark_verifier(hold(pub, o, signature), [so](held const& h) { return slh_dsa_verify(T{}, h.key.b, h.signature, so); });
        }
        std::unique_ptr<verifier_impl> r;
        with_prehash_hash(s.hash, [&](auto const& hash) {
            r = std::make_unique<digest_verifier>(hash_state_of(hash), [pub, sig = vec(signature), hash, so](cspan d) {
                return hash_slh_dsa_verify_digest(T{}, pub, d, sig, hash, so);
            });
        });
        return r;
    } else if constexpr (composite_detail::CompositeSigType<T>) {
        if constexpr (needs_bigint<T>() && !bigint) {
            no_bigint(key.algorithm);
        } else {
            composite_signature_options co{ vec(o.context), false, {} };
            return quark_verifier(hold(pub, o, signature), [co](held const& h) { return composite_verify(T{}, h.key.b, h.signature, co); });
        }
    } else {
        fail(key.algorithm, "this key type does not verify signatures");
    }
}

#if DATAFORGE_ANY_KEY_BIGINT

inline std::unique_ptr<signer_impl> dsa_signer(key_info const& key, sig_settings const& s, signature_options const& o)
{
    const dsa_params params = dsa_params_from_der(key.parameters);
    (void)dsa_detail::private_value(dsa_detail::load(params), key.private_key);
    std::unique_ptr<signer_impl> r;
    with_classic_hash(s.hash, [&](auto const& hash) {
        r = std::make_unique<digest_signer>(hash_state_of(hash), [params, k = secret_bytes{ key.private_key }, hash,
            f = o.format == "raw" ? dsa_signature_format::raw : dsa_signature_format::der](cspan d) {
            return dsa_sign_digest(params, k.b, d, hash, f);
        });
    });
    return r;
}

inline std::unique_ptr<verifier_impl> dsa_verifier(key_info const& key, cspan signature, sig_settings const& s, signature_options const& o)
{
    const dsa_params params = dsa_params_from_der(key.parameters);
    const bytes y = any_key_detail::ffc_public(key, kind::dsa);
    (void)dsa_detail::public_value(dsa_detail::load(params), y);
    std::unique_ptr<verifier_impl> r;
    with_classic_hash(s.hash, [&](auto const& hash) {
        r = std::make_unique<digest_verifier>(hash_state_of(hash), [params, y, sig = vec(signature),
            f = o.format == "raw" ? dsa_signature_format::raw : dsa_signature_format::der](cspan d) {
            return dsa_verify_digest(params, y, d, sig, f);
        });
    });
    return r;
}

#endif

}

// ---- what a key type can do

// a mask of key_operation for a name of key_types() (or "dsa", "dh", "dhx"); std::invalid_argument if unknown
inline unsigned key_operations(std::string_view algorithm)
{
    return any_pubkey_detail::operations(algorithm);
}

// the names of the hashes the signature of the type takes (with the scheme: "hash" for ML-DSA, SLH-DSA); empty if
// the hash is fixed (EdDSA, GOST, SM2, ML-DSA, SLH-DSA, composite)
inline std::span<const std::string_view> signature_hashes(std::string_view algorithm, std::string_view scheme = {})
{
    using namespace any_pubkey_detail;
    require(algorithm, key_operation::verify, "sign");
    const sig_kind k = sig_kind_of(algorithm);
    return hashes_of(k, sig_scheme(algorithm, k, scheme));
}

// the hash a signature takes by default: P-256 sha256, P-384 sha384, P-521 sha512, RSA and DSA sha256, ML-DSA
// sha512, SLH-DSA by its set (SHA2-128: sha256, SHAKE-128: shake128, ...); empty if the hash is fixed
inline std::string_view default_signature_hash(std::string_view algorithm)
{
    any_pubkey_detail::require(algorithm, key_operation::verify, "sign");
    return any_pubkey_detail::default_hash(algorithm);
}

// the same for a key: DSA by its q (160 bits: sha1, 224: sha224, 256: sha256)
inline std::string_view default_signature_hash(key_info const& key)
{
    if (key.algorithm == "dsa") {
        any_pubkey_detail::require(key.algorithm, key_operation::verify, "sign");
        const auto v = any_key_detail::ffc_params(key, any_key_detail::kind::dsa);
        size_t q = v.q.size();
        for (auto c : v.q) { if (c) break; --q; }
        return q <= 20 ? "sha1" : q <= 28 ? "sha224" : "sha256";
    }
    return default_signature_hash(key.algorithm);
}

// whether the signer keeps the message until finish() (EdDSA pure and ctx, SLH-DSA pure): the app may limit the input
inline bool signer_collects_message(std::string_view algorithm, signature_options const& options = {})
{
    using namespace any_pubkey_detail;
    require(algorithm, key_operation::sign, "sign");
    const sig_kind k = sig_kind_of(algorithm);
    const std::string_view s = sig_scheme(algorithm, k, options.scheme);
    return (k == sig_kind::eddsa && s != "ph") || (k == sig_kind::slh_dsa && s == "pure");
}

// ---- signatures

// a signer with a private key
inline any_signer make_signer(key_info const& private_key, signature_options const& options = {})
{
    using namespace any_pubkey_detail;
    const std::string_view a = private_key.algorithm;
    require(a, key_operation::sign, "sign");
    const sig_settings s = check_signature_options(a, options);
    if (private_key.private_key.empty()) fail(a, "a private key is needed to sign");
    std::unique_ptr<signer_impl> impl;
    if (a == "dsa") {
#if DATAFORGE_ANY_KEY_BIGINT
        impl = dsa_signer(private_key, s, options);
#else
        no_bigint(a);
#endif
    } else {
        with_tag(a, [&](auto tag) { impl = typed_signer<decltype(tag)>(private_key, s, options); });
    }
    return any_signer{ std::string(a), std::move(impl) };
}

// a verifier with a public key (or a private one: its public key); the signature is copied
inline any_verifier make_verifier(key_info const& key, std::span<const unsigned char> signature, signature_options const& options = {})
{
    using namespace any_pubkey_detail;
    const std::string_view a = key.algorithm;
    require(a, key_operation::verify, "verify signatures");
    const sig_settings s = check_signature_options(a, options);
    std::unique_ptr<verifier_impl> impl;
    if (a == "dsa") {
#if DATAFORGE_ANY_KEY_BIGINT
        impl = dsa_verifier(key, signature, s, options);
#else
        no_bigint(a);
#endif
    } else {
        // the key is checked first (std::invalid_argument); what fails after it is the signature
        bool key_checked = false;
        try {
            with_tag(a, [&](auto tag) {
                (void)checked_public<decltype(tag)>(key);
                key_checked = true;
                impl = typed_verifier<decltype(tag)>(key, signature, s, options);
            });
        } catch (std::invalid_argument const&) {
            if (!key_checked) throw;
            throw signature_verification_failed(std::string(a) + ": signature verification failed");
        }
    }
    return any_verifier{ std::string(a), std::move(impl) };
}


// ---- encryption

namespace any_pubkey_detail {

enum class enc_kind { rsa_oaep, rsa_pkcs1, sm2, sealed_box };

struct enc_settings
{
    enc_kind kind;
    std::string_view hash, mgf1_hash;
    sm2_ciphertext_format sm2_format = sm2_ciphertext_format::c1c3c2;
};

inline enc_settings check_encryption_options(std::string_view a, encryption_options const& o)
{
    enc_settings s{};
    if (a == "rsa") {
        if (o.scheme.empty() || o.scheme == "oaep") {
            s.kind = enc_kind::rsa_oaep;
            s.hash = o.hash.empty() ? "sha256" : o.hash;
            s.mgf1_hash = o.mgf1_hash.empty() ? s.hash : o.mgf1_hash;
            for (auto h : { s.hash, s.mgf1_hash }) {
                if (std::find(std::begin(classic_hashes), std::end(classic_hashes), h) == std::end(classic_hashes)) {
                    fail(a, "the hash " + std::string(h) + " is not one of OAEP");
                }
            }
            return s;
        }
        if (o.scheme != "pkcs1") fail(a, "an unknown encryption scheme (oaep or pkcs1 expected)");
        s.kind = enc_kind::rsa_pkcs1;
    } else if (a == "sm2") {
        s.kind = enc_kind::sm2;
        if (o.scheme.empty() || o.scheme == "c1c3c2") s.sm2_format = sm2_ciphertext_format::c1c3c2;
        else if (o.scheme == "c1c2c3") s.sm2_format = sm2_ciphertext_format::c1c2c3;
        else if (o.scheme == "der") s.sm2_format = sm2_ciphertext_format::der;
        else fail(a, "an unknown ciphertext format (c1c3c2, c1c2c3 or der expected)");
    } else {
        s.kind = enc_kind::sealed_box;
        if (!o.scheme.empty() && o.scheme != "sealed-box") fail(a, "an unknown encryption scheme (sealed-box expected)");
    }
    if (!o.hash.empty() || !o.mgf1_hash.empty() || !o.label.empty()) fail(a, "only OAEP takes a hash and a label");
    return s;
}

#if DATAFORGE_ANY_KEY_BIGINT
// calls f(the OAEP padding)
template <typename F>
void with_oaep(enc_settings const& s, cspan label, F&& f)
{
    with_classic_hash(s.hash, [&](auto const& h) {
        with_classic_hash(s.mgf1_hash, [&](auto const& m) { f(rsa_oaep(h, m, label)); });
    });
}
#endif

}

// encrypts with a public key (or a private one: its public key): RSA, SM2, X25519 (a sealed box)
inline std::vector<unsigned char> public_encrypt(key_info const& key, std::span<const unsigned char> plaintext,
    encryption_options const& options = {})
{
    using namespace any_pubkey_detail;
    const std::string_view a = key.algorithm;
    require(a, key_operation::encrypt, "encrypt");
    const enc_settings s = check_encryption_options(a, options);
    if (s.kind == enc_kind::sm2) {
        return sm2_encrypt_message(checked_public<sm2_key_t>(key), plaintext, s.sm2_format, options.rng);
    }
    if (s.kind == enc_kind::sealed_box) {
        return crypto_box_seal(plaintext, checked_public<x25519_key_t>(key), options.rng);
    }
#if DATAFORGE_ANY_KEY_BIGINT
    const bytes pub = checked_public<rsa_key_t>(key);
    if (s.kind == enc_kind::rsa_pkcs1) return rsa_encrypt(pub, plaintext, rsa_pkcs1_v15_encryption, options.rng);
    bytes r;
    with_oaep(s, options.label, [&](auto const& padding) { r = rsa_encrypt(pub, plaintext, padding, options.rng); });
    return r;
#else
    no_bigint(a);
#endif
}

// decrypts with a private key; a ciphertext that does not decrypt throws std::runtime_error
inline std::vector<unsigned char> private_decrypt(key_info const& private_key, std::span<const unsigned char> ciphertext,
    encryption_options const& options = {})
{
    using namespace any_pubkey_detail;
    const std::string_view a = private_key.algorithm;
    require(a, key_operation::decrypt, "decrypt");
    const enc_settings s = check_encryption_options(a, options);
    if (private_key.private_key.empty()) fail(a, "a private key is needed to decrypt");
    const cspan k = private_key.private_key;
    if (s.kind == enc_kind::sm2) return sm2_decrypt_message(k, ciphertext, s.sm2_format);
    if (s.kind == enc_kind::sealed_box) return crypto_box_seal_open(ciphertext, checked_public<x25519_key_t>(private_key), k);
#if DATAFORGE_ANY_KEY_BIGINT
    if (s.kind == enc_kind::rsa_pkcs1) return rsa_decrypt(k, ciphertext, rsa_pkcs1_v15_encryption, options.progress);
    bytes r;
    with_oaep(s, options.label, [&](auto const& padding) { r = rsa_decrypt(k, ciphertext, padding, options.progress); });
    return r;
#else
    no_bigint(a);
#endif
}

// the longest plaintext: RSA's limit (OAEP: k - 2 hLen - 2, PKCS#1 v1.5: k - 11; 0 if the key is too small); SIZE_MAX
// for SM2 and the sealed box
inline size_t max_plaintext_size(key_info const& key, encryption_options const& options = {})
{
    using namespace any_pubkey_detail;
    const std::string_view a = key.algorithm;
    require(a, key_operation::encrypt, "encrypt");
    const enc_settings s = check_encryption_options(a, options);
    if (s.kind == enc_kind::sm2 || s.kind == enc_kind::sealed_box) return (std::numeric_limits<size_t>::max)();
#if DATAFORGE_ANY_KEY_BIGINT
    const size_t k = (rsa_key_bits(checked_public<rsa_key_t>(key)) + 7) / 8;
    const size_t overhead = s.kind == enc_kind::rsa_pkcs1 ? 11 : 2 * hash_size(s.hash) + 2;
    return k > overhead ? k - overhead : 0;
#else
    no_bigint(a);
#endif
}

// ---- key agreement

namespace any_pubkey_detail {

#if DATAFORGE_ANY_KEY_BIGINT
inline cspan trimmed(cspan v) noexcept
{
    while (!v.empty() && v.front() == 0) v = v.subspan(1);
    return v;
}

inline bool same_int(cspan a, cspan b) noexcept
{
    a = trimmed(a);
    b = trimmed(b);
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}

inline bytes dh_agree(key_info const& key, kind k, key_info const& peer)
{
    kind pk;
    if (!ffc_kind(peer.algorithm, pk) || pk == kind::dsa) fail(key.algorithm, "the peer key is of another type (" + peer.algorithm + ")");
    const auto v = any_key_detail::ffc_params(key, k), pv = any_key_detail::ffc_params(peer, pk);
    if (!same_int(v.p, pv.p) || !same_int(v.g, pv.g) || (!v.q.empty() && !pv.q.empty() && !same_int(v.q, pv.q))) {
        fail(key.algorithm, "the peer key has other domain parameters");
    }
    const bytes y = any_key_detail::ffc_public(peer, pk);
    return dh_shared_secret(dh_params_from_der(key.parameters, k == kind::dhx), key.private_key, y);
}
#endif

}

// the raw shared secret of a private key and the peer's key (public, or private: its public key): ECDH (the
// x-coordinate), X25519, X448, DH / DHX (the size of p), GOST VKO (32 or 64 bytes)
inline std::vector<unsigned char> agree(key_info const& private_key, key_info const& peer, agreement_options const& options = {})
{
    using namespace any_pubkey_detail;
    const std::string_view a = private_key.algorithm;
    if (a == "sm2") fail(a, "SM2 keys take the SM2 key exchange (sm2_key_exchange of sm2.hpp), not a plain ECDH");
    require(a, key_operation::agree, "agree on keys");
    if (private_key.private_key.empty()) fail(a, "a private key is needed to agree on a key");
    const bool gost_type = any_key_detail::row_of(a) && any_key_detail::row_of(a)->family == "GOST";
    if (!gost_type && (!options.ukm.empty() || !options.variant.empty())) fail(a, "only GOST VKO takes a UKM and a variant");
    if (gost_type && !options.variant.empty() && options.variant != "vko256" && options.variant != "vko512") {
        fail(a, "an unknown VKO variant (vko256 or vko512 expected)");
    }
    kind k;
    if (ffc_kind(a, k)) {
#if DATAFORGE_ANY_KEY_BIGINT
        return dh_agree(private_key, k, peer);
#else
        no_bigint(a);
#endif
    }
    if (peer.algorithm != a) fail(a, "the peer key is of another type (" + peer.algorithm + ")");
    bytes r;
    with_tag(a, [&](auto tag) {
        using T = decltype(tag);
        if constexpr (std::is_same_v<T, x25519_key_t>) {
            auto z = x25519(private_key.private_key, checked_public<T>(peer));
            r.assign(z.begin(), z.end());
            std::fill(z.begin(), z.end(), static_cast<unsigned char>(0));
        } else if constexpr (std::is_same_v<T, x448_key_t>) {
            auto z = x448(private_key.private_key, checked_public<T>(peer));
            r.assign(z.begin(), z.end());
            std::fill(z.begin(), z.end(), static_cast<unsigned char>(0));
        } else if constexpr (std::is_same_v<T, sm2_key_t>) {
        } else if constexpr (is_ec<T>) {
            r = ecdh(T{}, private_key.private_key, checked_public<T>(peer));
        } else if constexpr (is_gost<T>) {
            r = gost_vko(T{}, private_key.private_key, checked_public<T>(peer), options.ukm, options.variant == "vko512" ? 512 : 256);
        }
    });
    return r;
}

// ---- key encapsulation

namespace any_pubkey_detail {

inline void check_kem_options(std::string_view a, kem_options const& o)
{
    if (a == "rsa") {
        if (!o.hash.empty() && std::find(std::begin(classic_hashes), std::end(classic_hashes), o.hash) == std::end(classic_hashes)) {
            fail(a, "the hash " + std::string(o.hash) + " is not one of RSA-KEM");
        }
    } else if (!o.hash.empty() || o.key_length) {
        fail(a, "only RSA-KEM takes a hash and a key length");
    }
}

template <typename T>
size_t ciphertext_size(key_info const& key)
{
    if constexpr (is_ml_kem<T>) {
        return T::ciphertext_size;
    } else if constexpr (std::is_same_v<T, xwing_t>) {
        return ml_kem_768_t::ciphertext_size + 32;
    } else if constexpr (is_composite<T>) {
        using part = typename T::part_type;
        if constexpr (composite_detail::is_rsa<part>) return T::ml_output_size + part::bits / 8;
        else if constexpr (part::kind == composite_detail::part_kind::ecdh) return T::ml_output_size + 2 * part::curve_type::curve().coord_size() + 1;
        else return T::ml_output_size + part::public_size;
    } else {
        static_assert(is_rsa<T>);
#if DATAFORGE_ANY_KEY_BIGINT
        return (rsa_key_bits(checked_public<T>(key)) + 7) / 8;
#else
        no_bigint(key.algorithm);
#endif
    }
}

}

// a new shared secret and its ciphertext for the key (public, or private: its public key): ML-KEM, X-Wing, the
// composite ML-KEM, RSA-KEM
inline kem_result encapsulate(key_info const& key, kem_options const& options = {})
{
    using namespace any_pubkey_detail;
    const std::string_view a = key.algorithm;
    require(a, key_operation::encapsulate, "encapsulate keys");
    check_kem_options(a, options);
    kem_result r;
    with_tag(a, [&](auto tag) {
        using T = decltype(tag);
        if constexpr (operations_of<T>() & op(key_operation::encapsulate)) {
            const bytes pub = checked_public<T>(key);
            auto take = [&r](auto&& e) { r.secret = std::move(e.shared_secret); r.ciphertext = std::move(e.ciphertext); };
            if constexpr (is_ml_kem<T>) take(ml_kem_encapsulate(T{}, pub, options.rng));
            else if constexpr (std::is_same_v<T, xwing_t>) take(xwing_encapsulate(pub, options.rng));
            else if constexpr (is_composite<T>) take(composite_kem_encapsulate(T{}, pub, options.rng));
            else if constexpr (is_rsa<T>) {
#if DATAFORGE_ANY_KEY_BIGINT
                with_classic_hash(options.hash.empty() ? "sha256" : options.hash, [&](auto const& h) {
                    take(rsa_kem_encapsulate(pub, h, options.key_length ? options.key_length : 32, rsa_kem_kdf::kdf3, options.rng));
                });
#endif
            }
        }
    });
    return r;
}

// the shared secret of a ciphertext. ML-KEM, X-Wing and the composite ML-KEM give a pseudo-random secret for a
// ciphertext that does not decrypt (implicit rejection); RSA-KEM and the RSA part of a composite throw
// std::runtime_error; a ciphertext of a wrong size throws std::invalid_argument
inline std::vector<unsigned char> decapsulate(key_info const& private_key, std::span<const unsigned char> ciphertext,
    kem_options const& options = {})
{
    using namespace any_pubkey_detail;
    const std::string_view a = private_key.algorithm;
    require(a, key_operation::decapsulate, "decapsulate keys");
    check_kem_options(a, options);
    if (private_key.private_key.empty()) fail(a, "a private key is needed to decapsulate");
    const cspan k = private_key.private_key;
    bytes r;
    with_tag(a, [&](auto tag) {
        using T = decltype(tag);
        if constexpr (operations_of<T>() & op(key_operation::decapsulate)) {
            if constexpr (is_ml_kem<T>) r = ml_kem_decapsulate(T{}, k, ciphertext);
            else if constexpr (std::is_same_v<T, xwing_t>) r = xwing_decapsulate(k, ciphertext);
            else if constexpr (is_composite<T>) r = composite_kem_decapsulate(T{}, k, ciphertext, options.progress);
            else if constexpr (is_rsa<T>) {
#if DATAFORGE_ANY_KEY_BIGINT
                with_classic_hash(options.hash.empty() ? "sha256" : options.hash, [&](auto const& h) {
                    r = rsa_kem_decapsulate(k, ciphertext, h, options.key_length ? options.key_length : 32, rsa_kem_kdf::kdf3,
                        options.progress);
                });
#endif
            }
        }
    });
    return r;
}

// the size of the ciphertext of encapsulate()
inline size_t kem_ciphertext_size(key_info const& key, kem_options const& options = {})
{
    using namespace any_pubkey_detail;
    const std::string_view a = key.algorithm;
    require(a, key_operation::encapsulate, "encapsulate keys");
    check_kem_options(a, options);
    size_t r = 0;
    with_tag(a, [&](auto tag) {
        using T = decltype(tag);
        if constexpr (operations_of<T>() & op(key_operation::encapsulate)) r = ciphertext_size<T>(key);
    });
    return r;
}

}
