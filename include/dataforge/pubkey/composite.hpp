/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The composite algorithms of LAMPS: the composite ML-DSA signatures of RFC 10073 (ML-DSA and RSA, ECDSA, Ed25519
// or Ed448, both signing M' = Prefix || Label || len(ctx) || ctx || PH(M)) and the composite ML-KEM of
// draft-ietf-lamps-pq-composite-kem-24 (ML-KEM and RSA-OAEP, ECDH, X25519 or X448, the secret SHA3-256(mlkemSS ||
// tradSS || tradCT || tradPK || Label)). The type is the first argument:
//
//     auto priv = composite_generate_private_key(mldsa65_ecdsa_p256_sha512);  // the ML-DSA seed || ECPrivateKey
//     auto pub = composite_public_key(mldsa65_ecdsa_p256_sha512, priv);       // the ML-DSA key || the point
//     int8 | composite_sign(mldsa65_ecdsa_p256_sha512, priv)                  // the ML-DSA signature || the ECDSA one
//     int8 | composite_verify(mldsa65_ecdsa_p256_sha512, pub, signature)      // nothing; throws if wrong
//     auto sig = composite_sign_message(mldsa44_ed25519_sha512, priv, msg, { .context = ctx });
//     auto [secret, ct] = composite_kem_encapsulate(mlkem768_x25519_sha3_256, kem_pub);  // 32 bytes
//     auto secret2 = composite_kem_decapsulate(mlkem768_x25519_sha3_256, kem_priv, ct);
//
// The signatures: mldsa44_rsa2048_pss_sha256, mldsa44_rsa2048_pkcs15_sha256, mldsa44_ed25519_sha512,
// mldsa44_ecdsa_p256_sha256, mldsa65_rsa3072_pss_sha512, mldsa65_rsa3072_pkcs15_sha512, mldsa65_rsa4096_pss_sha512,
// mldsa65_rsa4096_pkcs15_sha512, mldsa65_ecdsa_p256_sha512, mldsa65_ecdsa_p384_sha512,
// mldsa65_ecdsa_brainpool_p256r1_sha512, mldsa65_ed25519_sha512, mldsa87_ecdsa_p384_sha512,
// mldsa87_ecdsa_brainpool_p384r1_sha512, mldsa87_ed448_shake256, mldsa87_rsa3072_pss_sha512,
// mldsa87_rsa4096_pss_sha512, mldsa87_ecdsa_p521_sha512. The KEMs: mlkem768_rsa2048_sha3_256,
// mlkem768_rsa3072_sha3_256, mlkem768_rsa4096_sha3_256, mlkem768_x25519_sha3_256, mlkem768_ecdh_p256_sha3_256,
// mlkem768_ecdh_p384_sha3_256, mlkem768_ecdh_brainpool_p256r1_sha3_256, mlkem1024_rsa3072_sha3_256,
// mlkem1024_ecdh_p384_sha3_256, mlkem1024_ecdh_brainpool_p384r1_sha3_256, mlkem1024_x448_sha3_256,
// mlkem1024_ecdh_p521_sha3_256. The types with RSA need C++23 and numetron (rsa.hpp computes with them); the
// others are C++20.
//
// The keys, signatures and ciphertexts are the concatenations of the documents: the ML-DSA seed (32 bytes) or the
// ML-KEM seed d || z (64 bytes), then the traditional private key: the RSAPrivateKey of PKCS#1, an ECPrivateKey
// (RFC 5915) with the curve and without the public key, the raw key of Ed25519, Ed448, X25519, X448; the ML-DSA or
// ML-KEM public key, then the RSAPublicKey, the uncompressed point or the raw key; the ML-DSA signature, then the
// RSA signature, the ECDSA one in DER or the EdDSA one; the ML-KEM ciphertext, then the RSA-OAEP ciphertext or the
// ephemeral public key. keys.hpp puts them into PKCS#8 and SubjectPublicKeyInfo (the OIDs 1.3.6.1.5.5.7.6.37 to
// .66 without parameters).
//
// The signature: the context is at most 255 bytes; ML-DSA is signed with the label as its context, hedged unless
// the options ask for the deterministic one; ECDSA takes the k of RFC 6979, PSS a random salt as long as the
// digest. composite_sign_digest and composite_verify_digest take PH(M) computed elsewhere (RFC 10073 10.5). The
// verification checks both signatures. The KEM: RSA-OAEP with SHA-256 and MGF1-SHA-256 carries 32 random bytes;
// ECDH gives the x-coordinate, X25519 / X448 their secret (an all-zero one throws std::runtime_error); the
// decapsulation computes the traditional public key from the private one. The sizes of the RSA keys are checked
// (2048, 3072, 4096 bits), the ECDH ciphertexts must be uncompressed points, the ML-KEM key passes the check of
// FIPS 203 7.2. Wrong keys throw std::invalid_argument, a failed RSA decryption std::runtime_error. The RSA part reports
// its progress (composite_signature_options::progress, the last parameter of composite_kem_decapsulate; three steps). The composite
// KEM is still a draft: its labels or combiner may change before the RFC. Not constant-time.

#include <span>
#include <string>
#include <type_traits>
#include <vector>

#include "curve25519.hpp"
#include "curve448.hpp"
#include "ecdsa.hpp"
#include "keys.hpp"
#include "ml_dsa.hpp"
#include "ml_kem.hpp"
#include "../hashes/sha2.hpp"
#include "../detail/hashes/digest_generic_pusher.hpp"
#include "../detail/pubkey/errors.hpp"
#include "../detail/pubkey/composite.hpp"
#include "../detail/pubkey/keccak_xof.hpp"
#include "../detail/pubkey/prehash.hpp"
#include "../detail/progress.hpp"

#if __has_include(<numetron/modular.hpp>) && (defined(_MSVC_LANG) ? _MSVC_LANG : __cplusplus) > 202002L
#   define DATAFORGE_COMPOSITE_RSA 1
#   include "rsa.hpp"
#else
#   define DATAFORGE_COMPOSITE_RSA 0
#endif

namespace dataforge {

struct composite_signature_options
{
    std::vector<unsigned char> context; // at most 255 bytes
    bool deterministic = false;         // the deterministic ML-DSA (rnd = 0^32)
    progress_callback progress = {};    // optional: the RSA part (the steps of rsa_signature_options), false cancels
};

struct composite_kem_encapsulation
{
    std::vector<unsigned char> shared_secret; // 32 bytes
    std::vector<unsigned char> ciphertext;
};

namespace composite_detail {

using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;
namespace ck = keys_detail::composite_keys;

template <typename> inline constexpr bool dependent_false = false;

template <typename TagT>
[[noreturn]] void fail(std::string const& what) { throw std::invalid_argument(std::string(TagT::name) + ": " + what); }

inline void wipe(bytes& b) { std::fill(b.begin(), b.end(), static_cast<unsigned char>(0)); }

inline void append(bytes& o, cspan s) { o.insert(o.end(), s.begin(), s.end()); }

inline cspan label_bytes(std::string_view l) { return { reinterpret_cast<const unsigned char*>(l.data()), l.size() }; }

template <typename PartT>
inline constexpr bool is_rsa = PartT::kind == part_kind::rsa_pss || PartT::kind == part_kind::rsa_pkcs15 || PartT::kind == part_kind::rsa_oaep;

template <typename PartT>
inline constexpr bool is_ec = PartT::kind == part_kind::ecdsa || PartT::kind == part_kind::ecdh;

template <typename PartT>
constexpr void require_rsa()
{
#if !DATAFORGE_COMPOSITE_RSA
    static_assert(dependent_false<PartT>, "the composite types with RSA need C++23 and numetron (dataforge/pubkey/rsa.hpp)");
#endif
}

template <hash_id H>
auto& hash_quark()
{
    if constexpr (H == hash_id::sha256) return sha256;
    else if constexpr (H == hash_id::sha384) return sha384;
    else return sha512;
}

inline constexpr size_t prehash_size(hash_id h) { return h == hash_id::sha256 ? 32 : 64; }

// PH of the signature, the message as a stream
template <hash_id H>
class prehasher
{
    static constexpr bool shake = H == hash_id::shake256;
    using hash_qrk_t = cvt_start_quark_t<std::remove_cvref_t<decltype(hash_quark<H == hash_id::shake256 ? hash_id::sha512 : H>())>>;
    using impl_t = std::conditional_t<shake, keccak_xof_detail::keccak, pubkey_prehash_detail::hasher<hash_qrk_t>>;

public:
    prehasher() : h_{ make() } {}
    void input(const void* p, size_t n)
    {
        if constexpr (shake) h_.absorb(cspan{ static_cast<const unsigned char*>(p), n });
        else h_.input(p, n);
    }
    bytes digest()
    {
        if constexpr (shake) return h_.squeeze(64);
        else return h_.digest();
    }
    void reset() { h_ = make(); }

private:
    static impl_t make()
    {
        if constexpr (shake) return keccak_xof_detail::shake256();
        else return impl_t{ as_start(hash_quark<H>()) };
    }

    impl_t h_;
};

inline constexpr unsigned char prefix[32] = {
    'C', 'o', 'm', 'p', 'o', 's', 'i', 't', 'e', 'A', 'l', 'g', 'o', 'r', 'i', 't', 'h', 'm',
    'S', 'i', 'g', 'n', 'a', 't', 'u', 'r', 'e', 's', '2', '0', '2', '5' };

template <typename TagT>
void check_context(cspan ctx)
{
    if (ctx.size() > 255) fail<TagT>("the context is longer than 255 bytes");
}

// M' = Prefix || Label || len(ctx) || ctx || PH(M)
template <typename TagT>
bytes representative(cspan ph, cspan ctx)
{
    bytes m(prefix, prefix + sizeof(prefix));
    append(m, label_bytes(TagT::label));
    m.push_back(static_cast<unsigned char>(ctx.size()));
    append(m, ctx);
    append(m, ph);
    return m;
}

// the traditional parts

template <typename PartT>
bytes part_generate(pubkey_random const& rng, [[maybe_unused]] progress_callback const& progress)
{
    if constexpr (is_rsa<PartT>) {
        require_rsa<PartT>();
#if DATAFORGE_COMPOSITE_RSA
        return rsa_generate_private_key(PartT::bits, rng, 65537, progress);
#endif
    } else if constexpr (is_ec<PartT>) {
        using curve = typename PartT::curve_type;
        bytes d = ec_generate_private_key(curve{}, rng);
        bytes k = ck::ec_private_key<curve>(d);
        wipe(d);
        return k;
    } else {
        auto k = [&] {
            if constexpr (PartT::kind == part_kind::ed25519) return ed25519_generate_private_key(rng);
            else if constexpr (PartT::kind == part_kind::ed448) return ed448_generate_private_key(rng);
            else if constexpr (PartT::kind == part_kind::x25519) return x25519_generate_private_key(rng);
            else return x448_generate_private_key(rng);
        }();
        bytes o(k.begin(), k.end());
        std::fill(k.begin(), k.end(), static_cast<unsigned char>(0));
        return o;
    }
}

template <typename TagT, typename PartT>
bytes part_sign(cspan sk, cspan m, [[maybe_unused]] pubkey_random const& rng, progress_callback const& progress)
{
    if constexpr (is_rsa<PartT>) {
        require_rsa<PartT>();
#if DATAFORGE_COMPOSITE_RSA
        rsa_signature_options o;
        if constexpr (PartT::kind == part_kind::rsa_pss) o = { rsa_signature_scheme::pss, PartT::salt };
        o.progress = progress;
        return rsa_sign_message(sk, m, hash_quark<PartT::hash>(), o, rng);
#endif
    } else if constexpr (PartT::kind == part_kind::ecdsa) {
        (void)progress;
        bytes d = ck::part_private<TagT, PartT>(sk);
        bytes s = ecdsa_sign_message(typename PartT::curve_type{}, d, m, hash_quark<PartT::hash>());
        wipe(d);
        return s;
    } else if constexpr (PartT::kind == part_kind::ed25519) {
        (void)progress;
        return ed25519_sign_message(sk, m);
    } else {
        static_assert(PartT::kind == part_kind::ed448);
        (void)progress;
        return ed448_sign_message(sk, m);
    }
}

template <typename PartT>
bool part_verify(cspan pk, cspan m, cspan sig)
{
    if constexpr (is_rsa<PartT>) {
        require_rsa<PartT>();
#if DATAFORGE_COMPOSITE_RSA
        rsa_signature_options o;
        if constexpr (PartT::kind == part_kind::rsa_pss) o = { rsa_signature_scheme::pss, PartT::salt };
        return rsa_verify_message(pk, m, sig, hash_quark<PartT::hash>(), o);
#endif
    } else if constexpr (PartT::kind == part_kind::ecdsa) {
        return ecdsa_verify_message(typename PartT::curve_type{}, pk, m, sig, hash_quark<PartT::hash>());
    } else if constexpr (PartT::kind == part_kind::ed25519) {
        return ed25519_verify_message(pk, m, sig);
    } else {
        return ed448_verify_message(pk, m, sig);
    }
}

// (the secret, the ciphertext)
template <typename PartT>
std::pair<bytes, bytes> part_encapsulate(cspan pk, pubkey_random const& rng)
{
    if constexpr (is_rsa<PartT>) {
        require_rsa<PartT>();
#if DATAFORGE_COMPOSITE_RSA
        bytes ss(32);
        pubkey_detail::fill_random(rng, ss.data(), ss.size());
        bytes ct = rsa_encrypt(pk, ss, rsa_oaep(sha256), rng);
        return { std::move(ss), std::move(ct) };
#endif
    } else if constexpr (is_ec<PartT>) {
        using curve = typename PartT::curve_type;
        bytes eph = ec_generate_private_key(curve{}, rng);
        bytes ss = ecdh(curve{}, eph, pk);
        bytes ct = ec_public_key(curve{}, eph);
        wipe(eph);
        return { std::move(ss), std::move(ct) };
    } else if constexpr (PartT::kind == part_kind::x25519) {
        auto eph = x25519_generate_private_key(rng);
        auto ss = x25519(eph, pk);
        auto ct = x25519_public_key(eph);
        std::fill(eph.begin(), eph.end(), static_cast<unsigned char>(0));
        return { bytes(ss.begin(), ss.end()), bytes(ct.begin(), ct.end()) };
    } else {
        auto eph = x448_generate_private_key(rng);
        auto ss = x448(eph, pk);
        auto ct = x448_public_key(eph);
        std::fill(eph.begin(), eph.end(), static_cast<unsigned char>(0));
        return { bytes(ss.begin(), ss.end()), bytes(ct.begin(), ct.end()) };
    }
}

template <typename TagT, typename PartT>
bytes part_decapsulate(cspan sk, cspan ct, progress_callback const& progress)
{
    if constexpr (is_rsa<PartT>) {
        require_rsa<PartT>();
#if DATAFORGE_COMPOSITE_RSA
        if (ct.size() != PartT::bits / 8) fail<TagT>("wrong ciphertext (the RSA-OAEP part must be " + std::to_string(PartT::bits / 8) + " bytes)");
        bytes ss = rsa_decrypt(sk, ct, rsa_oaep(sha256), progress);
        if (ss.size() != 32) { wipe(ss); throw std::runtime_error("rsa: decryption error"); }
        return ss;
#endif
    } else if constexpr (is_ec<PartT>) {
        using curve = typename PartT::curve_type;
        if (ct.size() != 2 * curve::curve().coord_size() + 1 || ct[0] != 4) fail<TagT>("wrong ciphertext (an uncompressed point expected)");
        (void)progress;
        bytes d = ck::part_private<TagT, PartT>(sk);
        bytes ss = ecdh(curve{}, d, ct);
        wipe(d);
        return ss;
    } else if constexpr (PartT::kind == part_kind::x25519) {
        (void)progress;
        auto ss = x25519(sk, ct);
        return bytes(ss.begin(), ss.end());
    } else {
        (void)progress;
        auto ss = x448(sk, ct);
        return bytes(ss.begin(), ss.end());
    }
}

// the signatures

template <typename TagT>
bytes sign_prehashed(cspan priv, cspan ph, composite_signature_options const& o, pubkey_random const& rng)
{
    check_context<TagT>(o.context);
    if (ph.size() != prehash_size(TagT::prehash)) fail<TagT>("wrong size of PH(M), " + std::to_string(prehash_size(TagT::prehash)) + " bytes expected");
    const auto [seed, trad] = ck::split_private<TagT>(priv);
    const bytes m = representative<TagT>(ph, o.context);
    const auto l = label_bytes(TagT::label);
    ml_dsa_options mo{ bytes(l.begin(), l.end()), o.deterministic };
    bytes s = ml_dsa_sign_message(typename TagT::ml_type{}, seed, m, mo, rng);
    append(s, part_sign<TagT, typename TagT::part_type>(trad, m, rng, o.progress));
    return s;
}

template <typename TagT>
bool verify_prehashed(cspan pub, cspan ph, cspan sig, cspan ctx)
{
    check_context<TagT>(ctx);
    if (ph.size() != prehash_size(TagT::prehash)) fail<TagT>("wrong size of PH(M), " + std::to_string(prehash_size(TagT::prehash)) + " bytes expected");
    ck::check_public<TagT>(pub);
    const auto [mlpk, tradpk] = ck::split_public<TagT>(pub);
    if (sig.size() <= TagT::ml_output_size) return false;
    const bytes m = representative<TagT>(ph, ctx);
    const auto l = label_bytes(TagT::label);
    ml_dsa_options mo{ bytes(l.begin(), l.end()), false };
    const bool ml_ok = ml_dsa_verify_message(typename TagT::ml_type{}, mlpk, m, sig.first(TagT::ml_output_size), mo);
    const bool trad_ok = part_verify<typename TagT::part_type>(tradpk, m, sig.subspan(TagT::ml_output_size));
    return ml_ok && trad_ok;
}

template <typename TagT>
bytes prehash_of(cspan msg)
{
    prehasher<TagT::prehash> h;
    h.input(msg.data(), msg.size());
    return h.digest();
}

// SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)
template <typename TagT>
bytes combine(cspan mlss, cspan tradss, cspan tradct, cspan tradpk)
{
    auto h = keccak_xof_detail::sha3_256();
    h.absorb(mlss).absorb(tradss).absorb(tradct).absorb(tradpk).absorb(label_bytes(TagT::label));
    return h.squeeze(32);
}

}

// the quarks: they hash the message as a stream (PH)
template <typename TagT>
struct composite_sign_qrk : cvt_qrk<void>
{
    cbyte_span_t key;
    composite_signature_options options;
    pubkey_random rng;
};

template <typename TagT>
struct composite_verify_qrk : cvt_qrk<void>
{
    cbyte_span_t key;
    cbyte_span_t signature;
    composite_signature_options options;
};

namespace composite_detail {

template <typename TagT>
class sign_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit sign_impl(composite_sign_qrk<TagT> const& q)
        : key_(q.key.begin(), q.key.end()), options_{ q.options }, rng_{ q.rng }
    {
        check_context<TagT>(options_.context);
        ck::check_private<TagT>(key_);
    }
    ~sign_impl() { wipe(key_); }

    size_t digest_length() const noexcept { return sig_.size(); }
    std::span<digest_word_type> digest_span() noexcept { return { sig_.data(), sig_.size() }; }
    void input(const void* data, size_t len) { h_.input(data, len); }
    void reset() { h_.reset(); }
    void finalize() { sig_ = sign_prehashed<TagT>(key_, h_.digest(), options_, rng_); }

private:
    bytes key_;
    composite_signature_options options_;
    pubkey_random rng_;
    prehasher<TagT::prehash> h_;
    bytes sig_;
};

template <typename TagT>
class verify_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit verify_impl(composite_verify_qrk<TagT> const& q)
        : pk_(q.key.begin(), q.key.end()), sig_(q.signature.begin(), q.signature.end()), options_{ q.options }
    {
        check_context<TagT>(options_.context);
        ck::check_public<TagT>(pk_);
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
        if (!verify_prehashed<TagT>(pk_, h_.digest(), sig_, options_.context)) {
            throw signature_verification_failed(std::string(TagT::name) + ": signature verification failed");
        }
    }

private:
    bytes pk_, sig_;
    composite_signature_options options_;
    prehasher<TagT::prehash> h_;
    bool done_ = false;
    unsigned char dummy_[1] = {};
};

}

template <IntegralBasedQuark<8> FromQuarkT, typename TagT>
struct cvt_resolver<FromQuarkT, composite_sign_qrk<TagT>>
{
    using type = digest_generic_pusher<composite_detail::sign_impl<TagT>>;
};

template <IntegralBasedQuark<8> FromQuarkT, typename TagT>
struct cvt_resolver<FromQuarkT, composite_verify_qrk<TagT>>
{
    using type = digest_generic_pusher<composite_detail::verify_impl<TagT>>;
};

// keys

// progress (detail/progress.hpp): the key generation of the RSA part (a step per prime candidate and
// per Miller-Rabin round, the total unknown; the other parts are fast and do not call it); false cancels
// (operation_cancelled)
template <composite_detail::CompositeType TagT>
std::vector<unsigned char> composite_generate_private_key(TagT const&, pubkey_random const& rng = {}, progress_callback const& progress = {})
{
    std::vector<unsigned char> k;
    if constexpr (TagT::is_kem) k = ml_kem_generate_private_key(typename TagT::ml_type{}, rng);
    else k = ml_dsa_generate_private_key(typename TagT::ml_type{}, rng);
    try {
        auto t = composite_detail::part_generate<typename TagT::part_type>(rng, progress);
        progress_detail::wipe_guard wt{ t };
        composite_detail::append(k, t);
    } catch (...) {
        composite_detail::wipe(k);
        throw;
    }
    return k;
}

template <composite_detail::CompositeType TagT, SpanConvertible KT>
std::vector<unsigned char> composite_public_key(TagT const&, KT&& priv)
{
    return keys_detail::composite_keys::public_of<TagT>(cipher_detail::as_byte_span(std::forward<KT>(priv)));
}

// signatures

template <composite_detail::CompositeSigType TagT, SpanConvertible KT>
auto composite_sign(TagT const&, KT&& priv, composite_signature_options options = {}, pubkey_random rng = {})
{
    return composite_sign_qrk<TagT>{ {}, cipher_detail::as_byte_span(std::forward<KT>(priv)), std::move(options), std::move(rng) } / int8;
}

template <composite_detail::CompositeSigType TagT, SpanConvertible PT, SpanConvertible ST>
auto composite_verify(TagT const&, PT&& pub, ST&& signature, composite_signature_options options = {})
{
    return composite_verify_qrk<TagT>{ {}, cipher_detail::as_byte_span(std::forward<PT>(pub)),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), std::move(options) } / int8;
}

template <composite_detail::CompositeSigType TagT, SpanConvertible KT, SpanConvertible MT>
std::vector<unsigned char> composite_sign_message(TagT const&, KT&& priv, MT&& msg, composite_signature_options const& options = {},
    pubkey_random const& rng = {})
{
    return composite_detail::sign_prehashed<TagT>(cipher_detail::as_byte_span(std::forward<KT>(priv)),
        composite_detail::prehash_of<TagT>(cipher_detail::as_byte_span(std::forward<MT>(msg))), options, rng);
}

template <composite_detail::CompositeSigType TagT, SpanConvertible PT, SpanConvertible MT, SpanConvertible ST>
bool composite_verify_message(TagT const&, PT&& pub, MT&& msg, ST&& signature, composite_signature_options const& options = {})
{
    return composite_detail::verify_prehashed<TagT>(cipher_detail::as_byte_span(std::forward<PT>(pub)),
        composite_detail::prehash_of<TagT>(cipher_detail::as_byte_span(std::forward<MT>(msg))),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), options.context);
}

// the signature of PH(M) computed elsewhere (SHA-256, SHA-512 or SHAKE256 to 64 bytes, as the type says)
template <composite_detail::CompositeSigType TagT, SpanConvertible KT, SpanConvertible DT>
std::vector<unsigned char> composite_sign_digest(TagT const&, KT&& priv, DT&& digest, composite_signature_options const& options = {},
    pubkey_random const& rng = {})
{
    return composite_detail::sign_prehashed<TagT>(cipher_detail::as_byte_span(std::forward<KT>(priv)),
        cipher_detail::as_byte_span(std::forward<DT>(digest)), options, rng);
}

template <composite_detail::CompositeSigType TagT, SpanConvertible PT, SpanConvertible DT, SpanConvertible ST>
bool composite_verify_digest(TagT const&, PT&& pub, DT&& digest, ST&& signature, composite_signature_options const& options = {})
{
    return composite_detail::verify_prehashed<TagT>(cipher_detail::as_byte_span(std::forward<PT>(pub)),
        cipher_detail::as_byte_span(std::forward<DT>(digest)), cipher_detail::as_byte_span(std::forward<ST>(signature)), options.context);
}

// the KEM

template <composite_detail::CompositeKemType TagT, SpanConvertible PT>
composite_kem_encapsulation composite_kem_encapsulate(TagT const&, PT&& pub, pubkey_random const& rng = {})
{
    using namespace composite_detail;
    const auto p = cipher_detail::as_byte_span(std::forward<PT>(pub));
    ck::check_public<TagT>(p);
    const auto [mlpk, tradpk] = ck::split_public<TagT>(p);
    auto r = ml_kem_encapsulate(typename TagT::ml_type{}, mlpk, rng);
    auto [tss, tct] = part_encapsulate<typename TagT::part_type>(tradpk, rng);
    composite_kem_encapsulation o;
    o.shared_secret = combine<TagT>(r.shared_secret, tss, tct, tradpk);
    o.ciphertext = std::move(r.ciphertext);
    append(o.ciphertext, tct);
    wipe(tss);
    wipe(r.shared_secret);
    return o;
}

template <composite_detail::CompositeKemType TagT, SpanConvertible KT, SpanConvertible CT>
std::vector<unsigned char> composite_kem_decapsulate(TagT const&, KT&& priv, CT&& ciphertext, progress_callback const& progress = {})
{
    using namespace composite_detail;
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(priv));
    const auto c = cipher_detail::as_byte_span(std::forward<CT>(ciphertext));
    const auto [seed, trad] = ck::split_private<TagT>(k);
    if (c.size() <= TagT::ml_output_size) fail<TagT>("wrong ciphertext (too short)");
    const auto mlct = c.first(TagT::ml_output_size), tradct = c.subspan(TagT::ml_output_size);
    ck::check_private<TagT>(k);
    const bytes tradpk = ck::part_public_of<typename TagT::part_type>(trad);
    bytes tss = part_decapsulate<TagT, typename TagT::part_type>(trad, tradct, progress);
    bytes mss = ml_kem_decapsulate(typename TagT::ml_type{}, seed, mlct);
    bytes ss = combine<TagT>(mss, tss, tradct, tradpk);
    wipe(tss);
    wipe(mss);
    return ss;
}

}
