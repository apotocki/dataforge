/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SLH-DSA (FIPS 205): the stateless hash-based signatures of the 12 parameter sets slh_dsa_sha2_128s ...
// slh_dsa_shake_256f (C++20; only SHA-2 and SHAKE, and the hash of HashSLH-DSA).
//
//     auto priv = slh_dsa_generate_private_key(slh_dsa_shake_128f);     // SK.seed || SK.prf || PK.seed || PK.root
//     auto pub = slh_dsa_public_key(slh_dsa_shake_128f, priv);          // PK.seed || PK.root
//     int8 | slh_dsa_sign(slh_dsa_shake_128f, priv)                     // 17088 bytes
//     int8 | slh_dsa_verify(slh_dsa_shake_128f, pub, signature)         // nothing; throws if wrong
//     auto sig = slh_dsa_sign_message(slh_dsa_sha2_128s, priv, msg, { .context = ctx, .deterministic = true });
//     auto hsig = hash_slh_dsa_sign_message(slh_dsa_sha2_128s, priv, msg, sha256); // HashSLH-DSA with SHA-256
//
// The signature of SLH-DSA reads the message twice (R = PRF_msg(SK.prf, opt_rand, M), then H_msg(R, ..., M)): the
// slh_dsa_sign quark keeps the message until finish(); the verification and HashSLH-DSA take it as a stream. The
// signature is hedged (opt_rand random) unless the options ask for the deterministic one (opt_rand = PK.seed);
// the context is at most 255 bytes. The "s" sets are small and slow to sign, the "f" sets fast and large.
// Wrong keys throw std::invalid_argument. Not constant-time.
//
// Progress (detail/progress.hpp): slh_dsa_options::progress for the signatures (the quark calls it in
// finish()), a last parameter for the key generation and slh_dsa_check_private_key. The units are the hash
// calls of the leaves of the trees; done grows to total. Returning false throws operation_cancelled.

#include <optional>
#include <span>
#include <vector>

#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../detail/quarks.hpp"
#include "../detail/hashes/digest_generic_pusher.hpp"
#include "../detail/pubkey/errors.hpp"
#include "../detail/pubkey/slh_dsa.hpp"
#include "../detail/pubkey/prehash.hpp"
#include "../detail/progress.hpp"

namespace dataforge {

struct slh_dsa_options
{
    std::vector<unsigned char> context; // at most 255 bytes
    bool deterministic = false;         // opt_rand = PK.seed instead of n random bytes
    progress_callback progress = {};    // optional: the progress of the signature, false cancels
};

namespace slh_dsa_detail {

inline void check_context(slh_dsa_options const& o)
{
    if (o.context.size() > 255) throw std::invalid_argument("slh-dsa: the context is longer than 255 bytes");
}

template <typename P>
bytes addrnd_of(slh_dsa_options const& o, pubkey_random const& rng)
{
    if (o.deterministic) return {};
    bytes r(P::n);
    pubkey_detail::fill_random(rng, r.data(), r.size());
    return r;
}

template <typename P>
void check_public(cspan pk)
{
    if (pk.size() != P::public_key_size) fail<P>("wrong public key size, " + std::to_string(P::public_key_size) + " bytes expected");
}

// the prefix of M': domain (0: SLH-DSA, 1: HashSLH-DSA), |ctx|, ctx
inline bytes prefix(unsigned char domain, slh_dsa_options const& o)
{
    bytes p{ domain, static_cast<unsigned char>(o.context.size()) };
    p.insert(p.end(), o.context.begin(), o.context.end());
    return p;
}

// OID || PH(M) of HashSLH-DSA, checked
template <typename HashQrkT>
bytes prehash_part(cspan digest)
{
    using ph = pubkey_prehash_detail::prehash<HashQrkT>;
    static_assert(ph::oid != nullptr, "slh-dsa: HashSLH-DSA takes SHA-2, SHA-3, SHAKE128 or SHAKE256");
    if constexpr (ph::size != 0) {
        if (digest.size() != ph::size) throw std::invalid_argument("slh-dsa: the SHAKE of HashSLH-DSA must give 256 (SHAKE128) or 512 (SHAKE256) bits");
    }
    bytes o = pubkey_prehash_detail::oid_der(ph::oid);
    o.insert(o.end(), digest.begin(), digest.end());
    return o;
}

template <typename P>
bytes sign_parts(cspan sk, bytes const& pre, cspan rest, slh_dsa_options const& o, pubkey_random const& rng)
{
    const cspan parts[2] = { pre, rest };
    bytes addrnd = addrnd_of<P>(o, rng);
    progress_detail::wipe_guard wa{ addrnd };
    return sign_internal<P>(sk, parts, addrnd, o.progress);
}

template <typename P>
bool verify_parts(cspan pk, bytes const& pre, cspan rest, cspan sig)
{
    const cspan parts[2] = { pre, rest };
    return verify_internal<P>(pk, parts, sig);
}

}

// no prehash
struct slh_dsa_pure_t {};

// the quarks
template <typename TagT, typename HashQrkT>
struct slh_dsa_sign_qrk : cvt_qrk<void>
{
    HashQrkT hash;
    cbyte_span_t key;
    slh_dsa_options options;
    pubkey_random rng;
};

template <typename TagT, typename HashQrkT>
struct slh_dsa_verify_qrk : cvt_qrk<void>
{
    HashQrkT hash;
    cbyte_span_t key;
    cbyte_span_t signature;
    slh_dsa_options options;
};

namespace slh_dsa_detail {

// the pure SLH-DSA keeps the message; HashSLH-DSA hashes it
template <typename HashQrkT>
class message_hasher
{
public:
    explicit message_hasher(HashQrkT const& q) : h_{ q } {}
    void input(const void* p, size_t n) { h_.input(p, n); }
    bytes finish() { return prehash_part<HashQrkT>(h_.digest()); }
private:
    pubkey_prehash_detail::hasher<HashQrkT> h_;
};

template <>
class message_hasher<slh_dsa_pure_t>
{
public:
    explicit message_hasher(slh_dsa_pure_t) {}
    void input(const void* p, size_t n) { const auto* b = static_cast<const unsigned char*>(p); m_.insert(m_.end(), b, b + n); }
    bytes finish() { return std::move(m_); }
private:
    bytes m_;
};

template <typename TagT, typename HashQrkT>
class sign_impl
{
    static constexpr unsigned char domain = std::is_same_v<HashQrkT, slh_dsa_pure_t> ? 0 : 1;

public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit sign_impl(slh_dsa_sign_qrk<TagT, HashQrkT> const& q)
        : sk_(q.key.begin(), q.key.end()), hash_{ q.hash }, msg_{ q.hash }, options_{ q.options }, rng_{ q.rng }
    {
        (void)private_key<TagT>{ sk_ }; // the size
        check_context(options_);
    }
    ~sign_impl() { std::fill(sk_.begin(), sk_.end(), static_cast<unsigned char>(0)); }
    sign_impl(sign_impl const&) = default;
    sign_impl& operator=(sign_impl const&) = default;

    size_t digest_length() const noexcept { return sig_.size(); }
    std::span<digest_word_type> digest_span() noexcept { return { sig_.data(), sig_.size() }; }
    void input(const void* data, size_t len) { if (len) msg_.input(data, len); }
    void reset() { msg_ = message_hasher<HashQrkT>{ hash_ }; }
    void finalize()
    {
        const bytes rest = msg_.finish();
        sig_ = sign_parts<TagT>(sk_, prefix(domain, options_), rest, options_, rng_);
    }

private:
    bytes sk_;
    HashQrkT hash_;
    message_hasher<HashQrkT> msg_;
    slh_dsa_options options_;
    pubkey_random rng_;
    bytes sig_;
};

template <typename TagT, typename HashQrkT>
class verify_impl
{
    static constexpr bool pure = std::is_same_v<HashQrkT, slh_dsa_pure_t>;

public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit verify_impl(slh_dsa_verify_qrk<TagT, HashQrkT> const& q)
        : pk_(q.key.begin(), q.key.end()), sig_(q.signature.begin(), q.signature.end()), hash_{ q.hash }, msg_{ q.hash }, options_{ q.options }
    {
        check_public<TagT>(pk_);
        check_context(options_);
        start();
    }

    size_t digest_length() const noexcept { return 0; }
    std::span<digest_word_type> digest_span() noexcept { return { dummy_, 0 }; }
    void input(const void* data, size_t len)
    {
        if (!len) return;
        if constexpr (pure) {
            if (hm_) hm_->input(cspan{ static_cast<const unsigned char*>(data), len });
        } else {
            msg_.input(data, len);
        }
    }
    void reset() { msg_ = message_hasher<HashQrkT>{ hash_ }; done_ = false; start(); }

    // once per message (a pull may ask again for the empty output)
    void finalize()
    {
        if (done_) return;
        done_ = true;
        bool ok;
        if constexpr (pure) ok = hm_ && verify_digest<TagT>(pk_, sig_, hm_->finish());
        else ok = verify_parts<TagT>(pk_, prefix(1, options_), msg_.finish(), sig_);
        if (!ok) throw signature_verification_failed("slh-dsa: signature verification failed");
    }

private:
    // the pure SLH-DSA hashes the message as it comes: R is in the signature
    void start()
    {
        if constexpr (pure) {
            hm_.reset();
            if (sig_.size() != TagT::signature_size) return;
            const cspan pk{ pk_ };
            hm_.emplace(cspan{ sig_ }.subspan(0, TagT::n), pk.subspan(0, TagT::n), pk.subspan(TagT::n));
            hm_->input(prefix(0, options_));
        }
    }

    bytes pk_, sig_;
    HashQrkT hash_;
    message_hasher<HashQrkT> msg_;
    slh_dsa_options options_;
    std::optional<h_msg<TagT>> hm_;
    bool done_ = false;
    unsigned char dummy_[1] = {};
};

}

template <IntegralBasedQuark<8> FromQuarkT, typename TagT, typename HashQrkT>
struct cvt_resolver<FromQuarkT, slh_dsa_sign_qrk<TagT, HashQrkT>>
{
    using type = digest_generic_pusher<slh_dsa_detail::sign_impl<TagT, HashQrkT>>;
};

template <IntegralBasedQuark<8> FromQuarkT, typename TagT, typename HashQrkT>
struct cvt_resolver<FromQuarkT, slh_dsa_verify_qrk<TagT, HashQrkT>>
{
    using type = digest_generic_pusher<slh_dsa_detail::verify_impl<TagT, HashQrkT>>;
};

// keys

// the private key of the three seeds (slh_keygen_internal): SK.seed || SK.prf || PK.seed || PK.root
template <typename TagT, SpanConvertible ST, SpanConvertible RT, SpanConvertible PT>
std::vector<unsigned char> slh_dsa_private_key(TagT const&, ST&& sk_seed, RT&& sk_prf, PT&& pk_seed, progress_callback const& progress = {})
{
    const auto s = cipher_detail::as_byte_span(std::forward<ST>(sk_seed));
    const auto r = cipher_detail::as_byte_span(std::forward<RT>(sk_prf));
    const auto p = cipher_detail::as_byte_span(std::forward<PT>(pk_seed));
    if (s.size() != TagT::n || r.size() != TagT::n || p.size() != TagT::n) slh_dsa_detail::fail<TagT>("wrong seed size, " + std::to_string(TagT::n) + " bytes expected");
    return slh_dsa_detail::keygen<TagT>(s, r, p, progress);
}

template <typename TagT>
std::vector<unsigned char> slh_dsa_generate_private_key(TagT const& tag, pubkey_random const& rng = {}, progress_callback const& progress = {})
{
    std::vector<unsigned char> s(3 * TagT::n);
    progress_detail::wipe_guard ws{ s };
    pubkey_detail::fill_random(rng, s.data(), s.size());
    const std::span<const unsigned char> v{ s };
    return slh_dsa_private_key(tag, v.subspan(0, TagT::n), v.subspan(TagT::n, TagT::n), v.subspan(2 * TagT::n), progress);
}

// PK.seed || PK.root of the private key
template <typename TagT, SpanConvertible KT>
std::vector<unsigned char> slh_dsa_public_key(TagT const&, KT&& priv)
{
    const slh_dsa_detail::private_key<TagT> k{ cipher_detail::as_byte_span(std::forward<KT>(priv)) };
    std::vector<unsigned char> pk(k.pk_seed.begin(), k.pk_seed.end());
    pk.insert(pk.end(), k.pk_root.begin(), k.pk_root.end());
    return pk;
}

// the size and PK.root: the root of the top tree of SK.seed and PK.seed (the cost of 2^h' WOTS+ keys)
template <typename TagT, SpanConvertible KT>
bool slh_dsa_check_private_key(TagT const&, KT&& priv, progress_callback const& progress = {})
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(priv));
    return k.size() == TagT::private_key_size && slh_dsa_detail::check_private<TagT>(k, progress);
}

// SLH-DSA

template <typename TagT, SpanConvertible KT>
auto slh_dsa_sign(TagT const&, KT&& priv, slh_dsa_options options = {}, pubkey_random rng = {})
{
    return slh_dsa_sign_qrk<TagT, slh_dsa_pure_t>{ {}, {}, cipher_detail::as_byte_span(std::forward<KT>(priv)), std::move(options), std::move(rng) } / int8;
}

template <typename TagT, SpanConvertible PT, SpanConvertible ST>
auto slh_dsa_verify(TagT const&, PT&& pub, ST&& signature, slh_dsa_options options = {})
{
    return slh_dsa_verify_qrk<TagT, slh_dsa_pure_t>{ {}, {}, cipher_detail::as_byte_span(std::forward<PT>(pub)),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), std::move(options) } / int8;
}

template <typename TagT, SpanConvertible KT, SpanConvertible MT>
std::vector<unsigned char> slh_dsa_sign_message(TagT const&, KT&& priv, MT&& msg, slh_dsa_options const& options = {}, pubkey_random const& rng = {})
{
    slh_dsa_detail::check_context(options);
    return slh_dsa_detail::sign_parts<TagT>(cipher_detail::as_byte_span(std::forward<KT>(priv)), slh_dsa_detail::prefix(0, options),
        cipher_detail::as_byte_span(std::forward<MT>(msg)), options, rng);
}

template <typename TagT, SpanConvertible PT, SpanConvertible MT, SpanConvertible ST>
bool slh_dsa_verify_message(TagT const&, PT&& pub, MT&& msg, ST&& signature, slh_dsa_options const& options = {})
{
    slh_dsa_detail::check_context(options);
    return slh_dsa_detail::verify_parts<TagT>(cipher_detail::as_byte_span(std::forward<PT>(pub)), slh_dsa_detail::prefix(0, options),
        cipher_detail::as_byte_span(std::forward<MT>(msg)), cipher_detail::as_byte_span(std::forward<ST>(signature)));
}

// HashSLH-DSA

template <typename TagT, SpanConvertible KT, typename HashT>
auto hash_slh_dsa_sign(TagT const&, KT&& priv, HashT const& hash, slh_dsa_options options = {}, pubkey_random rng = {})
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return slh_dsa_sign_qrk<TagT, hash_qrk_t>{ {}, as_start(hash), cipher_detail::as_byte_span(std::forward<KT>(priv)), std::move(options), std::move(rng) } / int8;
}

template <typename TagT, SpanConvertible PT, SpanConvertible ST, typename HashT>
auto hash_slh_dsa_verify(TagT const&, PT&& pub, ST&& signature, HashT const& hash, slh_dsa_options options = {})
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return slh_dsa_verify_qrk<TagT, hash_qrk_t>{ {}, as_start(hash), cipher_detail::as_byte_span(std::forward<PT>(pub)),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), std::move(options) } / int8;
}

// the signature of a digest PH(M) computed elsewhere with the hash
template <typename TagT, SpanConvertible KT, SpanConvertible DT, typename HashT>
std::vector<unsigned char> hash_slh_dsa_sign_digest(TagT const&, KT&& priv, DT&& digest, HashT const&, slh_dsa_options const& options = {},
    pubkey_random const& rng = {})
{
    slh_dsa_detail::check_context(options);
    const auto rest = slh_dsa_detail::prehash_part<cvt_start_quark_t<HashT>>(cipher_detail::as_byte_span(std::forward<DT>(digest)));
    return slh_dsa_detail::sign_parts<TagT>(cipher_detail::as_byte_span(std::forward<KT>(priv)), slh_dsa_detail::prefix(1, options), rest, options, rng);
}

template <typename TagT, SpanConvertible PT, SpanConvertible DT, SpanConvertible ST, typename HashT>
bool hash_slh_dsa_verify_digest(TagT const&, PT&& pub, DT&& digest, ST&& signature, HashT const&, slh_dsa_options const& options = {})
{
    slh_dsa_detail::check_context(options);
    const auto rest = slh_dsa_detail::prehash_part<cvt_start_quark_t<HashT>>(cipher_detail::as_byte_span(std::forward<DT>(digest)));
    return slh_dsa_detail::verify_parts<TagT>(cipher_detail::as_byte_span(std::forward<PT>(pub)), slh_dsa_detail::prefix(1, options), rest,
        cipher_detail::as_byte_span(std::forward<ST>(signature)));
}

template <typename TagT, SpanConvertible KT, SpanConvertible MT, typename HashT>
std::vector<unsigned char> hash_slh_dsa_sign_message(TagT const& tag, KT&& priv, MT&& msg, HashT const& hash, slh_dsa_options const& options = {},
    pubkey_random const& rng = {})
{
    pubkey_prehash_detail::hasher<cvt_start_quark_t<HashT>> h{ as_start(hash) };
    const auto m = cipher_detail::as_byte_span(std::forward<MT>(msg));
    h.input(m.data(), m.size());
    return hash_slh_dsa_sign_digest(tag, std::forward<KT>(priv), h.digest(), hash, options, rng);
}

template <typename TagT, SpanConvertible PT, SpanConvertible MT, SpanConvertible ST, typename HashT>
bool hash_slh_dsa_verify_message(TagT const& tag, PT&& pub, MT&& msg, ST&& signature, HashT const& hash, slh_dsa_options const& options = {})
{
    pubkey_prehash_detail::hasher<cvt_start_quark_t<HashT>> h{ as_start(hash) };
    const auto m = cipher_detail::as_byte_span(std::forward<MT>(msg));
    h.input(m.data(), m.size());
    return hash_slh_dsa_verify_digest(tag, std::forward<PT>(pub), h.digest(), std::forward<ST>(signature), hash, options);
}

}
