/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// ML-DSA (FIPS 204): the signatures of ml_dsa_44, ml_dsa_65, ml_dsa_87 (C++20; only SHA-3 and SHAKE, and the hash
// of HashML-DSA).
//
//     auto priv = ml_dsa_generate_private_key(ml_dsa_65);              // the seed xi, 32 bytes
//     auto pub = ml_dsa_public_key(ml_dsa_65, priv);                   // 1952 bytes
//     int8 | ml_dsa_sign(ml_dsa_65, priv)                              // 3309 bytes; the message as a stream
//     int8 | ml_dsa_verify(ml_dsa_65, pub, signature)                  // nothing; throws if wrong
//     auto sig = ml_dsa_sign_message(ml_dsa_65, priv, msg, { .context = ctx, .deterministic = true });
//     auto hsig = hash_ml_dsa_sign_message(ml_dsa_65, priv, msg, sha512); // HashML-DSA with SHA-512
//
// A private key is taken as the seed (32 bytes; the form of the key formats and OpenSSL) or as the expanded
// private key of FIPS 204 (ml_dsa_expanded_private_key gives it). The signature is hedged (a random rnd) unless
// the options ask for the deterministic one; the context is at most 255 bytes. HashML-DSA takes SHA-224, SHA-256,
// SHA-384, SHA-512, SHA-512/224, SHA-512/256, SHA3-224 ... SHA3-512, SHAKE128 (of 256 bits) and SHAKE256 (of 512
// bits). Wrong keys throw std::invalid_argument. Not constant-time.

#include <span>
#include <vector>

#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../detail/quarks.hpp"
#include "../detail/hashes/digest_generic_pusher.hpp"
#include "../hashes/hmac.hpp"   // hash_traits, make_hash, take_digest
#include "../hashes/sha2.hpp"
#include "../hashes/sha3.hpp"
#include "../detail/pubkey/ml_dsa.hpp"

namespace dataforge {

struct ml_dsa_options
{
    std::vector<unsigned char> context; // at most 255 bytes
    bool deterministic = false;         // rnd = 0^32 instead of 32 random bytes
};

namespace ml_dsa_detail {

// the OID of the hash of HashML-DSA (FIPS 204 5.4) and the size of its output
template <typename HashQrkT> struct prehash { static constexpr const char* oid = nullptr; static constexpr size_t size = 0; };
template <sha2_type T> struct prehash<sha_qrk<sha2_type, T>>
{
    static constexpr const char* oid =
        T == sha2_type::sha224 ? "2.16.840.1.101.3.4.2.4" : T == sha2_type::sha256 ? "2.16.840.1.101.3.4.2.1" :
        T == sha2_type::sha384 ? "2.16.840.1.101.3.4.2.2" : T == sha2_type::sha512 ? "2.16.840.1.101.3.4.2.3" :
        T == sha2_type::sha512_224 ? "2.16.840.1.101.3.4.2.5" : "2.16.840.1.101.3.4.2.6";
    static constexpr size_t size = 0; // as the hash gives it
};
template <sha3_type T> struct prehash<sha_qrk<sha3_type, T>>
{
    static constexpr const char* oid =
        T == sha3_type::sha3_224 ? "2.16.840.1.101.3.4.2.7" : T == sha3_type::sha3_256 ? "2.16.840.1.101.3.4.2.8" :
        T == sha3_type::sha3_384 ? "2.16.840.1.101.3.4.2.9" : T == sha3_type::sha3_512 ? "2.16.840.1.101.3.4.2.10" :
        T == sha3_type::shake_128 ? "2.16.840.1.101.3.4.2.11" : "2.16.840.1.101.3.4.2.12";
    static constexpr size_t size = T == sha3_type::shake_128 ? 32 : T == sha3_type::shake_256 ? 64 : 0;
};

// the DER of the OID (the OIDs above have arcs below 2^14)
inline bytes oid_der(const char* dotted)
{
    std::vector<unsigned long> arcs{ 0 };
    for (const char* p = dotted; *p; ++p) {
        if (*p == '.') arcs.push_back(0);
        else arcs.back() = arcs.back() * 10 + static_cast<unsigned long>(*p - '0');
    }
    bytes c{ static_cast<unsigned char>(arcs[0] * 40 + arcs[1]) };
    for (size_t i = 2; i < arcs.size(); ++i) {
        unsigned char b[5];
        size_t k = 0;
        for (unsigned long v = arcs[i]; ; v >>= 7) { b[k++] = static_cast<unsigned char>(v & 0x7f); if (v < 0x80) break; }
        while (k) {
            --k;
            c.push_back(static_cast<unsigned char>(b[k] | (k ? 0x80 : 0)));
        }
    }
    bytes o{ 0x06, static_cast<unsigned char>(c.size()) };
    o.insert(o.end(), c.begin(), c.end());
    return o;
}

// the digest of a hash quark (SHAKE: of the size of its quark)
template <typename HashQrkT>
class hasher
{
public:
    using impl_t = typename hmac_detail::hash_traits<HashQrkT>::impl_type;
    explicit hasher(HashQrkT const& quark) : h_{ hmac_detail::make_hash<impl_t>(quark) } {}
    void input(const void* p, size_t size) { if (size) h_.input(p, size); }
    bytes digest()
    {
        bytes out(h_.digest_length() + 8);
        out.resize(hmac_detail::take_digest(h_, out.data()));
        return out;
    }

private:
    impl_t h_;
};

template <typename P>
private_key<P> load_private(cspan priv)
{
    const bytes sk = expanded<P>(priv);
    private_key<P> k;
    if (!decode_private<P>(sk, k)) fail<P>("wrong private key");
    return k;
}

template <typename P>
void check_public(cspan pk)
{
    if (pk.size() != P::public_key_size) fail<P>("wrong public key size, " + std::to_string(P::public_key_size) + " bytes expected");
}

inline void check_context(ml_dsa_options const& o)
{
    if (o.context.size() > 255) throw std::invalid_argument("ml-dsa: the context is longer than 255 bytes");
}

inline bytes rnd_of(ml_dsa_options const& o, pubkey_random const& rng)
{
    bytes r(32, 0);
    if (!o.deterministic) pubkey_detail::fill_random(rng, r.data(), r.size());
    return r;
}

// the prefix of M': domain (0: ML-DSA, 1: HashML-DSA), |ctx|, ctx
inline void absorb_prefix(mu_hasher& h, unsigned char domain, ml_dsa_options const& o)
{
    const unsigned char b[2] = { domain, static_cast<unsigned char>(o.context.size()) };
    h.absorb(cspan{ b, 2 }).absorb(o.context);
}

// the OID and the digest of HashML-DSA, checked
template <typename HashQrkT>
void absorb_prehash(mu_hasher& h, cspan digest)
{
    using ph = prehash<HashQrkT>;
    static_assert(ph::oid != nullptr, "ml-dsa: HashML-DSA takes SHA-2, SHA-3, SHAKE128 or SHAKE256");
    if constexpr (ph::size != 0) {
        if (digest.size() != ph::size) throw std::invalid_argument("ml-dsa: the SHAKE of HashML-DSA must give 256 (SHAKE128) or 512 (SHAKE256) bits");
    }
    h.absorb(oid_der(ph::oid)).absorb(digest);
}

}

// the quarks: they hash the message as a stream (HashML-DSA: PH of the message)
template <typename TagT, typename HashQrkT>
struct ml_dsa_sign_qrk : cvt_qrk<void>
{
    HashQrkT hash; // void_qrk-like placeholder for the pure ML-DSA
    cbyte_span_t key;
    ml_dsa_options options;
    pubkey_random rng;
};

template <typename TagT, typename HashQrkT>
struct ml_dsa_verify_qrk : cvt_qrk<void>
{
    HashQrkT hash;
    cbyte_span_t key;
    cbyte_span_t signature;
    ml_dsa_options options;
};

// no prehash
struct ml_dsa_pure_t {};

namespace ml_dsa_detail {

template <typename HashQrkT>
class message_hasher
{
public:
    explicit message_hasher(HashQrkT const& q) : h_{ q } {}
    void input(const void* p, size_t n) { h_.input(p, n); }
    void finish(mu_hasher& m) { absorb_prehash<HashQrkT>(m, h_.digest()); }
private:
    hasher<HashQrkT> h_;
};

// the pure ML-DSA: the message goes into mu itself
template <>
class message_hasher<ml_dsa_pure_t>
{
public:
    explicit message_hasher(ml_dsa_pure_t) {}
    void finish(mu_hasher&) {}
};

template <typename TagT, typename HashQrkT>
class sign_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit sign_impl(ml_dsa_sign_qrk<TagT, HashQrkT> const& q)
        : key_{ load_private<TagT>(q.key) }, hash_{ q.hash }, msg_{ q.hash }, options_{ q.options }, rng_{ q.rng }, mu_{ key_.tr }
    {
        check_context(options_);
        start();
    }

    size_t digest_length() const noexcept { return sig_.size(); }
    std::span<digest_word_type> digest_span() noexcept { return { sig_.data(), sig_.size() }; }
    void input(const void* data, size_t len)
    {
        if constexpr (std::is_same_v<HashQrkT, ml_dsa_pure_t>) mu_.absorb(cspan{ static_cast<const unsigned char*>(data), len });
        else msg_.input(data, len);
    }
    void reset() { mu_ = mu_hasher{ key_.tr }; msg_ = message_hasher<HashQrkT>{ hash_ }; start(); }
    void finalize()
    {
        msg_.finish(mu_);
        sig_ = sign_mu<TagT>(key_, mu_.finish(), rnd_of(options_, rng_));
    }

private:
    void start()
    {
        absorb_prefix(mu_, std::is_same_v<HashQrkT, ml_dsa_pure_t> ? 0 : 1, options_);
    }

    private_key<TagT> key_;
    HashQrkT hash_;
    message_hasher<HashQrkT> msg_;
    ml_dsa_options options_;
    pubkey_random rng_;
    mu_hasher mu_;
    bytes sig_;
};

template <typename TagT, typename HashQrkT>
class verify_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit verify_impl(ml_dsa_verify_qrk<TagT, HashQrkT> const& q)
        : pk_(q.key.begin(), q.key.end()), sig_(q.signature.begin(), q.signature.end()), hash_{ q.hash }, msg_{ q.hash }, options_{ q.options },
          tr_{ shake256({ pk_ }, 64) }, mu_{ tr_ }
    {
        check_public<TagT>(pk_);
        check_context(options_);
        start();
    }

    size_t digest_length() const noexcept { return 0; }
    std::span<digest_word_type> digest_span() noexcept { return { dummy_, 0 }; }
    void input(const void* data, size_t len)
    {
        if constexpr (std::is_same_v<HashQrkT, ml_dsa_pure_t>) mu_.absorb(cspan{ static_cast<const unsigned char*>(data), len });
        else msg_.input(data, len);
    }
    void reset() { mu_ = mu_hasher{ tr_ }; msg_ = message_hasher<HashQrkT>{ hash_ }; done_ = false; start(); }

    // once per message (a pull may ask again for the empty output)
    void finalize()
    {
        if (done_) return;
        done_ = true;
        msg_.finish(mu_);
        if (!verify_mu<TagT>(pk_, mu_.finish(), sig_)) throw std::runtime_error("ml-dsa: signature verification failed");
    }

private:
    void start()
    {
        absorb_prefix(mu_, std::is_same_v<HashQrkT, ml_dsa_pure_t> ? 0 : 1, options_);
    }

    bytes pk_, sig_;
    HashQrkT hash_;
    message_hasher<HashQrkT> msg_;
    ml_dsa_options options_;
    bytes tr_;
    mu_hasher mu_;
    bool done_ = false;
    unsigned char dummy_[1] = {};
};

}

template <IntegralBasedQuark<8> FromQuarkT, typename TagT, typename HashQrkT>
struct cvt_resolver<FromQuarkT, ml_dsa_sign_qrk<TagT, HashQrkT>>
{
    using type = digest_generic_pusher<ml_dsa_detail::sign_impl<TagT, HashQrkT>>;
};

template <IntegralBasedQuark<8> FromQuarkT, typename TagT, typename HashQrkT>
struct cvt_resolver<FromQuarkT, ml_dsa_verify_qrk<TagT, HashQrkT>>
{
    using type = digest_generic_pusher<ml_dsa_detail::verify_impl<TagT, HashQrkT>>;
};

// keys

template <typename TagT>
std::vector<unsigned char> ml_dsa_generate_private_key(TagT const&, pubkey_random const& rng = {})
{
    std::vector<unsigned char> s(TagT::seed_size);
    pubkey_detail::fill_random(rng, s.data(), s.size());
    return s;
}

// the expanded private key of FIPS 204 (of a seed, or the expanded key itself)
template <typename TagT, SpanConvertible KT>
std::vector<unsigned char> ml_dsa_expanded_private_key(TagT const&, KT&& priv)
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(priv));
    auto sk = ml_dsa_detail::expanded<TagT>(k);
    ml_dsa_detail::private_key<TagT> parts;
    if (!ml_dsa_detail::decode_private<TagT>(sk, parts)) ml_dsa_detail::fail<TagT>("wrong private key");
    return sk;
}

// the public key (of the seed, or of the expanded private key: rho || t1 with t = A s1 + s2)
template <typename TagT, SpanConvertible KT>
std::vector<unsigned char> ml_dsa_public_key(TagT const&, KT&& priv)
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(priv));
    if (k.size() == TagT::seed_size) {
        std::vector<unsigned char> pk, sk;
        ml_dsa_detail::keygen<TagT>(k, pk, sk);
        std::fill(sk.begin(), sk.end(), static_cast<unsigned char>(0));
        return pk;
    }
    return ml_dsa_detail::public_of<TagT>(ml_dsa_detail::load_private<TagT>(k));
}

// ML-DSA

template <typename TagT, SpanConvertible KT>
auto ml_dsa_sign(TagT const&, KT&& priv, ml_dsa_options options = {}, pubkey_random rng = {})
{
    return ml_dsa_sign_qrk<TagT, ml_dsa_pure_t>{ {}, {}, cipher_detail::as_byte_span(std::forward<KT>(priv)), std::move(options), std::move(rng) } / int8;
}

template <typename TagT, SpanConvertible PT, SpanConvertible ST>
auto ml_dsa_verify(TagT const&, PT&& pub, ST&& signature, ml_dsa_options options = {})
{
    return ml_dsa_verify_qrk<TagT, ml_dsa_pure_t>{ {}, {}, cipher_detail::as_byte_span(std::forward<PT>(pub)),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), std::move(options) } / int8;
}

template <typename TagT, SpanConvertible KT, SpanConvertible MT>
std::vector<unsigned char> ml_dsa_sign_message(TagT const&, KT&& priv, MT&& msg, ml_dsa_options const& options = {}, pubkey_random const& rng = {})
{
    ml_dsa_detail::check_context(options);
    const auto k = ml_dsa_detail::load_private<TagT>(cipher_detail::as_byte_span(std::forward<KT>(priv)));
    ml_dsa_detail::mu_hasher mu{ k.tr };
    ml_dsa_detail::absorb_prefix(mu, 0, options);
    mu.absorb(cipher_detail::as_byte_span(std::forward<MT>(msg)));
    return ml_dsa_detail::sign_mu<TagT>(k, mu.finish(), ml_dsa_detail::rnd_of(options, rng));
}

template <typename TagT, SpanConvertible PT, SpanConvertible MT, SpanConvertible ST>
bool ml_dsa_verify_message(TagT const&, PT&& pub, MT&& msg, ST&& signature, ml_dsa_options const& options = {})
{
    ml_dsa_detail::check_context(options);
    const auto pk = cipher_detail::as_byte_span(std::forward<PT>(pub));
    ml_dsa_detail::check_public<TagT>(pk);
    ml_dsa_detail::mu_hasher mu{ ml_dsa_detail::shake256({ pk }, 64) };
    ml_dsa_detail::absorb_prefix(mu, 0, options);
    mu.absorb(cipher_detail::as_byte_span(std::forward<MT>(msg)));
    return ml_dsa_detail::verify_mu<TagT>(pk, mu.finish(), cipher_detail::as_byte_span(std::forward<ST>(signature)));
}

// HashML-DSA

template <typename TagT, SpanConvertible KT, typename HashT>
auto hash_ml_dsa_sign(TagT const&, KT&& priv, HashT const& hash, ml_dsa_options options = {}, pubkey_random rng = {})
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return ml_dsa_sign_qrk<TagT, hash_qrk_t>{ {}, as_start(hash), cipher_detail::as_byte_span(std::forward<KT>(priv)), std::move(options), std::move(rng) } / int8;
}

template <typename TagT, SpanConvertible PT, SpanConvertible ST, typename HashT>
auto hash_ml_dsa_verify(TagT const&, PT&& pub, ST&& signature, HashT const& hash, ml_dsa_options options = {})
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return ml_dsa_verify_qrk<TagT, hash_qrk_t>{ {}, as_start(hash), cipher_detail::as_byte_span(std::forward<PT>(pub)),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), std::move(options) } / int8;
}

// the signature of a digest PH(M) computed elsewhere with the hash
template <typename TagT, SpanConvertible KT, SpanConvertible DT, typename HashT>
std::vector<unsigned char> hash_ml_dsa_sign_digest(TagT const&, KT&& priv, DT&& digest, HashT const&, ml_dsa_options const& options = {},
    pubkey_random const& rng = {})
{
    ml_dsa_detail::check_context(options);
    const auto k = ml_dsa_detail::load_private<TagT>(cipher_detail::as_byte_span(std::forward<KT>(priv)));
    ml_dsa_detail::mu_hasher mu{ k.tr };
    ml_dsa_detail::absorb_prefix(mu, 1, options);
    ml_dsa_detail::absorb_prehash<cvt_start_quark_t<HashT>>(mu, cipher_detail::as_byte_span(std::forward<DT>(digest)));
    return ml_dsa_detail::sign_mu<TagT>(k, mu.finish(), ml_dsa_detail::rnd_of(options, rng));
}

template <typename TagT, SpanConvertible PT, SpanConvertible DT, SpanConvertible ST, typename HashT>
bool hash_ml_dsa_verify_digest(TagT const&, PT&& pub, DT&& digest, ST&& signature, HashT const&, ml_dsa_options const& options = {})
{
    ml_dsa_detail::check_context(options);
    const auto pk = cipher_detail::as_byte_span(std::forward<PT>(pub));
    ml_dsa_detail::check_public<TagT>(pk);
    ml_dsa_detail::mu_hasher mu{ ml_dsa_detail::shake256({ pk }, 64) };
    ml_dsa_detail::absorb_prefix(mu, 1, options);
    ml_dsa_detail::absorb_prehash<cvt_start_quark_t<HashT>>(mu, cipher_detail::as_byte_span(std::forward<DT>(digest)));
    return ml_dsa_detail::verify_mu<TagT>(pk, mu.finish(), cipher_detail::as_byte_span(std::forward<ST>(signature)));
}

template <typename TagT, SpanConvertible KT, SpanConvertible MT, typename HashT>
std::vector<unsigned char> hash_ml_dsa_sign_message(TagT const& tag, KT&& priv, MT&& msg, HashT const& hash, ml_dsa_options const& options = {},
    pubkey_random const& rng = {})
{
    ml_dsa_detail::hasher<cvt_start_quark_t<HashT>> h{ as_start(hash) };
    const auto m = cipher_detail::as_byte_span(std::forward<MT>(msg));
    h.input(m.data(), m.size());
    return hash_ml_dsa_sign_digest(tag, std::forward<KT>(priv), h.digest(), hash, options, rng);
}

template <typename TagT, SpanConvertible PT, SpanConvertible MT, SpanConvertible ST, typename HashT>
bool hash_ml_dsa_verify_message(TagT const& tag, PT&& pub, MT&& msg, ST&& signature, HashT const& hash, ml_dsa_options const& options = {})
{
    ml_dsa_detail::hasher<cvt_start_quark_t<HashT>> h{ as_start(hash) };
    const auto m = cipher_detail::as_byte_span(std::forward<MT>(msg));
    h.input(m.data(), m.size());
    return hash_ml_dsa_verify_digest(tag, std::forward<PT>(pub), h.digest(), std::forward<ST>(signature), hash, options);
}

}
