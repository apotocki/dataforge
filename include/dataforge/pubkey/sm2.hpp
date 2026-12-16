/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SM2 (GB/T 32918-2016, GM/T 0003-2012) over the curve sm2p256v1 with SM3: signature, public key
// encryption and key exchange.
//
// Keys: the private key is 32 bytes (big-endian, in [1, n - 2]); the public key is 65 bytes
// 04 || x || y (64 bytes x || y and the compressed 33 bytes 02 / 03 || x are accepted too).
//
//     auto priv = sm2_generate_private_key();
//     auto pub = sm2_public_key(priv);
//
// Signature (the message is hashed as a stream, Z_A first; the signature comes out in finish()):
//     int8 | sm2_sign(priv)                       r || s, 64 bytes
//     int8 | sm2_sign(priv, id, sm2_signature_format::der)
//     int8 | sm2_verify(pub, signature)           outputs nothing; a wrong signature throws
//                                                 "sm2: signature verification failed" in finish()
//     sm2_sign_message(priv, msg), sm2_verify_message(pub, msg, signature) -> bool
//
// Encryption (the quarks collect the whole input and output the result in finish()):
//     int8 | sm2_encrypt(pub)                     C1 || C3 || C2 (GB/T 32918-2016)
//     int8 | sm2_decrypt(priv)                    "sm2: decryption failed" if C3 does not match
//     sm2_encrypt_message(pub, msg), sm2_decrypt_message(priv, ciphertext)
//     sm2_ciphertext_format::c1c2c3 (the older order), ::der (GM/T 0009, as OpenSSL)
//
// Key exchange (GB/T 32918.3):
//     sm2_key_exchange a{ priv_a, id_a, true }, b{ priv_b, id_b, false };
//     // send a.ephemeral_key() to B and b.ephemeral_key() to A, then
//     auto ka = a.compute(pub_b, id_b, b.ephemeral_key(), 16);
//     auto kb = b.compute(pub_a, id_a, a.ephemeral_key(), 16);
//     // ka.key == kb.key; optionally B sends kb.confirmation (SB), A checks it against
//     // ka.expected_confirmation and sends ka.confirmation (SA), B checks it against kb.expected_confirmation
//     sm2_key_exchange a{ priv_a, id_a, true, sm2_ephemeral_key, r_a }; // a given ephemeral private key
//
// The user ID defaults to "1234567812345678" (GM/T 0009); a string literal is taken without its
// terminating zero. The random numbers come from std::random_device unless an sm2_random is given
// (a function filling a buffer). The keys are read when the converter is made. Wrong keys and
// parameters throw std::invalid_argument. Correct, not hardened: the arithmetic is not
// constant-time (see the TODO notes).

#include "../detail/quarks.hpp"
#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../detail/pubkey/sm2.hpp"
#include "../detail/hashes/digest_generic_pusher.hpp"
#include "../detail/pubkey/errors.hpp"
#include "../detail/hashes/kdf.hpp" // kdf_converter

namespace dataforge {

namespace sm2_detail {

// a byte span; a character array (a string literal) without its terminating zero
template <typename T>
cbyte_span_t id_span(T&& v)
{
    using U = std::remove_cvref_t<T>;
    if constexpr (std::is_array_v<U> && std::is_same_v<std::remove_cv_t<std::remove_extent_t<U>>, char>) {
        const size_t n = std::extent_v<U>;
        return { reinterpret_cast<const unsigned char*>(v), (n && v[n - 1] == 0) ? n - 1 : n };
    } else {
        return cipher_detail::as_byte_span(std::forward<T>(v));
    }
}

}

struct sm2_sign_qrk : cvt_qrk<void>
{
    cbyte_span_t key;
    cbyte_span_t id;
    sm2_signature_format format;
    sm2_random rng;
};

struct sm2_verify_qrk : cvt_qrk<void>
{
    cbyte_span_t key;
    cbyte_span_t signature;
    cbyte_span_t id;
    sm2_signature_format format;
};

struct sm2_encrypt_qrk : cvt_qrk<void>
{
    cbyte_span_t key;
    sm2_ciphertext_format format;
    sm2_random rng;

    void check() const { (void)sm2_detail::public_point(sm2_detail::curve(), key); }
    std::array<cbyte_span_t*, 1> param_spans() noexcept { return { &key }; }
    std::vector<unsigned char> derive(cbyte_span_t msg) const
    {
        auto const& c = sm2_detail::curve();
        return sm2_detail::encrypt(c, sm2_detail::public_point(c, key), msg, format, rng);
    }
};

struct sm2_decrypt_qrk : cvt_qrk<void>
{
    cbyte_span_t key;
    sm2_ciphertext_format format;

    void check() const { (void)sm2_detail::private_scalar(sm2_detail::curve(), key); }
    std::array<cbyte_span_t*, 1> param_spans() noexcept { return { &key }; }
    std::vector<unsigned char> derive(cbyte_span_t ct) const
    {
        auto const& c = sm2_detail::curve();
        return sm2_detail::decrypt(c, sm2_detail::private_scalar(c, key), ct, format);
    }
};

template <SpanConvertible KT, typename IDT = std::string_view>
auto sm2_sign(KT&& key, IDT const& id = sm2_default_id, sm2_signature_format format = sm2_signature_format::raw, sm2_random rng = {})
{
    return sm2_sign_qrk{ {}, cipher_detail::as_byte_span(std::forward<KT>(key)), sm2_detail::id_span(id), format, std::move(rng) } / int8;
}

template <SpanConvertible KT, SpanConvertible ST, typename IDT = std::string_view>
auto sm2_verify(KT&& key, ST&& signature, IDT const& id = sm2_default_id, sm2_signature_format format = sm2_signature_format::raw)
{
    return sm2_verify_qrk{ {}, cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<ST>(signature)),
        sm2_detail::id_span(id), format } / int8;
}

template <SpanConvertible KT>
auto sm2_encrypt(KT&& key, sm2_ciphertext_format format = sm2_ciphertext_format::c1c3c2, sm2_random rng = {})
{
    return sm2_encrypt_qrk{ {}, cipher_detail::as_byte_span(std::forward<KT>(key)), format, std::move(rng) } / int8;
}

template <SpanConvertible KT>
auto sm2_decrypt(KT&& key, sm2_ciphertext_format format = sm2_ciphertext_format::c1c3c2)
{
    return sm2_decrypt_qrk{ {}, cipher_detail::as_byte_span(std::forward<KT>(key)), format } / int8;
}

// a random private key
inline std::array<unsigned char, 32> sm2_generate_private_key(sm2_random const& rng = {})
{
    auto const& c = sm2_detail::curve();
    auto d = sm2_detail::random_scalar(c, rng);
    typename sm2_detail::curve_t::elem nm1;
    ecc_detail::sub(nm1, c.fn().modulus(), sm2_detail::curve_t::elem::from_limb(1));
    while (!(compare(d, nm1) < 0)) d = sm2_detail::random_scalar(c, rng);
    std::array<unsigned char, 32> r;
    d.to_be(r.data());
    return r;
}

// the public key 04 || x || y of a private key
template <SpanConvertible KT>
std::array<unsigned char, 65> sm2_public_key(KT&& key)
{
    auto const& c = sm2_detail::curve();
    const auto p = sm2_detail::public_of(c, sm2_detail::private_scalar(c, cipher_detail::as_byte_span(std::forward<KT>(key))));
    std::array<unsigned char, 65> r;
    c.encode(r.data(), p);
    return r;
}

// Z = SM3(ENTL || ID || a || b || xG || yG || xA || yA) of a public key
template <SpanConvertible KT, typename IDT = std::string_view>
std::array<unsigned char, 32> sm2_za(KT&& key, IDT const& id = sm2_default_id)
{
    auto const& c = sm2_detail::curve();
    return sm2_detail::za(c, sm2_detail::public_point(c, cipher_detail::as_byte_span(std::forward<KT>(key))), sm2_detail::id_span(id));
}

template <SpanConvertible KT, SpanConvertible MT, typename IDT = std::string_view>
std::vector<unsigned char> sm2_sign_message(KT&& key, MT&& msg, IDT const& id = sm2_default_id,
    sm2_signature_format format = sm2_signature_format::raw, sm2_random const& rng = {})
{
    auto const& c = sm2_detail::curve();
    const auto d = sm2_detail::private_scalar(c, cipher_detail::as_byte_span(std::forward<KT>(key)));
    const auto z = sm2_detail::za(c, sm2_detail::id_span(id), sm2_detail::public_of(c, d));
    const auto m = cipher_detail::as_byte_span(std::forward<MT>(msg));
    sm3_detail::sm3_impl h;
    h.input(z.data(), z.size());
    if (!m.empty()) h.input(m.data(), m.size());
    unsigned char e[32];
    sm2_detail::sm3_digest(h, e);
    return sm2_detail::encode_signature(sm2_detail::sign_digest(c, d, e, rng), format);
}

template <SpanConvertible KT, SpanConvertible MT, SpanConvertible ST, typename IDT = std::string_view>
bool sm2_verify_message(KT&& key, MT&& msg, ST&& signature, IDT const& id = sm2_default_id,
    sm2_signature_format format = sm2_signature_format::raw)
{
    auto const& c = sm2_detail::curve();
    const auto p = sm2_detail::public_point(c, cipher_detail::as_byte_span(std::forward<KT>(key)));
    sm2_detail::signature<sm2_detail::curve_t> sig;
    if (!sm2_detail::decode_signature(cipher_detail::as_byte_span(std::forward<ST>(signature)), format, sig)) return false;
    const auto z = sm2_detail::za(c, sm2_detail::id_span(id), p);
    const auto m = cipher_detail::as_byte_span(std::forward<MT>(msg));
    sm3_detail::sm3_impl h;
    h.input(z.data(), z.size());
    if (!m.empty()) h.input(m.data(), m.size());
    unsigned char e[32];
    sm2_detail::sm3_digest(h, e);
    return sm2_detail::verify_digest(c, p, e, sig);
}

template <SpanConvertible KT, SpanConvertible MT>
std::vector<unsigned char> sm2_encrypt_message(KT&& key, MT&& msg,
    sm2_ciphertext_format format = sm2_ciphertext_format::c1c3c2, sm2_random const& rng = {})
{
    auto const& c = sm2_detail::curve();
    return sm2_detail::encrypt(c, sm2_detail::public_point(c, cipher_detail::as_byte_span(std::forward<KT>(key))),
        cipher_detail::as_byte_span(std::forward<MT>(msg)), format, rng);
}

template <SpanConvertible KT, SpanConvertible CT>
std::vector<unsigned char> sm2_decrypt_message(KT&& key, CT&& ciphertext, sm2_ciphertext_format format = sm2_ciphertext_format::c1c3c2)
{
    auto const& c = sm2_detail::curve();
    return sm2_detail::decrypt(c, sm2_detail::private_scalar(c, cipher_detail::as_byte_span(std::forward<KT>(key))),
        cipher_detail::as_byte_span(std::forward<CT>(ciphertext)), format);
}

// the tag of the key exchange constructors that take the ephemeral private key r (32 bytes, big-endian)
// instead of making it: to reproduce the examples of the standards or to check other implementations
struct sm2_ephemeral_key_t
{
    explicit sm2_ephemeral_key_t() = default;
};
inline constexpr sm2_ephemeral_key_t sm2_ephemeral_key{};

// one party of the SM2 key exchange; the ephemeral key is made by the constructor, or given:
//     sm2_key_exchange a{ priv_a, id_a, true, sm2_ephemeral_key, r_a };
// r out of [1, n - 1] throws std::invalid_argument("sm2: wrong ephemeral private key...").
// The private key and r are wiped by the destructor.
class sm2_key_exchange
{
    using curve_t = sm2_detail::curve_t;
    static_assert(std::is_trivially_copyable_v<typename curve_t::elem>);

public:
    struct result
    {
        std::vector<unsigned char> key;
        std::array<unsigned char, 32> confirmation;          // to send: SB (responder) or SA (initiator)
        std::array<unsigned char, 32> expected_confirmation; // to compare with the peer's: S1 (initiator), S2 (responder)
    };

    template <SpanConvertible KT, typename IDT = std::string_view>
    sm2_key_exchange(KT&& key, IDT&& id, bool initiator, sm2_random const& rng = {})
        : sm2_key_exchange(init_tag{}, cipher_detail::as_byte_span(std::forward<KT>(key)), sm2_detail::id_span(id), initiator)
    {
        set_ephemeral(sm2_detail::random_scalar(sm2_detail::curve(), rng));
    }

    template <SpanConvertible KT, typename IDT, SpanConvertible RT>
    sm2_key_exchange(KT&& key, IDT&& id, bool initiator, sm2_ephemeral_key_t, RT&& r)
        : sm2_key_exchange(init_tag{}, cipher_detail::as_byte_span(std::forward<KT>(key)), sm2_detail::id_span(id), initiator)
    {
        set_ephemeral(sm2_detail::ephemeral_scalar(sm2_detail::curve(), cipher_detail::as_byte_span(std::forward<RT>(r))));
    }

    ~sm2_key_exchange()
    {
        kdf_detail::secure_zero(&d_, sizeof d_);
        kdf_detail::secure_zero(&r_, sizeof r_);
    }

    // 04 || x || y of the ephemeral key R, to send to the peer
    std::array<unsigned char, 65> ephemeral_key() const
    {
        std::array<unsigned char, 65> r;
        sm2_detail::curve().encode(r.data(), rpub_);
        return r;
    }

    // the shared key of klen bytes from the peer's public key, ID and ephemeral key
    template <SpanConvertible PT, typename IDT, SpanConvertible RT>
    result compute(PT&& peer_key, IDT&& peer_id, RT&& peer_ephemeral, size_t klen) const
    {
        auto const& c = sm2_detail::curve();
        const auto pp = sm2_detail::public_point(c, cipher_detail::as_byte_span(std::forward<PT>(peer_key)));
        typename curve_t::affine pr;
        if (!c.decode(pr, cipher_detail::as_byte_span(std::forward<RT>(peer_ephemeral)))) {
            throw std::invalid_argument("sm2: wrong ephemeral key of the peer (a point on the curve expected)");
        }
        auto r = sm2_detail::key_exchange(c, initiator_, d_, pub_, id_, r_, rpub_, pp, sm2_detail::id_span(std::forward<IDT>(peer_id)), pr, klen);
        return { std::move(r.key), r.confirmation, r.expected_confirmation };
    }

private:
    struct init_tag {};

    // the long-term part; the object is complete after it, so the destructor wipes d_ if the
    // ephemeral key then fails
    sm2_key_exchange(init_tag, cbyte_span_t key, cbyte_span_t id, bool initiator)
        : initiator_{ initiator }, id_(id.begin(), id.end())
    {
        auto const& c = sm2_detail::curve();
        d_ = sm2_detail::private_scalar(c, key);
        pub_ = sm2_detail::public_of(c, d_);
    }

    void set_ephemeral(typename curve_t::elem const& r)
    {
        auto const& c = sm2_detail::curve();
        r_ = r;
        rpub_ = c.to_affine(c.mul_base(r_));
    }

    bool initiator_;
    typename curve_t::elem d_{}, r_{};
    typename curve_t::affine pub_, rpub_;
    std::vector<unsigned char> id_;
};

}

namespace dataforge::sm2_detail {

// the streaming signature: SM3 of Z || M, signed in finalize()
class sign_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit sign_impl(sm2_sign_qrk const& q)
        : format_{ q.format }, rng_{ q.rng }
    {
        auto const& c = curve();
        d_ = private_scalar(c, q.key);
        const auto z = za(c, q.id, public_of(c, d_));
        init_.input(z.data(), z.size());
        h_ = init_;
    }

    size_t digest_length() const noexcept { return sig_.size(); }
    std::span<digest_word_type> digest_span() noexcept { return { sig_.data(), sig_.size() }; }
    void input(const void* data, size_t len) { h_.input(data, len); }
    void reset() { h_ = init_; }

    void finalize()
    {
        unsigned char e[fsize];
        sm3_digest(h_, e);
        sig_ = encode_signature(sign_digest(curve(), d_, e, rng_), format_);
    }

private:
    sm2_signature_format format_;
    sm2_random rng_;
    curve_t::elem d_;
    sm3_detail::sm3_impl init_, h_;
    std::vector<unsigned char> sig_;
};

class verify_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit verify_impl(sm2_verify_qrk const& q)
    {
        auto const& c = curve();
        pub_ = public_point(c, q.key);
        valid_ = decode_signature(q.signature, q.format, sig_);
        const auto z = za(c, q.id, pub_);
        init_.input(z.data(), z.size());
        h_ = init_;
    }

    size_t digest_length() const noexcept { return 0; }
    std::span<digest_word_type> digest_span() noexcept { return { dummy_, 0 }; }
    void input(const void* data, size_t len) { h_.input(data, len); }
    void reset() { h_ = init_; done_ = false; }

    // once per message (a pull may ask again for the empty output)
    void finalize()
    {
        if (done_) return;
        done_ = true;
        unsigned char e[fsize];
        sm3_digest(h_, e);
        if (!valid_ || !verify_digest(curve(), pub_, e, sig_)) throw signature_verification_failed("sm2: signature verification failed");
    }

private:
    curve_t::affine pub_;
    signature<curve_t> sig_;
    bool valid_;
    bool done_ = false;
    sm3_detail::sm3_impl init_, h_;
    unsigned char dummy_[1] = {};
};

}

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, sm2_sign_qrk>
{
    using type = digest_generic_pusher<sm2_detail::sign_impl>;
};

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, sm2_verify_qrk>
{
    using type = digest_generic_pusher<sm2_detail::verify_impl>;
};

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, sm2_encrypt_qrk>
{
    using type = buffered_puller<kdf_detail::kdf_converter<sm2_encrypt_qrk>>;
};

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, sm2_decrypt_qrk>
{
    using type = buffered_puller<kdf_detail::kdf_converter<sm2_decrypt_qrk>>;
};

}
