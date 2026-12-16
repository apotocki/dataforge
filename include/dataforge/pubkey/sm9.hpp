/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SM9 (GM/T 0044-2016, GB/T 38635-2020): identity-based cryptography over the 256-bit BN curve.
// A key generation center holds a master key (a scalar of 32 bytes) and publishes the master
// public key; it gives each user the private key for the user's ID. Anyone encrypts to an ID or
// verifies a signature of an ID with the master public key alone.
//
//     auto ks = sm9_generate_master_key();                 // the signature master key
//     auto ppubs = sm9_sign_master_public_key(ks);         // 129 bytes (a point of G2)
//     auto ds = sm9_sign_user_key(ks, "Alice");            // 65 bytes (a point of G1)
//     int8 | sm9_sign(ds, ppubs)                           // h || S, 97 bytes
//     int8 | sm9_verify(ppubs, "Alice", signature)         // nothing; throws if wrong
//
//     auto ke = sm9_generate_master_key();                 // the encryption master key
//     auto ppube = sm9_encrypt_master_public_key(ke);      // 65 bytes (a point of G1)
//     auto de = sm9_encrypt_user_key(ke, "Bob");           // 129 bytes (a point of G2)
//     int8 | sm9_encrypt(ppube, "Bob")                     // C1 (64) || C3 (32) || C2
//     int8 | sm9_decrypt(de, "Bob")
//     int8 | sm9_encrypt(ppube, "Bob", sm9_encryption_mode::sm4_cbc) // C2 = IV || SM4-CBC
//     int8 | sm9_decrypt(de, "Bob", sm9_encryption_mode::sm4_cbc)
//     int8 | sm9_encrypt(ppube, "Bob", { .format = sm9_ciphertext_format::der, .mac = sm9_mac::hmac_sm3 }) // as GmSSL
//     int8 | sm9_decrypt(de, "Bob", sm9_ciphertext_format::der) // the mode from EnType
//
// Also: the functions sm9_sign_message, sm9_verify_message (-> bool), sm9_encrypt_message,
// sm9_decrypt_message; the key encapsulation sm9_wrap_key / sm9_unwrap_key; the key exchange
// sm9_key_exchange (user keys from sm9_exchange_user_key; the ephemeral private key may be given with
// the tag sm9_ephemeral_key). The hid defaults to the standard's
// (1 signature, 2 key exchange, 3 encryption). An ID is a byte span; a string literal is taken
// without its terminating zero. The encryption is the KDF stream of the standard by default, or SM4
// (ECB and CBC with PKCS#7 padding, OFB, CFB; the mode is not in the raw ciphertext, the decryption is
// given the same mode), or SM9Cipher of GM/T 0080 (with the mode). C3 is SM3(C2 || K2) of the standard or
// HMAC-SM3(K2, C2) of GmSSL (sm9_mac); the decryption takes either. The key formats: sm9_keys.hpp.
// The signature quark hashes the message as a stream and signs in finish(); the encryption quarks
// collect the whole input. Random numbers come from std::random_device unless an
// sm9_random is given. Wrong keys throw std::invalid_argument. Not constant-time.

#include "sm2.hpp" // sm2_detail::id_span, the quark machinery
#include "../detail/pubkey/sm9.hpp"

namespace dataforge {

struct sm9_sign_qrk : cvt_qrk<void>
{
    cbyte_span_t key;          // ds
    cbyte_span_t master_key;   // Ppub-s
    sm9_signature_format format;
    sm9_random rng;
};

struct sm9_verify_qrk : cvt_qrk<void>
{
    cbyte_span_t master_key;   // Ppub-s
    cbyte_span_t id;
    cbyte_span_t signature;
    unsigned char hid;
    sm9_signature_format format;
};

struct sm9_encrypt_qrk : cvt_qrk<void>
{
    cbyte_span_t master_key;   // Ppub-e
    cbyte_span_t id;
    sm9_encryption_options options;
    sm9_random rng;

    void check() const
    {
        sm9_detail::check_mode(options.mode);
        (void)sm9_detail::g1_point(master_key, "master public key");
    }
    std::array<cbyte_span_t*, 2> param_spans() noexcept { return { &master_key, &id }; }
    std::vector<unsigned char> derive(cbyte_span_t msg) const
    {
        return sm9_detail::encrypt(sm9_detail::g1_point(master_key, "master public key"), id, msg, options, rng);
    }
};

struct sm9_decrypt_qrk : cvt_qrk<void>
{
    cbyte_span_t key;          // de
    cbyte_span_t id;
    sm9_encryption_mode mode;  // of the raw form
    sm9_ciphertext_format format;

    void check() const
    {
        sm9_detail::check_mode(mode);
        (void)sm9_detail::g2_point(key, "private key");
    }
    std::array<cbyte_span_t*, 2> param_spans() noexcept { return { &key, &id }; }
    std::vector<unsigned char> derive(cbyte_span_t ct) const
    {
        const auto de = sm9_detail::g2_point(key, "private key");
        return format == sm9_ciphertext_format::der ? sm9_detail::decrypt_der(de, id, ct) : sm9_detail::decrypt(de, id, ct, mode);
    }
};

// a random master key
inline std::array<unsigned char, 32> sm9_generate_master_key(sm9_random const& rng = {})
{
    std::array<unsigned char, 32> r;
    sm9_detail::random_scalar(rng).to_be(r.data());
    return r;
}

// Ppub-s = ks P2
template <SpanConvertible KT>
std::array<unsigned char, 129> sm9_sign_master_public_key(KT&& ks)
{
    auto const& e = sm9_detail::engine();
    return sm9_detail::encode_g2(e.g2_mul_affine(sm9_detail::scalar_of(cipher_detail::as_byte_span(std::forward<KT>(ks)), "master key"), e.p2()));
}

// Ppub-e = ke P1
template <SpanConvertible KT>
std::array<unsigned char, 65> sm9_encrypt_master_public_key(KT&& ke)
{
    auto const& c = sm9_detail::engine().g1();
    return sm9_detail::encode_g1(c.to_affine(c.mul_base(sm9_detail::scalar_of(cipher_detail::as_byte_span(std::forward<KT>(ke)), "master key"))));
}

// the signature private key ds of an ID
template <SpanConvertible KT, typename IDT>
std::array<unsigned char, 65> sm9_sign_user_key(KT&& ks, IDT const& id, unsigned char hid = sm9_hid_sign)
{
    auto const& c = sm9_detail::engine().g1();
    const auto s = sm9_detail::scalar_of(cipher_detail::as_byte_span(std::forward<KT>(ks)), "master key");
    return sm9_detail::encode_g1(c.to_affine(c.mul_base(sm9_detail::user_scalar(s, sm2_detail::id_span(id), hid))));
}

// the encryption private key de of an ID
template <SpanConvertible KT, typename IDT>
std::array<unsigned char, 129> sm9_encrypt_user_key(KT&& ke, IDT const& id, unsigned char hid = sm9_hid_encrypt)
{
    auto const& e = sm9_detail::engine();
    const auto s = sm9_detail::scalar_of(cipher_detail::as_byte_span(std::forward<KT>(ke)), "master key");
    return sm9_detail::encode_g2(e.g2_mul_affine(sm9_detail::user_scalar(s, sm2_detail::id_span(id), hid), e.p2()));
}

// the key exchange private key of an ID (the encryption master key, hid 2)
template <SpanConvertible KT, typename IDT>
std::array<unsigned char, 129> sm9_exchange_user_key(KT&& ke, IDT const& id)
{
    return sm9_encrypt_user_key(std::forward<KT>(ke), id, sm9_hid_exchange);
}

template <SpanConvertible KT, SpanConvertible MKT>
auto sm9_sign(KT&& key, MKT&& master_key, sm9_signature_format format = sm9_signature_format::raw, sm9_random rng = {})
{
    return sm9_sign_qrk{ {}, cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<MKT>(master_key)),
        format, std::move(rng) } / int8;
}

template <SpanConvertible MKT, typename IDT, SpanConvertible ST>
auto sm9_verify(MKT&& master_key, IDT const& id, ST&& signature, unsigned char hid = sm9_hid_sign,
    sm9_signature_format format = sm9_signature_format::raw)
{
    return sm9_verify_qrk{ {}, cipher_detail::as_byte_span(std::forward<MKT>(master_key)), sm2_detail::id_span(id),
        cipher_detail::as_byte_span(std::forward<ST>(signature)), hid, format } / int8;
}

template <SpanConvertible MKT, typename IDT>
auto sm9_encrypt(MKT&& master_key, IDT const& id, sm9_encryption_options const& options, sm9_random rng = {})
{
    return sm9_encrypt_qrk{ {}, cipher_detail::as_byte_span(std::forward<MKT>(master_key)), sm2_detail::id_span(id), options, std::move(rng) } / int8;
}

template <SpanConvertible MKT, typename IDT>
auto sm9_encrypt(MKT&& master_key, IDT const& id, sm9_encryption_mode mode, unsigned char hid = sm9_hid_encrypt, sm9_random rng = {})
{
    return sm9_encrypt(std::forward<MKT>(master_key), id, sm9_encryption_options{ .mode = mode, .hid = hid }, std::move(rng));
}

template <SpanConvertible MKT, typename IDT>
auto sm9_encrypt(MKT&& master_key, IDT const& id, unsigned char hid = sm9_hid_encrypt, sm9_random rng = {})
{
    return sm9_encrypt(std::forward<MKT>(master_key), id, sm9_encryption_mode::stream, hid, std::move(rng));
}

template <SpanConvertible KT, typename IDT>
auto sm9_decrypt(KT&& key, IDT const& id, sm9_encryption_mode mode = sm9_encryption_mode::stream)
{
    return sm9_decrypt_qrk{ {}, cipher_detail::as_byte_span(std::forward<KT>(key)), sm2_detail::id_span(id), mode, sm9_ciphertext_format::raw } / int8;
}

// der: the mode is the EnType of SM9Cipher; raw: the stream
template <SpanConvertible KT, typename IDT>
auto sm9_decrypt(KT&& key, IDT const& id, sm9_ciphertext_format format)
{
    return sm9_decrypt_qrk{ {}, cipher_detail::as_byte_span(std::forward<KT>(key)), sm2_detail::id_span(id), sm9_encryption_mode::stream, format } / int8;
}

template <SpanConvertible KT, SpanConvertible MKT, SpanConvertible MT>
std::vector<unsigned char> sm9_sign_message(KT&& key, MKT&& master_key, MT&& msg,
    sm9_signature_format format = sm9_signature_format::raw, sm9_random const& rng = {})
{
    const auto ds = sm9_detail::g1_point(cipher_detail::as_byte_span(std::forward<KT>(key)), "private key");
    const auto ppubs = sm9_detail::g2_point(cipher_detail::as_byte_span(std::forward<MKT>(master_key)), "master public key");
    const auto m = cipher_detail::as_byte_span(std::forward<MT>(msg));
    sm3_detail::sm3_impl h;
    const unsigned char prefix = 2;
    h.input(&prefix, 1);
    if (!m.empty()) h.input(m.data(), m.size());
    return sm9_detail::encode_signature(sm9_detail::sign(h, ds, ppubs, rng), format);
}

template <SpanConvertible MKT, typename IDT, SpanConvertible MT, SpanConvertible ST>
bool sm9_verify_message(MKT&& master_key, IDT const& id, MT&& msg, ST&& signature, unsigned char hid = sm9_hid_sign,
    sm9_signature_format format = sm9_signature_format::raw)
{
    const auto ppubs = sm9_detail::g2_point(cipher_detail::as_byte_span(std::forward<MKT>(master_key)), "master public key");
    sm9_detail::signature sig;
    if (!sm9_detail::decode_signature(cipher_detail::as_byte_span(std::forward<ST>(signature)), format, sig)) return false;
    const auto m = cipher_detail::as_byte_span(std::forward<MT>(msg));
    sm3_detail::sm3_impl h;
    const unsigned char prefix = 2;
    h.input(&prefix, 1);
    if (!m.empty()) h.input(m.data(), m.size());
    return sm9_detail::verify(h, ppubs, sm2_detail::id_span(id), hid, sig);
}

template <SpanConvertible MKT, typename IDT, SpanConvertible MT>
std::vector<unsigned char> sm9_encrypt_message(MKT&& master_key, IDT const& id, MT&& msg, sm9_encryption_options const& options,
    sm9_random const& rng = {})
{
    return sm9_detail::encrypt(sm9_detail::g1_point(cipher_detail::as_byte_span(std::forward<MKT>(master_key)), "master public key"),
        sm2_detail::id_span(id), cipher_detail::as_byte_span(std::forward<MT>(msg)), options, rng);
}

template <SpanConvertible MKT, typename IDT, SpanConvertible MT>
std::vector<unsigned char> sm9_encrypt_message(MKT&& master_key, IDT const& id, MT&& msg, sm9_encryption_mode mode,
    unsigned char hid = sm9_hid_encrypt, sm9_random const& rng = {})
{
    return sm9_encrypt_message(std::forward<MKT>(master_key), id, std::forward<MT>(msg), sm9_encryption_options{ .mode = mode, .hid = hid }, rng);
}

template <SpanConvertible MKT, typename IDT, SpanConvertible MT>
std::vector<unsigned char> sm9_encrypt_message(MKT&& master_key, IDT const& id, MT&& msg, unsigned char hid = sm9_hid_encrypt,
    sm9_random const& rng = {})
{
    return sm9_encrypt_message(std::forward<MKT>(master_key), id, std::forward<MT>(msg), sm9_encryption_mode::stream, hid, rng);
}

template <SpanConvertible KT, typename IDT, SpanConvertible CT>
std::vector<unsigned char> sm9_decrypt_message(KT&& key, IDT const& id, CT&& ciphertext,
    sm9_encryption_mode mode = sm9_encryption_mode::stream)
{
    return sm9_detail::decrypt(sm9_detail::g2_point(cipher_detail::as_byte_span(std::forward<KT>(key)), "private key"),
        sm2_detail::id_span(id), cipher_detail::as_byte_span(std::forward<CT>(ciphertext)), mode);
}

template <SpanConvertible KT, typename IDT, SpanConvertible CT>
std::vector<unsigned char> sm9_decrypt_message(KT&& key, IDT const& id, CT&& ciphertext, sm9_ciphertext_format format)
{
    const auto de = sm9_detail::g2_point(cipher_detail::as_byte_span(std::forward<KT>(key)), "private key");
    const auto ct = cipher_detail::as_byte_span(std::forward<CT>(ciphertext));
    return format == sm9_ciphertext_format::der ? sm9_detail::decrypt_der(de, sm2_detail::id_span(id), ct)
        : sm9_detail::decrypt(de, sm2_detail::id_span(id), ct, sm9_encryption_mode::stream);
}

// the key encapsulation: a key of klen bytes for the ID and its encapsulation C (x || y, 64 bytes)
struct sm9_wrapped_key
{
    std::vector<unsigned char> key;
    std::array<unsigned char, 64> ciphertext;
};

template <SpanConvertible MKT, typename IDT>
sm9_wrapped_key sm9_wrap_key(MKT&& master_key, IDT const& id, size_t klen, unsigned char hid = sm9_hid_encrypt, sm9_random const& rng = {})
{
    if (!klen) throw std::invalid_argument("sm9: the key size must be positive");
    auto r = sm9_detail::encapsulate(sm9_detail::g1_point(cipher_detail::as_byte_span(std::forward<MKT>(master_key)), "master public key"),
        sm2_detail::id_span(id), hid, klen, klen, rng);
    return { std::move(r.key), r.c };
}

template <SpanConvertible KT, typename IDT, SpanConvertible CT>
std::vector<unsigned char> sm9_unwrap_key(KT&& key, IDT const& id, CT&& ciphertext, size_t klen)
{
    if (!klen) throw std::invalid_argument("sm9: the key size must be positive");
    const auto de = sm9_detail::g2_point(cipher_detail::as_byte_span(std::forward<KT>(key)), "private key");
    const auto c = sm9_detail::g1_point(cipher_detail::as_byte_span(std::forward<CT>(ciphertext)), "encapsulated key");
    auto k = sm9_detail::decapsulate(de, sm2_detail::id_span(id), c, klen);
    if (std::all_of(k.begin(), k.end(), [](unsigned char x) { return x == 0; })) throw std::runtime_error("sm9: decapsulation failed");
    return k;
}

// the tag of the key exchange constructor that takes the ephemeral private key r (32 bytes, big-endian)
using sm9_ephemeral_key_t = sm2_ephemeral_key_t;
inline constexpr sm9_ephemeral_key_t sm9_ephemeral_key{};

// one party of the SM9 key exchange; the ephemeral key is made by the constructor, or given:
//     sm9_key_exchange a{ da, ppube, "Alice", "Bob", true, sm9_ephemeral_key, r_a };
// r out of [1, N - 1] throws std::invalid_argument("sm9: wrong ephemeral private key...").
// The private key and r are wiped by the destructor.
class sm9_key_exchange
{
    static_assert(std::is_trivially_copyable_v<sm9_detail::g2_affine> && std::is_trivially_copyable_v<sm9_detail::elem>);

public:
    struct result
    {
        std::vector<unsigned char> key;
        std::array<unsigned char, 32> confirmation;          // to send: SB (responder) or SA (initiator)
        std::array<unsigned char, 32> expected_confirmation; // to compare with the peer's: S1 (initiator), S2 (responder)
    };

    // key: this side's exchange private key (sm9_exchange_user_key), master_key: Ppub-e
    template <SpanConvertible KT, SpanConvertible MKT, typename IDT, typename PIDT>
    sm9_key_exchange(KT&& key, MKT&& master_key, IDT const& own_id, PIDT const& peer_id, bool initiator,
        unsigned char hid = sm9_hid_exchange, sm9_random const& rng = {})
        : sm9_key_exchange(init_tag{}, cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<MKT>(master_key)),
            sm2_detail::id_span(own_id), sm2_detail::id_span(peer_id), initiator)
    {
        set_ephemeral(sm9_detail::random_scalar(rng), hid);
    }

    template <SpanConvertible KT, SpanConvertible MKT, typename IDT, typename PIDT, SpanConvertible RT>
    sm9_key_exchange(KT&& key, MKT&& master_key, IDT const& own_id, PIDT const& peer_id, bool initiator,
        sm9_ephemeral_key_t, RT&& r, unsigned char hid = sm9_hid_exchange)
        : sm9_key_exchange(init_tag{}, cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<MKT>(master_key)),
            sm2_detail::id_span(own_id), sm2_detail::id_span(peer_id), initiator)
    {
        set_ephemeral(sm9_detail::scalar_of(cipher_detail::as_byte_span(std::forward<RT>(r)), "ephemeral private key"), hid);
    }

    ~sm9_key_exchange()
    {
        kdf_detail::secure_zero(&de_, sizeof de_);
        kdf_detail::secure_zero(&r_, sizeof r_);
    }

    // 04 || x || y of R, to send to the peer
    std::array<unsigned char, 65> ephemeral_key() const { return sm9_detail::encode_g1(rpub_); }

    template <SpanConvertible RT>
    result compute(RT&& peer_ephemeral, size_t klen) const
    {
        const auto pr = sm9_detail::g1_point(cipher_detail::as_byte_span(std::forward<RT>(peer_ephemeral)), "ephemeral key of the peer");
        auto r = sm9_detail::key_exchange(initiator_, de_, ppube_, r_, own_id_, peer_id_, rpub_, pr, klen);
        return { std::move(r.key), r.confirmation, r.expected_confirmation };
    }

private:
    struct init_tag {};

    // the long-term part; the object is complete after it, so the destructor wipes de_ if the
    // ephemeral key then fails
    sm9_key_exchange(init_tag, cbyte_span_t key, cbyte_span_t master_key, cbyte_span_t own_id, cbyte_span_t peer_id, bool initiator)
        : initiator_{ initiator }, own_id_(own_id.begin(), own_id.end()), peer_id_(peer_id.begin(), peer_id.end())
    {
        ppube_ = sm9_detail::g1_point(master_key, "master public key");
        de_ = sm9_detail::g2_point(key, "private key");
    }

    void set_ephemeral(sm9_detail::elem const& r, unsigned char hid)
    {
        r_ = r;
        auto const& c = sm9_detail::engine().g1();
        rpub_ = c.to_affine(c.mul(r_, sm9_detail::user_public(ppube_, peer_id_, hid)));
    }

    bool initiator_;
    std::vector<unsigned char> own_id_, peer_id_;
    sm9_detail::g2_affine de_{};
    sm9_detail::g1_affine ppube_, rpub_;
    sm9_detail::elem r_{};
};

}

namespace dataforge::sm9_detail {

class sign_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit sign_impl(sm9_sign_qrk const& q)
        : format_{ q.format }, rng_{ q.rng }
    {
        ds_ = g1_point(q.key, "private key");
        ppubs_ = g2_point(q.master_key, "master public key");
        const unsigned char prefix = 2;
        init_.input(&prefix, 1);
        h_ = init_;
    }

    size_t digest_length() const noexcept { return sig_.size(); }
    std::span<digest_word_type> digest_span() noexcept { return { sig_.data(), sig_.size() }; }
    void input(const void* data, size_t len) { h_.input(data, len); }
    void reset() { h_ = init_; }
    void finalize() { sig_ = encode_signature(sign(h_, ds_, ppubs_, rng_), format_); }

private:
    sm9_signature_format format_;
    sm9_random rng_;
    g1_affine ds_;
    g2_affine ppubs_;
    sm3_detail::sm3_impl init_, h_;
    std::vector<unsigned char> sig_;
};

class verify_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit verify_impl(sm9_verify_qrk const& q)
        : hid_{ q.hid }
    {
        ppubs_ = g2_point(q.master_key, "master public key");
        id_.assign(q.id.begin(), q.id.end());
        valid_ = decode_signature(q.signature, q.format, sig_);
        const unsigned char prefix = 2;
        init_.input(&prefix, 1);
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
        if (!valid_ || !verify(h_, ppubs_, id_, hid_, sig_)) throw signature_verification_failed("sm9: signature verification failed");
    }

private:
    unsigned char hid_;
    g2_affine ppubs_;
    std::vector<unsigned char> id_;
    signature sig_{};
    bool valid_;
    bool done_ = false;
    sm3_detail::sm3_impl init_, h_;
    unsigned char dummy_[1] = {};
};

}

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, sm9_sign_qrk>
{
    using type = digest_generic_pusher<sm9_detail::sign_impl>;
};

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, sm9_verify_qrk>
{
    using type = digest_generic_pusher<sm9_detail::verify_impl>;
};

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, sm9_encrypt_qrk>
{
    using type = buffered_puller<kdf_detail::kdf_converter<sm9_encrypt_qrk>>;
};

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, sm9_decrypt_qrk>
{
    using type = buffered_puller<kdf_detail::kdf_converter<sm9_decrypt_qrk>>;
};

}
