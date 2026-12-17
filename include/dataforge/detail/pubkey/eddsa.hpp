/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// X25519, X448 (RFC 7748) and EdDSA (RFC 8032): Ed25519, Ed25519ctx, Ed25519ph, Ed448, Ed448ph over
// the curves of edwards.hpp; the sign and verify quarks shared by curve25519.hpp and curve448.hpp.
// Not constant-time.

#include <algorithm>
#include <array>
#include <cassert>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "../quarks.hpp"
#include "../../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../ecc/edwards.hpp"
#include "../hashes/sha2.hpp"
#include "../hashes/sha3.hpp"
#include "../hashes/digest_generic_pusher.hpp"
#include "../hashes/kdf.hpp" // kdf_converter
#include "errors.hpp"
#include "random.hpp"

namespace dataforge {

// pure: Ed25519, Ed448 (Ed448 takes a context too); ctx: Ed25519ctx (for Ed448 the same as pure);
// ph: Ed25519ph, Ed448ph (the message is hashed first: SHA-512, SHAKE256 to 64 bytes)
enum class eddsa_variant
{
    pure,
    ctx,
    ph
};

namespace eddsa_detail {

using limb_t = ecc_detail::default_limb_t;
using kdf_detail::secure_zero;

template <typename LimbT> using curve25519_type = ecc_detail::edwards_curve<LimbT, 32 / sizeof(LimbT)>;
template <typename LimbT> using curve448_type = ecc_detail::edwards_curve<LimbT, 56 / sizeof(LimbT)>;

inline constexpr ecc_detail::edwards_params edwards25519{
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
    -1,
    "52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3",
    "216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a",
    "6666666666666666666666666666666666666666666666666666666666666658",
    "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
    8, 32
};

inline constexpr ecc_detail::edwards_params edwards448{
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    1,
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffff6756",
    "4f1970c66bed0ded221d15a622bf36da9e146570470f1767ea6de324a3d3a46412ae1af72ab66511433b80e18b00938e2626a82bc70cc05e",
    "693f46716eb6bc248876203756c9c7624bea73736ca3984087789c1e05a0c2d73ad3ff1ce67c39c4fdbd132c4ed7c8ad9808795bf230fa14",
    "3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3",
    4, 57
};

template <typename LimbT = limb_t>
curve25519_type<LimbT> const& curve25519()
{
    static const curve25519_type<LimbT> c{ edwards25519 };
    return c;
}

template <typename LimbT = limb_t>
curve448_type<LimbT> const& curve448()
{
    static const curve448_type<LimbT> c{ edwards448 };
    return c;
}

// SHA-512 with the output as bytes
class sha512_hash
{
public:
    void input(const void* p, size_t n) { if (n) h_.input(p, n); }
    void final(unsigned char* out)
    {
        h_.finalize();
        auto w = h_.digest_span();
        for (size_t i = 0; i < 8; ++i) {
            for (size_t b = 0; b < 8; ++b) out[8 * i + b] = static_cast<unsigned char>(w[i] >> (56 - 8 * b));
        }
    }

private:
    sha2_detail::sha2_impl<sha2_type::sha512> h_;
};

// SHAKE256 to OutV bytes (at most the rate, 136)
template <size_t OutV>
class shake256_hash
{
public:
    void input(const void* p, size_t n) { if (n) h_.input(p, n); }
    void final(unsigned char* out)
    {
        h_.finalize();
        auto w = h_.digest_span();
        for (size_t i = 0; i < OutV; ++i) out[i] = static_cast<unsigned char>(w[i / 8] >> (8 * (i % 8)));
    }

private:
    sha3_detail::sha3_impl h_{ 256, 8 * OutV, 0x1f };
};

// the curve's choices
struct ed25519_traits
{
    static constexpr const char* name = "ed25519";
    static constexpr size_t key_size = 32;      // the private key, the public key, R and S
    static constexpr size_t hash_size = 64;
    static constexpr size_t prehash_size = 64;
    using hash = sha512_hash;
    using prehash = sha512_hash;
    template <typename LimbT = limb_t> static auto const& curve() { return curve25519<LimbT>(); }

    static void clamp(unsigned char* h) noexcept
    {
        h[0] &= 248;
        h[31] &= 127;
        h[31] |= 64;
    }

    // dom2(phflag, context), only for Ed25519ctx and Ed25519ph
    static void dom(hash& h, eddsa_variant v, std::span<const unsigned char> ctx)
    {
        if (v == eddsa_variant::pure) return;
        static constexpr char prefix[] = "SigEd25519 no Ed25519 collisions";
        h.input(prefix, sizeof(prefix) - 1);
        const unsigned char b[2] = { static_cast<unsigned char>(v == eddsa_variant::ph), static_cast<unsigned char>(ctx.size()) };
        h.input(b, 2);
        h.input(ctx.data(), ctx.size());
    }
};

struct ed448_traits
{
    static constexpr const char* name = "ed448";
    static constexpr size_t key_size = 57;
    static constexpr size_t hash_size = 114;
    static constexpr size_t prehash_size = 64;
    using hash = shake256_hash<114>;
    using prehash = shake256_hash<64>;
    template <typename LimbT = limb_t> static auto const& curve() { return curve448<LimbT>(); }

    static void clamp(unsigned char* h) noexcept
    {
        h[0] &= 252;
        h[56] = 0;
        h[55] |= 128;
    }

    // dom4(phflag, context), always
    static void dom(hash& h, eddsa_variant v, std::span<const unsigned char> ctx)
    {
        static constexpr char prefix[] = "SigEd448";
        h.input(prefix, sizeof(prefix) - 1);
        const unsigned char b[2] = { static_cast<unsigned char>(v == eddsa_variant::ph), static_cast<unsigned char>(ctx.size()) };
        h.input(b, 2);
        h.input(ctx.data(), ctx.size());
    }
};

template <typename TraitsT>
[[noreturn]] void fail(const char* what)
{
    throw std::invalid_argument(std::string(TraitsT::name) + ": " + what);
}

template <typename TraitsT>
void check_params(eddsa_variant v, std::span<const unsigned char> ctx)
{
    if (v != eddsa_variant::pure && v != eddsa_variant::ctx && v != eddsa_variant::ph) fail<TraitsT>("unknown variant");
    if (ctx.size() > 255) fail<TraitsT>("the context is longer than 255 bytes");
    if (std::is_same_v<TraitsT, ed25519_traits> && v == eddsa_variant::pure && !ctx.empty()) {
        fail<TraitsT>("a context needs eddsa_variant::ctx or eddsa_variant::ph");
    }
}

// a little-endian integer modulo the field's modulus (plain)
template <typename FieldT>
typename FieldT::elem reduce_le(FieldT const& f, const unsigned char* p, size_t n) noexcept
{
    using elem = typename FieldT::elem;
    elem acc = elem::zero();
    for (size_t i = n; i-- > 0;) {
        for (int b = 0; b < 8; ++b) f.add(acc, acc, acc);
        f.add(acc, acc, elem::from_limb(p[i]));
    }
    return acc;
}

// the expanded private key: the scalar s (clamped, plain), the prefix, the public key A
template <typename TraitsT, typename LimbT>
struct expanded_key
{
    using elem = typename std::remove_cvref_t<decltype(TraitsT::template curve<LimbT>())>::elem;
    elem s;
    std::array<unsigned char, TraitsT::key_size> prefix;
    std::array<unsigned char, TraitsT::key_size> pub;

    ~expanded_key()
    {
        s = elem::zero();
        secure_zero(prefix.data(), prefix.size());
    }
};

template <typename TraitsT, typename LimbT = limb_t>
expanded_key<TraitsT, LimbT> expand(std::span<const unsigned char> priv)
{
    if (priv.size() != TraitsT::key_size) {
        fail<TraitsT>(("wrong private key size, " + std::to_string(TraitsT::key_size) + " bytes expected").c_str());
    }
    auto const& c = TraitsT::template curve<LimbT>();
    unsigned char h[TraitsT::hash_size];
    typename TraitsT::hash hs;
    hs.input(priv.data(), priv.size());
    hs.final(h);
    TraitsT::clamp(h);
    expanded_key<TraitsT, LimbT> k;
    using elem = typename expanded_key<TraitsT, LimbT>::elem;
    k.s = elem::from_le(h, (std::min)(TraitsT::key_size, elem::byte_size));
    std::copy(h + TraitsT::key_size, h + 2 * TraitsT::key_size, k.prefix.begin());
    c.encode(k.pub.data(), c.mul_base(k.s));
    secure_zero(h, sizeof(h));
    return k;
}

// PH(M) for ph, M otherwise
template <typename TraitsT>
std::vector<unsigned char> message_of(eddsa_variant v, std::span<const unsigned char> msg)
{
    if (v != eddsa_variant::ph) return { msg.begin(), msg.end() };
    std::vector<unsigned char> m(TraitsT::prehash_size);
    typename TraitsT::prehash ph;
    ph.input(msg.data(), msg.size());
    ph.final(m.data());
    return m;
}

// the signature R || S of RFC 8032 5.1.6 / 5.2.6 of m: the message, or PH(M) for ph (computed elsewhere, as a stream)
template <typename TraitsT, typename LimbT = limb_t>
std::vector<unsigned char> sign_representative(expanded_key<TraitsT, LimbT> const& k, eddsa_variant v, std::span<const unsigned char> ctx,
    std::span<const unsigned char> m)
{
    constexpr size_t b = TraitsT::key_size;
    check_params<TraitsT>(v, ctx);
    if (v == eddsa_variant::ph && m.size() != TraitsT::prehash_size) fail<TraitsT>("wrong size of PH(M)");
    auto const& c = TraitsT::template curve<LimbT>();
    auto const& fl = c.fl();
    unsigned char h[TraitsT::hash_size];
    typename TraitsT::hash hr;
    TraitsT::dom(hr, v, ctx);
    hr.input(k.prefix.data(), b);
    hr.input(m.data(), m.size());
    hr.final(h);
    const auto r = reduce_le(fl, h, sizeof(h));
    std::vector<unsigned char> sig(2 * b);
    c.encode(sig.data(), c.mul_base(r));
    typename TraitsT::hash hk;
    TraitsT::dom(hk, v, ctx);
    hk.input(sig.data(), b);
    hk.input(k.pub.data(), b);
    hk.input(m.data(), m.size());
    hk.final(h);
    const auto kk = reduce_le(fl, h, sizeof(h));
    // S = (r + k s) mod L
    auto sm = fl.to_mont(k.s);
    auto s = fl.to_mont(kk);
    fl.mul(s, s, sm);
    fl.add(s, s, fl.to_mont(r));
    s = fl.from_mont(s);
    s.to_le(sig.data() + b, (std::min)(b, sizeof(s.v)));
    sm = decltype(sm)::zero();
    secure_zero(h, sizeof(h));
    return sig;
}

// the signature of the message M
template <typename TraitsT, typename LimbT = limb_t>
std::vector<unsigned char> sign(expanded_key<TraitsT, LimbT> const& k, eddsa_variant v, std::span<const unsigned char> ctx,
    std::span<const unsigned char> msg)
{
    check_params<TraitsT>(v, ctx);
    return sign_representative<TraitsT, LimbT>(k, v, ctx, message_of<TraitsT>(v, msg));
}

// the verification state: the public key, the signature, H(dom || R || A || ...) waiting for M or PH(M)
template <typename TraitsT, typename LimbT = limb_t>
class verifier
{
public:
    using curve_t = std::remove_cvref_t<decltype(TraitsT::template curve<LimbT>())>;

    verifier(std::span<const unsigned char> pub, std::span<const unsigned char> sig, eddsa_variant v, std::span<const unsigned char> ctx)
        : v_{ v }
    {
        constexpr size_t b = TraitsT::key_size;
        check_params<TraitsT>(v, ctx);
        if (pub.size() != b) fail<TraitsT>(("wrong public key size, " + std::to_string(b) + " bytes expected").c_str());
        auto const& c = TraitsT::template curve<LimbT>();
        valid_ = sig.size() == 2 * b && c.decode(a_, pub.data()) && c.decode(r_, sig.data());
        if (valid_) {
            // S < L (the top byte of Ed448's S is zero)
            using elem = typename curve_t::elem;
            if (b > elem::byte_size && sig[2 * b - 1]) valid_ = false;
            s_ = elem::from_le(sig.data() + b, (std::min)(b, elem::byte_size));
            if (compare(s_, c.fl().modulus()) >= 0) valid_ = false;
        }
        TraitsT::dom(hk_, v, ctx);
        if (sig.size() >= b) hk_.input(sig.data(), b);
        hk_.input(pub.data(), b);
        init_ = hk_;
    }

    void input(const void* p, size_t n)
    {
        if (v_ == eddsa_variant::ph) ph_.input(p, n);
        else hk_.input(p, n);
    }

    void reset()
    {
        hk_ = init_;
        ph_ = typename TraitsT::prehash{};
    }

    // [c][S]B = [c]R + [c][k]A
    bool finish()
    {
        if (v_ == eddsa_variant::ph) {
            unsigned char m[TraitsT::prehash_size];
            ph_.final(m);
            hk_.input(m, sizeof(m));
        }
        unsigned char h[TraitsT::hash_size];
        hk_.final(h);
        if (!valid_) return false;
        auto const& c = TraitsT::template curve<LimbT>();
        const auto k = reduce_le(c.fl(), h, sizeof(h));
        const auto lhs = c.mul_base(s_);
        const auto rhs = c.add(r_, c.mul(k, a_));
        return c.is_identity(c.mul_cofactor(c.add(lhs, c.neg(rhs))));
    }

private:
    eddsa_variant v_;
    bool valid_;
    typename curve_t::point a_, r_;
    typename curve_t::elem s_;
    typename TraitsT::hash hk_, init_;
    typename TraitsT::prehash ph_;
};

template <typename TraitsT, typename LimbT = limb_t>
bool verify(std::span<const unsigned char> pub, std::span<const unsigned char> sig, eddsa_variant v,
    std::span<const unsigned char> ctx, std::span<const unsigned char> msg)
{
    verifier<TraitsT, LimbT> vf{ pub, sig, v, ctx };
    vf.input(msg.data(), msg.size());
    return vf.finish();
}

// X25519 / X448 (RFC 7748 5): the u-coordinate of k u
template <typename LimbT = limb_t>
std::array<unsigned char, 32> x25519(std::span<const unsigned char> k, std::span<const unsigned char> u)
{
    auto const& f = curve25519<LimbT>().fp();
    using elem = typename std::remove_cvref_t<decltype(f)>::elem;
    assert(k.size() == 32 && u.size() == 32); // checked by x25519(), x25519_public_key()
    unsigned char kb[32], ub[32];
    std::copy_n(k.data(), sizeof(kb), kb);
    std::copy_n(u.data(), sizeof(ub), ub);
    kb[0] &= 248;
    kb[31] &= 127;
    kb[31] |= 64;
    ub[31] &= 127;
    elem ks = elem::from_le(kb, 32);
    const elem r = f.from_mont(ecc_detail::x_ladder(f, ks, 255, f.to_mont(elem::from_le(ub, 32)), f.to_mont(elem::from_limb(121665))));
    std::array<unsigned char, 32> o;
    r.to_le(o.data(), 32);
    ks = elem::zero();
    secure_zero(kb, sizeof(kb));
    return o;
}

template <typename LimbT = limb_t>
std::array<unsigned char, 56> x448(std::span<const unsigned char> k, std::span<const unsigned char> u)
{
    auto const& f = curve448<LimbT>().fp();
    using elem = typename std::remove_cvref_t<decltype(f)>::elem;
    assert(k.size() == 56 && u.size() == 56); // checked by x448(), x448_public_key()
    unsigned char kb[56];
    std::copy_n(k.data(), sizeof(kb), kb);
    kb[0] &= 252;
    kb[55] |= 128;
    elem ks = elem::from_le(kb, 56);
    const elem r = f.from_mont(ecc_detail::x_ladder(f, ks, 448, f.to_mont(elem::from_le(u.data(), 56)), f.to_mont(elem::from_limb(39081))));
    std::array<unsigned char, 56> o;
    r.to_le(o.data(), 56);
    ks = elem::zero();
    secure_zero(kb, sizeof(kb));
    return o;
}

}

// the quarks: the signature collects the message (EdDSA reads it twice), the verification hashes it
// as a stream
template <typename TraitsT>
struct eddsa_sign_qrk : cvt_qrk<void>
{
    cbyte_span_t key;
    cbyte_span_t context;
    eddsa_variant variant;

    void check() const
    {
        eddsa_detail::check_params<TraitsT>(variant, context);
        (void)eddsa_detail::expand<TraitsT>(key);
    }
    std::array<cbyte_span_t*, 2> param_spans() noexcept { return { &key, &context }; }
    std::vector<unsigned char> derive(cbyte_span_t msg) const
    {
        return eddsa_detail::sign<TraitsT>(eddsa_detail::expand<TraitsT>(key), variant, context, msg);
    }
};

template <typename TraitsT>
struct eddsa_verify_qrk : cvt_qrk<void>
{
    cbyte_span_t key;
    cbyte_span_t signature;
    cbyte_span_t context;
    eddsa_variant variant;
};

namespace eddsa_detail {

template <typename TraitsT>
class verify_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit verify_impl(eddsa_verify_qrk<TraitsT> const& q)
        : v_{ q.key, q.signature, q.variant, q.context }, init_{ v_ }
    {}

    size_t digest_length() const noexcept { return 0; }
    std::span<digest_word_type> digest_span() noexcept { return { dummy_, 0 }; }
    void input(const void* data, size_t len) { v_.input(data, len); }
    void reset() { v_ = init_; done_ = false; }

    // once per message (a pull may ask again for the empty output)
    void finalize()
    {
        if (done_) return;
        done_ = true;
        if (!v_.finish()) throw signature_verification_failed(std::string(TraitsT::name) + ": signature verification failed");
    }

private:
    verifier<TraitsT> v_, init_;
    bool done_ = false;
    unsigned char dummy_[1] = {};
};

}

template <IntegralBasedQuark<8> FromQuarkT, typename TraitsT>
struct cvt_resolver<FromQuarkT, eddsa_sign_qrk<TraitsT>>
{
    using type = buffered_puller<kdf_detail::kdf_converter<eddsa_sign_qrk<TraitsT>>>;
};

template <IntegralBasedQuark<8> FromQuarkT, typename TraitsT>
struct cvt_resolver<FromQuarkT, eddsa_verify_qrk<TraitsT>>
{
    using type = digest_generic_pusher<eddsa_detail::verify_impl<TraitsT>>;
};

}
