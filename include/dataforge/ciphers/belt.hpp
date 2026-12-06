/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include "../detail/quarks.hpp"

#include "modes.hpp"

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler, CipherMode ModeT = block_cipher_mode>
struct belt_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode, dwp_mode, che_mode, wbl_mode, kwp_mode, sde_mode, bde_mode, fmt_mode, gcm_mode>,
        "belt: unsupported mode (supported: block modes, DWP, CHE, WBL, KWP, SDE, BDE, FMT, GCM)");

    cbyte_span_t key;
    ModeT mode;

    struct reversed_ctr_flag {};

    template <SpanOfIntegrals<8> KT, typename ... EHArgTs>
    belt_qrk(KT key_val, ModeT mode_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ reinterpret_cast<const unsigned char*>(key_val.data()), key_val.size() }
        , mode{ mode_val }
    {}

    template <SpanOfIntegrals<8> KT, SpanOfIntegrals<8> IVT = cbyte_span_t, typename ... EHArgTs>
    requires std::is_same_v<ModeT, block_cipher_mode>
    belt_qrk(
        KT key_val,
        cipher_mode_type cmt_val = cipher_mode_type::ECB,
        IVT iv_val = {},
        padding_type pt_val = padding_type::zero,
        EHArgTs&& ... ehargs)
            : belt_qrk{ key_val, block_cipher_mode{ cmt_val, cipher_detail::as_byte_span(iv_val), pt_val }, std::forward<EHArgTs>(ehargs) ... }
    {}
};

template <SpanConvertible KT, CipherMode ModeT>
auto belt(KT&& key, ModeT mode)
{
    return belt_qrk<throw_error_handler, ModeT>{ std::span{ key }, mode };
}

template <SpanConvertible KT, SpanConvertible IVT = cbyte_span_t>
auto belt(
    KT&& key,
    cipher_mode_type cmt = cipher_mode_type::ECB,
    IVT&& iv = {},
    padding_type pt = padding_type::zero)
{
    return belt_qrk<>{ std::span{ key }, cmt, std::span{ iv }, pt };
}

// belt-mac, STB 34.101.31: a 64-bit MAC of the input, keyed hash style:
//     int8 | belt_mac(key) | base16u
template <typename ErrorHandlerT = throw_error_handler>
struct belt_mac_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    cbyte_span_t key; // 16, 24 or 32 bytes

    template <SpanOfIntegrals<8> KT, typename ... EHArgTs>
    explicit belt_mac_qrk(KT key_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ reinterpret_cast<const unsigned char*>(key_val.data()), key_val.size() }
    {}
};

template <SpanConvertible KT>
auto belt_mac(KT&& key)
{
    return belt_mac_qrk<>{ std::span{ key } } / int8;
}

}

#include "../detail/ciphers/belt.hpp"
#include "../detail/utility/basic_block_cipher.hpp"
#include "../detail/utility/gcm_policy.hpp"
#include "../detail/ciphers/belt_dwp.hpp"
#include "../detail/ciphers/belt_mac.hpp"
#include "../detail/ciphers/belt_wide.hpp"
#include "../detail/ciphers/belt_fmt.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, belt_qrk<ErrorHandlerT>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<belt_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<belt_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<belt_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, belt_qrk<ErrorHandlerT, gcm_mode>>
{
    using type = aead_encrypter<shared_algorithm<gcm_block_cipher<belt_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<belt_qrk<ErrorHandlerT, gcm_mode>, DestQrkT>
{
    using type = aead_decrypter<shared_algorithm<gcm_block_cipher<belt_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, belt_qrk<ErrorHandlerT, dwp_mode>>
{
    using type = aead_encrypter<shared_algorithm<belt_dwp_block_cipher<belt_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<belt_qrk<ErrorHandlerT, dwp_mode>, DestQrkT>
{
    using type = aead_decrypter<shared_algorithm<belt_dwp_block_cipher<belt_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, belt_mac_qrk<ErrorHandlerT>>
{
    using type = belt_mac_converter<ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, belt_qrk<ErrorHandlerT, che_mode>>
{
    using type = aead_encrypter<shared_algorithm<belt_che_block_cipher<belt_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<belt_qrk<ErrorHandlerT, che_mode>, DestQrkT>
{
    using type = aead_decrypter<shared_algorithm<belt_che_block_cipher<belt_cipher_type_factory>>, ErrorHandlerT>;
};

// the whole-message transforms
template <typename ModeT> struct belt_wide_policy;
template <> struct belt_wide_policy<wbl_mode> { using type = belt_detail::wbl_policy; };
template <> struct belt_wide_policy<kwp_mode> { using type = belt_detail::kwp_policy; };
template <> struct belt_wide_policy<sde_mode> { using type = belt_detail::sde_policy; };

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT, typename ModeT>
requires (is_one_of_modes_v<ModeT, wbl_mode, kwp_mode, sde_mode>)
struct cvt_resolver<FromQrkT, belt_qrk<ErrorHandlerT, ModeT>>
{
    using type = belt_wide_converter<ErrorHandlerT, typename belt_wide_policy<ModeT>::type, false>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT, typename ModeT>
requires (is_one_of_modes_v<ModeT, wbl_mode, kwp_mode, sde_mode>)
struct cvt_resolver<belt_qrk<ErrorHandlerT, ModeT>, DestQrkT>
{
    using type = belt_wide_converter<ErrorHandlerT, typename belt_wide_policy<ModeT>::type, true>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, belt_qrk<ErrorHandlerT, bde_mode>>
{
    using type = belt_bde_converter<ErrorHandlerT, false>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<belt_qrk<ErrorHandlerT, bde_mode>, DestQrkT>
{
    using type = belt_bde_converter<ErrorHandlerT, true>;
};

// belt-fmt: digits as int8 (mod <= 256) or int16 elements
template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, belt_qrk<ErrorHandlerT, fmt_mode>>
{
    using type = belt_fmt_converter<ErrorHandlerT, unsigned char, false>;
};

template <IntegralBasedQuark<16> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, belt_qrk<ErrorHandlerT, fmt_mode>>
{
    using type = belt_fmt_converter<ErrorHandlerT, uint_least16_t, false>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<belt_qrk<ErrorHandlerT, fmt_mode>, DestQrkT>
{
    using type = belt_fmt_converter<ErrorHandlerT, unsigned char, true>;
};

template <IntegralBasedQuark<16> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<belt_qrk<ErrorHandlerT, fmt_mode>, DestQrkT>
{
    using type = belt_fmt_converter<ErrorHandlerT, uint_least16_t, true>;
};

// belt-krp, STB 34.101.31: key re-preparation (diversification). From the key (16, 24 or 32
// bytes) makes a key of key_size bytes (16, 24 or 32, at most the size of the key) bound to
// the 12-byte level and the 16-byte header.
template <SpanConvertible KT, SpanConvertible LevelT, SpanConvertible HeaderT>
std::vector<unsigned char> belt_krp(KT const& key, size_t key_size, LevelT const& level, HeaderT const& header)
{
    auto k = cipher_detail::as_byte_span(key);
    auto l = cipher_detail::as_byte_span(level);
    auto h = cipher_detail::as_byte_span(header);
    const size_t n = k.size();
    if ((key_size != 16 && key_size != 24 && key_size != 32) || key_size > n) {
        throw std::invalid_argument("belt-krp: wrong key size");
    }
    if (l.size() != 12) throw std::invalid_argument("belt-krp: wrong level size");
    if (h.size() != 16) throw std::invalid_argument("belt-krp: wrong header size");

    uint_least32_t state[8];
    belt_detail::expand_key(k, state, "belt-krp");

    // X = H[4(n - 16) + 2(m - 16) ..+4] || level || header
    unsigned char xb[32];
    std::memcpy(xb, belt_detail::H + 4 * (n - 16) + 2 * (key_size - 16), 4);
    std::memcpy(xb + 4, l.data(), 12);
    std::memcpy(xb + 16, h.data(), 16);
    uint_least32_t x[8];
    le_copy<8, 32>(xb, 32, x);

    belt_detail::compress(state, x);

    unsigned char out[32];
    le_copy<32, 8>(state, 8, out);
    return std::vector<unsigned char>(out, out + key_size);
}

}
