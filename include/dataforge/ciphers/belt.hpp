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
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode, gcm_mode, dwp_mode>, "belt: unsupported mode (supported: block modes, DWP, GCM)");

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

}
