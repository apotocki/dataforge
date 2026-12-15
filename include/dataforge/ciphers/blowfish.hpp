/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include "../detail/quarks.hpp"

#include "modes.hpp"

#include "../detail/ciphers/blowfish.hpp"

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler, CipherMode ModeT = block_cipher_mode>
struct blowfish_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_quark_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode, eax_mode>, "blowfish: unsupported mode (supported: block modes, EAX)");

    cbyte_span_t key;
    ModeT mode;
    bool compat_mode;

    template <SpanOfIntegrals<8> KT, typename ... EHArgTs>
    blowfish_qrk(bool cm_val, KT key_val, ModeT mode_val, EHArgTs&& ... ehargs)
        : cvt_quark_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ reinterpret_cast<const unsigned char*>(key_val.data()), key_val.size() }
        , mode{ mode_val }
        , compat_mode{ cm_val }
    {}

    template <SpanOfIntegrals<8> KT, SpanOfIntegrals<8> IVT = cbyte_span_t, typename ... EHArgTs>
    blowfish_qrk(
        bool cm_val,
        KT key_val,
        cipher_mode_type cmt_val = cipher_mode_type::ECB,
        IVT iv_val = {},
        padding_type pt_val = padding_type::zero,
        EHArgTs&& ... ehargs)
            : blowfish_qrk{ cm_val, key_val, block_cipher_mode{ cmt_val, cipher_detail::as_byte_span(iv_val), pt_val }, std::forward<EHArgTs>(ehargs) ... }
    {}
};

// blowfish(cm, key, cbc(iv, padding_type::pkcs)); blowfish(cm, key, eax(nonce, aad)): EAX (a tag of 1 to 8 bytes)
template <SpanConvertible KT, CipherMode ModeT>
auto blowfish(bool cm, KT&& key, ModeT mode)
{
    return blowfish_qrk<throw_error_handler, ModeT>{ cm, std::span{ key }, mode };
}

template <SpanConvertible KT, SpanConvertible IVT = cbyte_span_t>
auto blowfish(
    bool cm,
    KT&& key,
    cipher_mode_type cmt = cipher_mode_type::ECB,
    IVT&& iv = {},
    padding_type pt = padding_type::zero)
{
    return blowfish_qrk<>{ cm, std::span{ key }, cmt, std::span{ iv }, pt };
}

}

#include "../detail/ciphers/blowfish.hpp"
#include "../detail/utility/basic_block_cipher.hpp"
#include "../detail/utility/message_aead.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT, typename ErrorHandlerT>
struct cvt_resolver<FromQuarkT, blowfish_qrk<ErrorHandlerT>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<blowfish_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestTagT, typename ErrorHandlerT>
struct cvt_resolver<blowfish_qrk<ErrorHandlerT>, DestTagT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<blowfish_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQuarkT, typename ErrorHandlerT>
struct cvt_resolver<FromQuarkT, blowfish_qrk<ErrorHandlerT, eax_mode>>
{
    using type = eax_encrypter<blowfish_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestTagT, typename ErrorHandlerT>
struct cvt_resolver<blowfish_qrk<ErrorHandlerT, eax_mode>, DestTagT>
{
    using type = eax_decrypter<blowfish_cipher_type_factory, ErrorHandlerT>;
};

}
