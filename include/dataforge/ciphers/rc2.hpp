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

template <size_t MaxEffectiveKeyLengthV = 1024, typename ErrorHandlerT = throw_error_handler, CipherMode ModeT = block_cipher_mode>
struct rc2_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode, eax_mode>, "rc2: unsupported mode (supported: block modes, EAX)");

    static_assert(MaxEffectiveKeyLengthV > 0);
    static constexpr size_t max_effective_keylength = MaxEffectiveKeyLengthV;
    size_t effective_keylength;
    cbyte_span_t key;
    ModeT mode;

    template <SpanOfIntegrals<8> KT, typename ... EHArgTs>
    rc2_qrk(KT key_val, size_t t1_val, ModeT mode_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , effective_keylength{ t1_val }
        , key{ reinterpret_cast<const unsigned char*>(key_val.data()), key_val.size() }
        , mode{ mode_val }
    {
        assert(t1_val <= MaxEffectiveKeyLengthV);
        assert(key.size() <= (MaxEffectiveKeyLengthV + 7) / 8);
    }

    template <SpanOfIntegrals<8> KT, SpanOfIntegrals<8> IVT, typename ... EHArgTs>
    rc2_qrk(KT key_val, size_t t1_val, cipher_mode_type cmt_val, IVT iv_val, padding_type pt_val, EHArgTs&& ... ehargs)
        : rc2_qrk{ key_val, t1_val, block_cipher_mode{ cmt_val, cipher_detail::as_byte_span(iv_val), pt_val }, std::forward<EHArgTs>(ehargs) ... }
    {}
};

// rc2(key, cbc(iv, padding_type::pkcs)); rc2(key, eax(nonce, aad)): EAX (a tag of 1 to 8 bytes)
template <SpanConvertible KeyT, CipherMode ModeT>
auto rc2(KeyT&& key, ModeT mode)
{
    return rc2_qrk<1024, throw_error_handler, ModeT>{ std::span{ key }, std::size(key) * 8, mode };
}

template <SpanConvertible KeyT, SpanConvertible IVT = cbyte_span_t>
auto rc2(
    KeyT&& key,
    cipher_mode_type cmt = cipher_mode_type::ECB,
    IVT&& iv = {},
    padding_type pt = padding_type::zero)
{
    return rc2_qrk<>{ std::span{ std::forward<KeyT>(key) }, std::size(key) * 8, cmt, std::span{ std::forward<IVT>(iv) }, pt };
}

}

#include "../detail/ciphers/rc2.hpp"
#include "../detail/utility/basic_block_cipher.hpp"
#include "../detail/utility/message_aead.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT, size_t MaxEffectiveKeyLengthV, typename ErrorHandlerT>
struct cvt_resolver<FromQuarkT, rc2_qrk<MaxEffectiveKeyLengthV, ErrorHandlerT>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<rc2_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestTagT, size_t MaxEffectiveKeyLengthV, typename ErrorHandlerT>
struct cvt_resolver<rc2_qrk<MaxEffectiveKeyLengthV, ErrorHandlerT>, DestTagT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<rc2_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQuarkT, size_t MaxEffectiveKeyLengthV, typename ErrorHandlerT>
struct cvt_resolver<FromQuarkT, rc2_qrk<MaxEffectiveKeyLengthV, ErrorHandlerT, eax_mode>>
{
    using type = eax_encrypter<rc2_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestTagT, size_t MaxEffectiveKeyLengthV, typename ErrorHandlerT>
struct cvt_resolver<rc2_qrk<MaxEffectiveKeyLengthV, ErrorHandlerT, eax_mode>, DestTagT>
{
    using type = eax_decrypter<rc2_cipher_type_factory, ErrorHandlerT>;
};

}
