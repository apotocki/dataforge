/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// HC-128 and HC-256 stream ciphers (Hongjun Wu; eSTREAM software portfolio):
//
//   int8 | hc128(key16, iv16) / int8          encryption
//   int8 / hc128(key16, iv16) | int8          decryption
//   int8 | hc256(key32, iv32) / int8
//
// The key and the IV are read when the converter is made. Decryption is the same operation as
// encryption (the keystream is xored with the input); one encrypter encrypts one message.

#include "../detail/quarks.hpp"
#include "modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

template <unsigned int BitsV, typename ErrorHandlerT = throw_error_handler>
struct hc_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    cbyte_span_t key;
    cbyte_span_t iv;

    template <typename ... EHArgTs>
    hc_qrk(cbyte_span_t key_val, cbyte_span_t iv_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }, key{ key_val }, iv{ iv_val }
    {}
};

template <SpanConvertible KT, SpanConvertible IVT>
auto hc128(KT&& key, IVT&& iv)
{
    return hc_qrk<128>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<IVT>(iv)) };
}

template <SpanConvertible KT, SpanConvertible IVT>
auto hc256(KT&& key, IVT&& iv)
{
    return hc_qrk<256>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<IVT>(iv)) };
}

}

#include "../detail/ciphers/hc.hpp"
#include "../detail/utility/stream_cipher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, hc_qrk<128, ErrorHandlerT>>
{
    using type = stream_cipher_converter<hc128_keystream, ErrorHandlerT, true>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<hc_qrk<128, ErrorHandlerT>, DestQrkT>
{
    using type = stream_cipher_converter<hc128_keystream, ErrorHandlerT, false>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, hc_qrk<256, ErrorHandlerT>>
{
    using type = stream_cipher_converter<hc256_keystream, ErrorHandlerT, true>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<hc_qrk<256, ErrorHandlerT>, DestQrkT>
{
    using type = stream_cipher_converter<hc256_keystream, ErrorHandlerT, false>;
};

}
