/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SOSEMANUK stream cipher (eSTREAM software portfolio): a key of 1 to 32 bytes, a 16-byte IV.
//
//   int8 | sosemanuk(key, iv16) / int8        encryption
//   int8 / sosemanuk(key, iv16) | int8        decryption
//
// The key and the IV are read when the converter is made. Decryption is the same operation as
// encryption (the keystream is xored with the input); one encrypter encrypts one message.

#include "../detail/quarks.hpp"
#include "modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler>
struct sosemanuk_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    cbyte_span_t key;
    cbyte_span_t iv;

    template <typename ... EHArgTs>
    sosemanuk_qrk(cbyte_span_t key_val, cbyte_span_t iv_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }, key{ key_val }, iv{ iv_val }
    {}
};

template <SpanConvertible KT, SpanConvertible IVT>
auto sosemanuk(KT&& key, IVT&& iv)
{
    return sosemanuk_qrk<>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<IVT>(iv)) };
}

}

#include "../detail/ciphers/sosemanuk.hpp"
#include "../detail/utility/stream_cipher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, sosemanuk_qrk<ErrorHandlerT>>
{
    using type = stream_cipher_converter<sosemanuk_keystream, ErrorHandlerT, true>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<sosemanuk_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = stream_cipher_converter<sosemanuk_keystream, ErrorHandlerT, false>;
};

}
