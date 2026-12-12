/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Rabbit stream cipher (eSTREAM software portfolio, RFC 4503): key 16 bytes, an optional IV of 8
// bytes (without it the key alone sets the state, as Crypto++ Rabbit; with it, as RabbitWithIV).
// The byte order of the eSTREAM reference code (RFC 4503 prints its vectors with the bytes reversed).
//
//   int8 | rabbit(key16, iv8) / int8          encryption
//   int8 / rabbit(key16, iv8) | int8          decryption
//   int8 | rabbit(key16) / int8               no IV
//
// The key and the IV are read when the converter is made. Decryption is the same operation as
// encryption (the keystream is xored with the input); one encrypter encrypts one message.

#include "../detail/quarks.hpp"
#include "modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler>
struct rabbit_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    cbyte_span_t key;
    cbyte_span_t iv;

    template <typename ... EHArgTs>
    rabbit_qrk(cbyte_span_t key_val, cbyte_span_t iv_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }, key{ key_val }, iv{ iv_val }
    {}
};

template <SpanConvertible KT>
auto rabbit(KT&& key)
{
    return rabbit_qrk<>{ cipher_detail::as_byte_span(std::forward<KT>(key)), {} };
}

template <SpanConvertible KT, SpanConvertible IVT>
auto rabbit(KT&& key, IVT&& iv)
{
    return rabbit_qrk<>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<IVT>(iv)) };
}

}

#include "../detail/ciphers/rabbit.hpp"
#include "../detail/utility/stream_cipher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, rabbit_qrk<ErrorHandlerT>>
{
    using type = stream_cipher_converter<rabbit_keystream, ErrorHandlerT, true>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<rabbit_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = stream_cipher_converter<rabbit_keystream, ErrorHandlerT, false>;
};

}
