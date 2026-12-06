/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Poly1305 one-time authenticator (RFC 8439 section 2.5): the 16-byte tag of the input.
//
//     int8 | poly1305(key) | base16l
//
// key: 32 bytes (r || s), used for ONE message only; the converter refuses a second one.

#include "../detail/quarks.hpp"

#include "modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler>
struct poly1305_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    cbyte_span_t key;

    template <typename ... EHArgTs>
    explicit poly1305_qrk(cbyte_span_t key_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ key_val }
    {}
};

template <SpanConvertible KT>
auto poly1305(KT&& key)
{
    return poly1305_qrk<>{ cipher_detail::as_byte_span(std::forward<KT>(key)) } / int8;
}

}

#include "../detail/ciphers/poly1305.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, poly1305_qrk<ErrorHandlerT>>
{
    using type = poly1305_converter<ErrorHandlerT>;
};

}
