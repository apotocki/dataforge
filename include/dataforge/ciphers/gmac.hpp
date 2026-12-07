/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// GMAC (NIST SP 800-38D): the GCM tag of the input as the additional data, over a block cipher
// with a 128-bit block:
//
//     int8 | gmac(aes(128, key), iv) | base16l           a 16-byte tag
//     int8 | gmac(aes(128, key32), iv, 12)                truncated to 12 bytes (16, 15, 14, 13, 12, 8, 4)
//
// It equals the tag of gcm(iv, message) over an empty plaintext. The cipher is given by its quark
// without a mode (include its header too). The IV (12 bytes recommended, any non-empty size
// accepted) must be unique for each message under a key: the converter authenticates one message
// and refuses a second one (a new quark with a fresh IV). The key and the IV are read when the
// converter is made.

#include "../detail/quarks.hpp"
#include "modes.hpp"

namespace dataforge {

template <typename CipherQrkT, typename ErrorHandlerT = throw_error_handler>
struct gmac_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    CipherQrkT cipher;
    cbyte_span_t iv;
    size_t tag_size;

    template <typename ... EHArgTs>
    gmac_qrk(CipherQrkT const& c, cbyte_span_t i, size_t ts, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }, cipher{ c }, iv{ i }, tag_size{ ts }
    {}
};

template <typename CipherQrkT, SpanConvertible IVT>
auto gmac(CipherQrkT const& cipher, IVT&& iv, size_t tag_size = 16)
{
    return gmac_qrk<CipherQrkT>{ cipher, cipher_detail::as_byte_span(std::forward<IVT>(iv)), tag_size } / int8;
}

}

#include "../detail/utility/gmac.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT, typename CipherQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQuarkT, gmac_qrk<CipherQrkT, ErrorHandlerT>>
{
    using type = gmac_converter<CipherQrkT, ErrorHandlerT>;
};

}
