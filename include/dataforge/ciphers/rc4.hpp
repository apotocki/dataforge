/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// RC4 stream cipher.
//
//   int8 | rc4(key, drop) / int8           encryption (decryption is the same: the keystream is
//   int8 / rc4(key, drop) | int8           xored with the input)
//   int8 | rc4_qrk(key, n, skip_bits) / int8
//
// rc4(key, drop): the usual RC4, the first `drop` bytes of the keystream are discarded
// (RC4-drop[N]; 768 or 3072 are common, 0 is plain RC4). rc4_qrk(key, n, skip_bits): the
// generalized RC4 with an S-box of 2^n n-bit words (n = 1..16, 8 by default), skipping the first
// skip_bits bits. The key: 1 byte or more; the quark keeps a reference to it, it must outlive
// the quark (the converters copy the state they need).
//
// RC4 is broken (biased keystream); use it for compatibility only. One encrypter encrypts one
// message: after finish() it reports a key reuse.

#include "../detail/quarks.hpp"

#include "modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler>
struct rc4_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    cbyte_span_t key;
    uint_least64_t skip_bits;
    unsigned int n; // the S-box word size in bits: 1..16 (8 by default)

    template <SpanConvertible KT, typename ... EHArgTs>
    explicit rc4_qrk(KT&& key_val, unsigned int nval = 8, uint_least64_t skip_bits_val = 0, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ cipher_detail::as_byte_span(std::forward<KT>(key_val)) }
        , skip_bits{ skip_bits_val }
        , n{ nval }
    {}
};

template <SpanConvertible KT>
explicit rc4_qrk(KT&&, unsigned int = 8, uint_least64_t = 0) -> rc4_qrk<throw_error_handler>;

template <SpanConvertible KT>
auto rc4(KT&& key, uint_least64_t drop = 0)
{
    return rc4_qrk<>{ std::forward<KT>(key), 8, drop * 8 };
}

}

#include "../detail/ciphers/rc4.hpp"
#include "../detail/utility/stream_cipher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, rc4_qrk<ErrorHandlerT>>
{
    using type = stream_cipher_converter<rc4_keystream, ErrorHandlerT, true>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<rc4_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = stream_cipher_converter<rc4_keystream, ErrorHandlerT, false>;
};

}
