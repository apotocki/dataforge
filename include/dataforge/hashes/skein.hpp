/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Skein 1.3 (a SHA-3 finalist) with a 256, 512 or 1024-bit state:
//
//     int8 | skein512() | base16l                Skein-512-512
//     int8 | skein512(256) | base16l             Skein-512-256: the output size in bits, a multiple of 8
//     int8 | skein256(), skein1024()             Skein-256-256, Skein-1024-1024
//     int8 | skein512(512, key) | base16l        Skein-MAC with a key of any length
//
// The output may be longer than the state. The key is read when the converter is made; reset()
// and the next message reuse it. Personalization, nonces and tree hashing are not provided.

#include "../detail/quarks.hpp"
#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../detail/hashes/skein.hpp"

namespace dataforge {

template <size_t Nw>
struct skein_qrk : cvt_qrk<void>
{
    size_t bits;
    cbyte_span_t key;

    skein_qrk(size_t b, cbyte_span_t k) : bits{ b }, key{ k } {}
};

template <SpanConvertible KT = cbyte_span_t>
auto skein256(size_t bits = 256, KT&& key = {})
{
    return skein_qrk<4>{ bits, cipher_detail::as_byte_span(std::forward<KT>(key)) } / int8;
}

template <SpanConvertible KT = cbyte_span_t>
auto skein512(size_t bits = 512, KT&& key = {})
{
    return skein_qrk<8>{ bits, cipher_detail::as_byte_span(std::forward<KT>(key)) } / int8;
}

template <SpanConvertible KT = cbyte_span_t>
auto skein1024(size_t bits = 1024, KT&& key = {})
{
    return skein_qrk<16>{ bits, cipher_detail::as_byte_span(std::forward<KT>(key)) } / int8;
}

}

#include "../detail/hashes/digest_generic_pusher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT, size_t Nw>
struct cvt_resolver<FromQuarkT, skein_qrk<Nw>>
{
    using type = digest_generic_pusher<skein_detail::skein_impl<Nw>>;
};

}
