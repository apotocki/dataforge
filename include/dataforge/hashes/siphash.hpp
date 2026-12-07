/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SipHash (Aumasson, Bernstein, 2012): a short-input PRF / MAC with a 16-byte key.
//
//     int8 | siphash(key) | base16l          SipHash-2-4, an 8-byte tag
//     int8 | siphash128(key) | base16l       the 128-bit variant, a 16-byte tag
//     int8 | siphash(key, 1, 3)              SipHash-1-3 (c compression, d finalization rounds)
//
// The tag bytes are the little-endian words, as the reference implementation outputs them
// (a hash table that wants the 64-bit value reads them as little-endian). The key is read when
// the converter is made; reset() and the next message reuse it. A wrong key size or zero rounds
// throw std::invalid_argument then.

#include "../detail/quarks.hpp"
#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

struct siphash_qrk : cvt_qrk<void>
{
    cbyte_span_t key;
    size_t size; // 8 or 16
    unsigned int crounds, drounds;

    siphash_qrk(cbyte_span_t k, size_t sz, unsigned int c, unsigned int d)
        : key{ k }, size{ sz }, crounds{ c }, drounds{ d }
    {}
};

template <SpanConvertible KT>
auto siphash(KT&& key, unsigned int crounds = 2, unsigned int drounds = 4)
{
    return siphash_qrk{ cipher_detail::as_byte_span(std::forward<KT>(key)), 8, crounds, drounds } / int8;
}

template <SpanConvertible KT>
auto siphash128(KT&& key, unsigned int crounds = 2, unsigned int drounds = 4)
{
    return siphash_qrk{ cipher_detail::as_byte_span(std::forward<KT>(key)), 16, crounds, drounds } / int8;
}

}

#include "../detail/hashes/siphash.hpp"
#include "../detail/hashes/digest_generic_pusher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, siphash_qrk>
{
    using type = digest_generic_pusher<siphash_detail::siphash_impl>;
};

}
