/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// BLAKE3: a hash, a keyed hash (MAC / PRF) and a key derivation function; the output may have any
// length (a shorter output is a prefix of a longer one).
//
//     int8 | blake3() | base16l                           the 32-byte hash
//     int8 | blake3(64) | base16l                         a 64-byte output
//     int8 | blake3_keyed(key, size = 32) | base16l       keyed_hash: a 32-byte key
//     int8 | blake3_derive_key(context, size = 32)        derive_key: the input is the key material,
//                                                         the context a fixed, application-specific string
//
// The key and the context are read when the converter is made; reset() and the next message
// reuse them. A portable implementation (no SIMD, one chunk at a time).

#include "../detail/quarks.hpp"
#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../detail/hashes/blake3.hpp"

namespace dataforge {

struct blake3_qrk : cvt_qrk<void>
{
    blake3_mode mode;
    cbyte_span_t key; // the key (keyed_hash) or the context string (derive_key)
    size_t size;

    blake3_qrk(blake3_mode m, cbyte_span_t k, size_t sz)
        : mode{ m }, key{ k }, size{ sz }
    {}
};

inline auto blake3(size_t size = 32)
{
    return blake3_qrk{ blake3_mode::hash, {}, size } / int8;
}

template <SpanConvertible KT>
auto blake3_keyed(KT&& key, size_t size = 32)
{
    return blake3_qrk{ blake3_mode::keyed_hash, cipher_detail::as_byte_span(std::forward<KT>(key)), size } / int8;
}

template <SpanConvertible CT>
auto blake3_derive_key(CT&& context, size_t size = 32)
{
    return blake3_qrk{ blake3_mode::derive_key, cipher_detail::as_byte_span(std::forward<CT>(context)), size } / int8;
}

}

#include "../detail/hashes/digest_generic_pusher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, blake3_qrk>
{
    using type = digest_generic_pusher<blake3_detail::blake3_impl>;
};

}
