/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// KMAC (NIST SP 800-185): a MAC on Keccak (cSHAKE) with a key of any length, an output of any
// length and an optional customization string.
//
//     int8 | kmac128(key, size) | base16l                 KMAC128, `size` bytes
//     int8 | kmac256(key, size, "My App"sv) | base16l    KMAC256 with a customization string
//     int8 | kmacxof128(key, size), kmacxof256(...)      KMACXOF128 / KMACXOF256
//
// The size is in bytes (SP 800-185 counts L in bits: L = 8 * size). KMAC binds the output length
// into the tag, so kmac128(key, 32) is not a prefix of kmac128(key, 64); the XOF variants do not,
// and a shorter output of them is a prefix of a longer one. The key and the customization string
// are read when the converter is made; reset() and the next message reuse them.

#include "../detail/quarks.hpp"
#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

struct kmac_qrk : cvt_qrk<void>
{
    size_t security; // 128 or 256
    cbyte_span_t key;
    cbyte_span_t custom;
    size_t size;
    bool xof;

    kmac_qrk(size_t sec, cbyte_span_t k, cbyte_span_t s, size_t sz, bool x)
        : security{ sec }, key{ k }, custom{ s }, size{ sz }, xof{ x }
    {}
};

template <SpanConvertible KT, SpanConvertible ST = cbyte_span_t>
auto kmac128(KT&& key, size_t size, ST&& custom = {})
{
    return kmac_qrk{ 128, cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<ST>(custom)), size, false } / int8;
}

template <SpanConvertible KT, SpanConvertible ST = cbyte_span_t>
auto kmac256(KT&& key, size_t size, ST&& custom = {})
{
    return kmac_qrk{ 256, cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<ST>(custom)), size, false } / int8;
}

template <SpanConvertible KT, SpanConvertible ST = cbyte_span_t>
auto kmacxof128(KT&& key, size_t size, ST&& custom = {})
{
    return kmac_qrk{ 128, cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<ST>(custom)), size, true } / int8;
}

template <SpanConvertible KT, SpanConvertible ST = cbyte_span_t>
auto kmacxof256(KT&& key, size_t size, ST&& custom = {})
{
    return kmac_qrk{ 256, cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<ST>(custom)), size, true } / int8;
}

}

#include "../detail/hashes/kmac.hpp"
#include "../detail/hashes/digest_generic_pusher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, kmac_qrk>
{
    using type = digest_generic_pusher<kmac_detail::kmac_impl>;
};

}
