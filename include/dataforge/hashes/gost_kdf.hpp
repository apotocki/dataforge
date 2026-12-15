/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The key derivation functions of R 50.1.113-2016 (RFC 7836 4.4, 4.5) on HMAC_GOSTR3411_2012_256 (HMAC with
// Streebog-256):
//
//     kdf_gostr3411_2012_256(key, label, seed)          // 32 bytes: HMAC(K, 01 || label || 00 || seed || 01 || 00)
//     kdf_tree_gostr3411_2012_256(key, label, seed, size, r = 1)
//                                                       // K(1) || K(2) || ..., K(i) = HMAC(K, [i]_r || label || 00
//                                                       // || seed || [L]), L = 8 size bits, [L] big-endian, minimal
//
// The output of KDF_TREE is `size` bytes (a multiple of 32 or not: the last block is cut); r is the size of the
// counter in bytes (1 to 4).

#include <span>
#include <stdexcept>
#include <vector>

#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../quark_push_iterator.hpp"
#include "hmac.hpp"
#include "streebog.hpp"

namespace dataforge {

namespace gost_kdf_detail {

inline std::vector<unsigned char> hmac256(std::span<const unsigned char> key, std::vector<unsigned char> const& data)
{
    std::vector<unsigned char> out;
    (quark_push_iterator{ int8 | hmac(streebog256, key), std::back_inserter(out) } << std::span<const unsigned char>{ data }).finish();
    return out;
}

}

template <SpanConvertible KT, SpanConvertible LT, SpanConvertible ST>
std::vector<unsigned char> kdf_tree_gostr3411_2012_256(KT&& key, LT&& label, ST&& seed, size_t size, unsigned r = 1)
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(key));
    const auto l = cipher_detail::as_byte_span(std::forward<LT>(label));
    const auto s = cipher_detail::as_byte_span(std::forward<ST>(seed));
    if (r < 1 || r > 4) throw std::invalid_argument("kdf_tree: the counter size must be 1 to 4 bytes");
    if (!size) throw std::invalid_argument("kdf_tree: the key size must be positive");
    const size_t blocks = (size + 31) / 32;
    if (r < 4 && blocks >= (size_t{ 1 } << (8 * r))) throw std::invalid_argument("kdf_tree: the key is too long for the counter");
    // [L]: the length in bits, big-endian, without leading zero bytes
    std::vector<unsigned char> lb;
    for (unsigned long long bits = static_cast<unsigned long long>(size) * 8; bits; bits >>= 8) lb.insert(lb.begin(), static_cast<unsigned char>(bits));
    std::vector<unsigned char> out;
    for (size_t i = 1; out.size() < size; ++i) {
        std::vector<unsigned char> m;
        for (unsigned j = r; j-- > 0;) m.push_back(static_cast<unsigned char>(i >> (8 * j)));
        m.insert(m.end(), l.begin(), l.end());
        m.push_back(0);
        m.insert(m.end(), s.begin(), s.end());
        m.insert(m.end(), lb.begin(), lb.end());
        const auto b = gost_kdf_detail::hmac256(k, m);
        out.insert(out.end(), b.begin(), b.end());
    }
    out.resize(size);
    return out;
}

template <SpanConvertible KT, SpanConvertible LT, SpanConvertible ST>
std::vector<unsigned char> kdf_gostr3411_2012_256(KT&& key, LT&& label, ST&& seed)
{
    return kdf_tree_gostr3411_2012_256(std::forward<KT>(key), std::forward<LT>(label), std::forward<ST>(seed), 32, 1);
}

}
