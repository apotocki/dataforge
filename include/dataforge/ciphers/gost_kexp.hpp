/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// KExp15 and KImp15 (R 1323565.1.017-2018; used by RFC 9189, RFC 9337): the export of a key with Kuznyechik or
// Magma: CTR(K_enc, IV || 0..0)(key || OMAC(K_mac, IV || key)), IV of half a block (8 or 4 bytes):
//
//     auto exported = kexp15(gost_kexp_cipher::kuznyechik, key, k_enc, k_mac, iv8);   // the key and 16 bytes
//     auto key2 = kimp15(gost_kexp_cipher::kuznyechik, exported, k_enc, k_mac, iv8);  // throws if the MAC differs
//     kexp15(gost_kexp_cipher::magma, key, k_enc, k_mac, iv4)                          // the key and 8 bytes
//
// K_enc and K_mac are 32 bytes; the key is any number of bytes (32 in the uses). A wrong MAC on import throws
// std::runtime_error("kimp15: integrity check failed").

#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "../quark_push_iterator.hpp"
#include "cmac.hpp"
#include "kuznyechik.hpp"
#include "magma.hpp"

namespace dataforge {

enum class gost_kexp_cipher { kuznyechik, magma };

namespace gost_kexp_detail {

using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;

inline size_t block(gost_kexp_cipher c) { return c == gost_kexp_cipher::kuznyechik ? 16 : 8; }

inline void check(gost_kexp_cipher c, cspan k_enc, cspan k_mac, cspan iv, const char* name)
{
    if (k_enc.size() != 32 || k_mac.size() != 32) throw std::invalid_argument(std::string(name) + ": the keys must be 32 bytes");
    if (iv.size() != block(c) / 2) throw std::invalid_argument(std::string(name) + ": wrong IV size, " + std::to_string(block(c) / 2) + " bytes expected");
}

template <typename ChainT>
bytes run(ChainT&& chain, cspan data)
{
    bytes out;
    (quark_push_iterator{ std::forward<ChainT>(chain), std::back_inserter(out) } << data).finish();
    return out;
}

// OMAC(K_mac, IV || key)
inline bytes mac(gost_kexp_cipher c, cspan k_mac, cspan iv, cspan key)
{
    bytes m(iv.begin(), iv.end());
    m.insert(m.end(), key.begin(), key.end());
    if (c == gost_kexp_cipher::kuznyechik) return run(int8 | cmac(kuznyechik(k_mac)), m);
    return run(int8 | cmac(magma(k_mac)), m);
}

// CTR of GOST R 34.13-2015 with IV || 0..0 (the same both ways)
inline bytes ctr_crypt(gost_kexp_cipher c, cspan k_enc, cspan iv, cspan data)
{
    bytes full(block(c), 0);
    std::copy(iv.begin(), iv.end(), full.begin());
    if (c == gost_kexp_cipher::kuznyechik) return run(int8 | kuznyechik(k_enc, ctr(full)) / int8, data);
    return run(int8 | magma(k_enc, ctr(full)) / int8, data);
}

}

template <SpanConvertible KT, SpanConvertible ET, SpanConvertible MT, SpanConvertible IVT>
std::vector<unsigned char> kexp15(gost_kexp_cipher c, KT&& key, ET&& k_enc, MT&& k_mac, IVT&& iv)
{
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(key));
    const auto e = cipher_detail::as_byte_span(std::forward<ET>(k_enc));
    const auto m = cipher_detail::as_byte_span(std::forward<MT>(k_mac));
    const auto v = cipher_detail::as_byte_span(std::forward<IVT>(iv));
    gost_kexp_detail::check(c, e, m, v, "kexp15");
    auto data = std::vector<unsigned char>(k.begin(), k.end());
    const auto t = gost_kexp_detail::mac(c, m, v, k);
    data.insert(data.end(), t.begin(), t.end());
    auto out = gost_kexp_detail::ctr_crypt(c, e, v, data);
    std::fill(data.begin(), data.end(), static_cast<unsigned char>(0));
    return out;
}

template <SpanConvertible XT, SpanConvertible ET, SpanConvertible MT, SpanConvertible IVT>
std::vector<unsigned char> kimp15(gost_kexp_cipher c, XT&& exported, ET&& k_enc, MT&& k_mac, IVT&& iv)
{
    const auto x = cipher_detail::as_byte_span(std::forward<XT>(exported));
    const auto e = cipher_detail::as_byte_span(std::forward<ET>(k_enc));
    const auto m = cipher_detail::as_byte_span(std::forward<MT>(k_mac));
    const auto v = cipher_detail::as_byte_span(std::forward<IVT>(iv));
    gost_kexp_detail::check(c, e, m, v, "kimp15");
    const size_t n = gost_kexp_detail::block(c);
    if (x.size() <= n) throw std::invalid_argument("kimp15: the exported key is too short");
    auto data = gost_kexp_detail::ctr_crypt(c, e, v, x);
    std::vector<unsigned char> key(data.begin(), data.end() - static_cast<std::ptrdiff_t>(n));
    const auto t = gost_kexp_detail::mac(c, m, v, key);
    bool same = true;
    for (size_t i = 0; i < n; ++i) same &= t[i] == data[key.size() + i];
    std::fill(data.begin(), data.end(), static_cast<unsigned char>(0));
    if (!same) {
        std::fill(key.begin(), key.end(), static_cast<unsigned char>(0));
        throw std::runtime_error("kimp15: integrity check failed");
    }
    return key;
}

}
