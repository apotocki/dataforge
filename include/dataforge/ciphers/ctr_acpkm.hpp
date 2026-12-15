/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// CTR-ACPKM (R 1323565.1.017-2018, RFC 8645 section 6.2.2): the CTR mode of GOST R 34.13-2015 with
// Kuznyechik or Magma whose key changes after each section of N bytes:
//
//     auto ct = ctr_acpkm(gost_kexp_cipher::kuznyechik, key32, iv8, data);         // N = 4096 bytes
//     auto ct = ctr_acpkm(gost_kexp_cipher::magma, key32, iv4, data, 1024);        // the same both ways
//
// The counter starts at IV || 0..0 (the IV is half a block: 8 or 4 bytes) and runs on across the
// sections; the key of the next section is E_K(D_1) || ... || E_K(D_J), D = 80 81 ... 9f. N must be a
// multiple of the block size; 0 takes the sections of gost-engine (and of the PBES2 schemes of RFC 9337
// there): 4096 bytes for Kuznyechik, 1024 for Magma. The functionality, not the constant time, is the
// goal (see the README).

#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "gost_kexp.hpp"

namespace dataforge {

namespace ctr_acpkm_detail {

inline constexpr unsigned char d[32] = {
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
};

inline size_t default_section(gost_kexp_cipher c) noexcept { return c == gost_kexp_cipher::kuznyechik ? 4096 : 1024; }

// the next key: E_K(D_1) || ... || E_K(D_J)
inline std::vector<unsigned char> next_key(gost_kexp_cipher c, std::span<const unsigned char> key)
{
    using gost_kexp_detail::run;
    if (c == gost_kexp_cipher::kuznyechik) return run(int8 | kuznyechik(key, ecb(padding_type::none)) / int8, d);
    return run(int8 | magma(key, ecb(padding_type::none)) / int8, d);
}

}

template <SpanConvertible KT, SpanConvertible IVT, SpanConvertible DT>
std::vector<unsigned char> ctr_acpkm(gost_kexp_cipher c, KT&& key, IVT&& iv, DT&& data, size_t section_size = 0)
{
    using namespace gost_kexp_detail;
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(key));
    const auto v = cipher_detail::as_byte_span(std::forward<IVT>(iv));
    const auto in = cipher_detail::as_byte_span(std::forward<DT>(data));
    const size_t n = block(c);
    if (k.size() != 32) throw std::invalid_argument("ctr_acpkm: the key must be 32 bytes");
    if (v.size() != n / 2) throw std::invalid_argument("ctr_acpkm: wrong IV size, " + std::to_string(n / 2) + " bytes expected");
    if (!section_size) section_size = ctr_acpkm_detail::default_section(c);
    if (section_size % n) throw std::invalid_argument("ctr_acpkm: the section size must be a multiple of " + std::to_string(n) + " bytes");

    std::vector<unsigned char> out, cur(k.begin(), k.end()), counter(n, 0);
    std::copy(v.begin(), v.end(), counter.begin());
    out.reserve(in.size());
    for (size_t pos = 0; pos < in.size(); pos += section_size) {
        if (pos) {
            auto nk = ctr_acpkm_detail::next_key(c, cur);
            cur.swap(nk);
            std::fill(nk.begin(), nk.end(), static_cast<unsigned char>(0));
            // the counter runs on: + section_size / n blocks (big-endian)
            uint_least64_t add = section_size / n;
            for (size_t i = n; i > 0 && add; --i) {
                add += counter[i - 1];
                counter[i - 1] = static_cast<unsigned char>(add);
                add >>= 8;
            }
        }
        const auto part = in.subspan(pos, (std::min)(section_size, in.size() - pos));
        const auto o = c == gost_kexp_cipher::kuznyechik ? run(int8 | kuznyechik(cur, ctr(counter)) / int8, part)
                                                          : run(int8 | magma(cur, ctr(counter)) / int8, part);
        out.insert(out.end(), o.begin(), o.end());
    }
    std::fill(cur.begin(), cur.end(), static_cast<unsigned char>(0));
    return out;
}

}
