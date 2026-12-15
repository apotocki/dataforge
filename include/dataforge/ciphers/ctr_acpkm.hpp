/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// CTR-ACPKM (R 1323565.1.017-2018, RFC 8645 section 6.2.2): the CTR mode of GOST R 34.13-2015 with
// Kuznyechik or Magma whose key changes after each section of N bytes. As a mode of the cipher quarks
// (streaming, constant memory; the mode object is in modes.hpp, the converter in
// detail/utility/ctr_acpkm.hpp):
//
//     int8 | kuznyechik(key32, ctr_acpkm(iv8)) / int8                              // N = 4096 bytes
//     int8 | magma(key32, ctr_acpkm(iv4, 1024)) / int8                             // the same both ways
//
// and over a whole buffer:
//
//     auto ct = ctr_acpkm(gost_kexp_cipher::kuznyechik, key32, iv8, data);         // N = 4096 bytes
//     auto ct = ctr_acpkm(gost_kexp_cipher::magma, key32, iv4, data, 1024);        // the same both ways
//
// The counter starts at IV || 0..0 (the IV is half a block: 8 or 4 bytes) and runs on across the
// sections; the key of the next section is E_K(D_1) || ... || E_K(D_J), D = 80 81 ... 9f. N must be a
// multiple of the block size; 0 takes the sections of gost-engine (and of the PBES2 schemes of RFC 9337
// there): 4096 bytes for Kuznyechik, 1024 for Magma. The functionality, not the constant time, is the
// goal (see the README).

#include <span>
#include <vector>

#include "gost_kexp.hpp"

namespace dataforge {

template <SpanConvertible KT, SpanConvertible IVT, SpanConvertible DT>
std::vector<unsigned char> ctr_acpkm(gost_kexp_cipher c, KT&& key, IVT&& iv, DT&& data, size_t section_size = 0)
{
    using gost_kexp_detail::run;
    const auto k = cipher_detail::as_byte_span(std::forward<KT>(key));
    const auto v = cipher_detail::as_byte_span(std::forward<IVT>(iv));
    const auto in = cipher_detail::as_byte_span(std::forward<DT>(data));
    if (c == gost_kexp_cipher::kuznyechik) return run(int8 | kuznyechik(k, ctr_acpkm(v, section_size)) / int8, in);
    return run(int8 | magma(k, ctr_acpkm(v, section_size)) / int8, in);
}

}
