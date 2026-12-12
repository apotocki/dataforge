/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Kupyna (DSTU 7564:2014, Ukraine), the hash on the components of Kalyna:
//
//     int8 | kupyna256 | base16l        Kupyna-256 (also kupyna384, kupyna512)
//     int8 | kupyna(48) | base16l       any size of 8 to 512 bits, a multiple of 8
//
// A size up to 256 bits uses the 512-bit state, a larger one the 1024-bit state. Works with HMAC
// (`hmac(kupyna256, key)`, the block is the state size); the KMAC of DSTU 7564 is not provided.

#include "../detail/quarks.hpp"
#include "../detail/hashes/kupyna.hpp"

namespace dataforge {

struct kupyna_qrk : cvt_qrk<void>
{
    size_t bits;

    explicit kupyna_qrk(size_t b) : bits{ b } {}
};

inline auto kupyna(size_t bits)
{
    return kupyna_qrk{ bits } / int8;
}

inline auto kupyna256 = kupyna_qrk{ 256 } / int8;
inline auto kupyna384 = kupyna_qrk{ 384 } / int8;
inline auto kupyna512 = kupyna_qrk{ 512 } / int8;

}

#include "../detail/hashes/digest_generic_pusher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, kupyna_qrk>
{
    using type = digest_generic_pusher<kupyna_detail::kupyna_impl>;
};

}
