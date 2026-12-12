/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SM3 (GB/T 32905-2016): the 256-bit hash of the Chinese standards.
//
//     int8 | sm3 | base16l
//     int8 | hmac(sm3, key) | base16l      (include hashes/hmac.hpp)

#include "../detail/quarks.hpp"

namespace dataforge {

struct sm3_qrk : cvt_qrk<void> {};

inline compound_qrk<sm3_qrk, int_qrk<8, void>> sm3;

}

#include "../detail/hashes/sm3.hpp"
#include "../detail/hashes/digest_generic_pusher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, sm3_qrk>
{
    using type = digest_generic_pusher<sm3_detail::sm3_impl>;
};

}
