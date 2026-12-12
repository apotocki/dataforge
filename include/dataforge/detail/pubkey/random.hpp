/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The random numbers of the public-key algorithms: a function filling a buffer; empty means
// std::random_device.

#include <functional>
#include <random>

namespace dataforge {

using pubkey_random = std::function<void(unsigned char*, size_t)>;

namespace pubkey_detail {

inline void fill_random(pubkey_random const& rng, unsigned char* p, size_t n)
{
    if (rng) {
        rng(p, n);
        return;
    }
    std::random_device rd;
    for (size_t i = 0; i < n; i += 4) {
        const unsigned v = rd();
        for (size_t j = 0; j < 4 && i + j < n; ++j) p[i + j] = static_cast<unsigned char>(v >> (8 * j));
    }
}

}

}
