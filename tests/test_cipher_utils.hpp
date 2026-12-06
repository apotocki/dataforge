/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// helpers shared by the cipher tests

#include "test_common.hpp"

#include "dataforge/base_xx/base16.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace dataforge {

inline std::vector<unsigned char> from_hex(std::string_view hex)
{
    std::vector<unsigned char> r;
    (quark_push_iterator{ base16l | int8, std::back_inserter(r) } << hex).finish();
    return r;
}

inline std::string to_hex(std::span<const unsigned char> data)
{
    std::string r;
    (quark_push_iterator{ int8 | base16l, std::back_inserter(r) } << data).finish();
    return r;
}

// pushes input in pieces of `chunk` bytes, returns the output as hex
template <typename ChainT>
std::string push_chunked(ChainT chain, std::span<const unsigned char> input, size_t chunk)
{
    std::vector<unsigned char> out;
    quark_push_iterator it{ std::move(chain), std::back_inserter(out) };
    for (size_t pos = 0; pos < input.size(); pos += chunk) {
        it << input.subspan(pos, (std::min)(chunk, input.size() - pos));
    }
    it.finish();
    return to_hex(out);
}

// pulls the whole output, expects an exception with a message starting with `msg`
template <typename ChainT>
void pull_expect_error(ChainT chain, std::span<const unsigned char> input, std::string_view msg)
{
    try {
        quark_pull_iterator it{ std::move(chain), input };
        for (auto sp = *it; !sp.empty(); sp = *it) ++it;
        ADD_FAILURE() << "the exception '" << msg << "' was expected";
    } catch (std::exception const& e) {
        EXPECT_TRUE(std::string_view{ e.what() }.starts_with(msg)) << "wrong exception: " << e.what();
    }
}

#define EXPECT_THROW_PREFIX(stmt, prefix)     try { stmt; ADD_FAILURE() << "exception '" << (prefix) << "' expected: " #stmt; }     catch (std::exception const& e) { EXPECT_TRUE(std::string_view{ e.what() }.starts_with(prefix)) << "wrong exception: " << e.what(); }

}
