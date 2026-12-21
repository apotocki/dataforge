/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/kupyna.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/kupyna.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <array>
#include <cstdint>
#include <iterator>
#include <numeric>
#include <span>
#include <string>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/hashes/kupyna.hpp"
#include "dataforge/base_xx/base16.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, kupyna_m64)
{
    // --8<-- [start:m64]
    std::array<uint8_t, 64> data;
    std::iota(data.begin(), data.end(), uint8_t{ 0 }); // 00 01 02 ... 3F

    std::string hash;
    (quark_push_iterator{ int8 | kupyna256 | base16l, std::back_inserter(hash) } << std::span{ data }).finish();
    // hash == "08f4ee6f...31239875": Kupyna-256, the standard's first example
    // --8<-- [end:m64]
    EXPECT_EQ(hash, "08f4ee6f1be6903b324c4e27990cb24ef69dd58dbe84813ee0a52f6631239875"sv);
}

TEST(AlgorithmExamples, kupyna_part)
{
    // --8<-- [start:part]
    std::array<uint8_t, 128> file;
    std::iota(file.begin(), file.end(), uint8_t{ 0 }); // 00 01 02 ... 7F

    std::string hash;
    quark_push_iterator it{ int8 | kupyna256 | base16l, std::back_inserter(hash) };
    it << std::span{ file }.first(64); // the selection: offset 0, size 64
    it.finish();                         // the hash is written here
    // hash == "08f4ee6f...31239875"
    // --8<-- [end:part]
    EXPECT_EQ(hash, "08f4ee6f1be6903b324c4e27990cb24ef69dd58dbe84813ee0a52f6631239875"sv);
}

TEST(AlgorithmExamples, kupyna_m128)
{
    // --8<-- [start:m128]
    std::array<uint8_t, 128> data;
    std::iota(data.begin(), data.end(), uint8_t{ 0 }); // 00 01 02 ... 7F

    std::string hash;
    (quark_push_iterator{ int8 | kupyna512 | base16l, std::back_inserter(hash) } << std::span{ data }).finish();
    // hash == "76ed1ac2...83fd7ffe": Kupyna-512
    // --8<-- [end:m128]
    EXPECT_EQ(hash, "76ed1ac28b1d0143013ffa87213b4090b356441263c13e03fa060a8cada32b979635657f256b15d5fca4a174de029f0b1b4387c878fcc1c00e8705d783fd7ffe"sv);
}

TEST(AlgorithmExamples, kupyna_m95)
{
    // --8<-- [start:m95]
    std::array<uint8_t, 95> data;
    std::iota(data.begin(), data.end(), uint8_t{ 0 }); // 00 01 02 ... 5E

    std::string hash;
    (quark_push_iterator{ int8 | kupyna384 | base16l, std::back_inserter(hash) } << std::span{ data }).finish();
    // hash == "d9021692...11e351b8": Kupyna-384, the end of the 1024-bit state
    // --8<-- [end:m95]
    EXPECT_EQ(hash, "d9021692d84e5175735654846ba751e6d0ed0fac36dfbc0841287dcb0b5584c75016c3decc2a6e47c50b2f3811e351b8"sv);
}

TEST(AlgorithmExamples, kupyna_ff)
{
    // --8<-- [start:ff]
    std::string hash;
    (quark_push_iterator{ int8 | kupyna256 | base16l, std::back_inserter(hash) } << "\xff"sv).finish();
    // hash == "ea7677ca...49e890f4": the one byte 0xFF
    // --8<-- [end:ff]
    EXPECT_EQ(hash, "ea7677ca4526555680441c117982ea14059ea6d0d7124d6ecdb3deec49e890f4"sv);
}

TEST(AlgorithmExamples, kupyna_empty)
{
    // --8<-- [start:empty]
    std::string hash;
    quark_push_iterator{ int8 | kupyna256 | base16l, std::back_inserter(hash) }.finish();
    // hash == "cd5101d1...8d0f5eb6": the hash of an empty file
    // --8<-- [end:empty]
    EXPECT_EQ(hash, "cd5101d1ccdf0d1d1f4ada56e888cd724ca1a0838a3521e7131d4fb78d0f5eb6"sv);
}

#endif
