/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/crc64.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/crc64.html), the sections are named by their ids.
#include <gtest/gtest.h>

#include "../test_common.hpp"

#if DATAFORGE_TEST_FULL_SUITE

// --8<-- [start:includes]
#include <cstdint>
#include <string_view>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/checksum/crc.hpp"

using namespace dataforge;
using namespace std::literals;
// --8<-- [end:includes]

TEST(AlgorithmExamples, crc64_check)
{
    // --8<-- [start:check]
    uint64_t sum;
    (quark_push_iterator{ int8 | crc(crc64_type::DEFAULT), &sum } << "123456789"sv).finish();
    // sum == 0x6C40DF5F0B497347: the check value of CRC-64/ECMA-182
    // --8<-- [end:check]
    EXPECT_EQ(sum, 0x6C40DF5F0B497347ull);
}

TEST(AlgorithmExamples, crc64_xz)
{
    // --8<-- [start:xz]
    uint64_t sum;
    (quark_push_iterator{ int8 | crc(crc64_type::XZ), &sum } << "123456789"sv).finish();
    // sum == 0x995DC9BBDF1939FA: the check value of CRC-64/XZ
    // --8<-- [end:xz]
    EXPECT_EQ(sum, 0x995DC9BBDF1939FAull);
}

TEST(AlgorithmExamples, crc64_custom)
{
    // --8<-- [start:custom]
    // CRC-64/GO-ISO: polynomial, initial value, XOR value, input / result reflected
    uint64_t sum;
    (quark_push_iterator{ int8 | crc_custom_qrk<64>(0x1B, ~0ull, ~0ull, true, true), &sum }
        << "123456789"sv).finish();
    // sum == 0xB90956C775A41001: CRC-64/GO-ISO's check value
    // --8<-- [end:custom]
    EXPECT_EQ(sum, 0xB90956C775A41001ull);
}

#endif
