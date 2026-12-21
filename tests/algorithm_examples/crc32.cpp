/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/crc32.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/crc32.html), the sections are named by their ids.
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

TEST(AlgorithmExamples, crc32_check)
{
    // --8<-- [start:check]
    uint32_t sum;
    (quark_push_iterator{ int8 | crc(crc32_type::DEFAULT), &sum } << "123456789"sv).finish();
    // sum == 0xCBF43926: the check value of CRC-32/ISO-HDLC
    // --8<-- [end:check]
    EXPECT_EQ(sum, 0xCBF43926u);
}

TEST(AlgorithmExamples, crc32_png)
{
    // --8<-- [start:png]
    uint32_t sum;
    (quark_push_iterator{ int8 | crc(crc32_type::DEFAULT), &sum } << "IEND"sv).finish();
    // sum == 0xAE426082: what a PNG file's last chunk stores after its type, AE 42 60 82
    // --8<-- [end:png]
    EXPECT_EQ(sum, 0xAE426082u);
}

TEST(AlgorithmExamples, crc32_crc32c)
{
    // --8<-- [start:crc32c]
    uint32_t sum;
    (quark_push_iterator{ int8 | crc(crc32_type::C), &sum } << "123456789"sv).finish();
    // sum == 0xE3069283: the check value of CRC-32C (Castagnoli)
    // --8<-- [end:crc32c]
    EXPECT_EQ(sum, 0xE3069283u);
}

TEST(AlgorithmExamples, crc32_custom)
{
    // --8<-- [start:custom]
    // CRC-32/AUTOSAR: polynomial, initial value, XOR value, input / result reflected
    uint32_t sum;
    (quark_push_iterator{ int8 | crc_custom_qrk<32>(0xF4ACFB13, 0xFFFFFFFF, 0xFFFFFFFF, true, true), &sum }
        << "123456789"sv).finish();
    // sum == 0x1697D06A: CRC-32/AUTOSAR's check value
    // --8<-- [end:custom]
    EXPECT_EQ(sum, 0x1697D06Au);
}

#endif
