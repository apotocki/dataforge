/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/crc8.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/crc8.html), the sections are named by their ids.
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

TEST(AlgorithmExamples, crc8_check)
{
    // --8<-- [start:check]
    uint8_t sum;
    (quark_push_iterator{ int8 | crc(crc8_type::DEFAULT), &sum } << "123456789"sv).finish();
    // sum == 0xF4: the check value of CRC-8/SMBUS
    // --8<-- [end:check]
    EXPECT_EQ(sum, 0xF4u);
}

TEST(AlgorithmExamples, crc8_onewire)
{
    // --8<-- [start:onewire]
    std::string_view rom = "\x02\x1C\xB8\x01\x00\x00\x00\xA2"sv; // a 1-Wire ROM code

    uint8_t sum;
    (quark_push_iterator{ int8 | crc(crc8_type::MAXIM), &sum } << rom.substr(0, 7)).finish();
    // sum == 0xA2: the code's last byte
    // --8<-- [end:onewire]
    EXPECT_EQ(sum, 0xA2u);
}

TEST(AlgorithmExamples, crc8_custom)
{
    // --8<-- [start:custom]
    // CRC-8/AUTOSAR: polynomial, initial value, XOR value, input / result reflected
    uint8_t sum;
    (quark_push_iterator{ int8 | crc_custom_qrk<8>(0x2F, 0xFF, 0xFF, false, false), &sum }
        << "123456789"sv).finish();
    // sum == 0xDF: CRC-8/AUTOSAR's check value
    // --8<-- [end:custom]
    EXPECT_EQ(sum, 0xDFu);
}

#endif
