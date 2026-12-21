/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The examples of docs/algorithms/crc16.md: the page shows the code between the "--8<--" markers
// (pymdownx.snippets), the checks after a marker keep it true. The inputs and results are those of Otok Hex's
// examples (apps.otok-dev.com/hex/algorithms/en/crc16.html), the sections are named by their ids.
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

TEST(AlgorithmExamples, crc16_check)
{
    // --8<-- [start:check]
    uint16_t sum;
    (quark_push_iterator{ int8 | crc(crc16_type::ARC), &sum } << "123456789"sv).finish();
    // sum == 0xBB3D: the check value of CRC-16/ARC
    // --8<-- [end:check]
    EXPECT_EQ(sum, 0xBB3Du);
}

TEST(AlgorithmExamples, crc16_modbus)
{
    // --8<-- [start:modbus]
    std::string_view frame = "\x01\x03\x00\x00\x00\x0A\xC5\xCD"sv; // a Modbus RTU request

    uint16_t sum;
    (quark_push_iterator{ int8 | crc(crc16_type::MODBUS), &sum } << frame.substr(0, 6)).finish();
    // sum == 0xCDC5: the frame's last 2 bytes, C5 CD - low byte first
    // --8<-- [end:modbus]
    EXPECT_EQ(sum, 0xCDC5u);
}

TEST(AlgorithmExamples, crc16_custom)
{
    // --8<-- [start:custom]
    // CRC-16/GSM: polynomial, initial value, XOR value, input / result reflected
    uint16_t sum;
    (quark_push_iterator{ int8 | crc_custom_qrk<16>(0x1021, 0x0000, 0xFFFF, false, false), &sum }
        << "123456789"sv).finish();
    // sum == 0xCE3C: CRC-16/GSM's check value
    // --8<-- [end:custom]
    EXPECT_EQ(sum, 0xCE3Cu);
}

#endif
