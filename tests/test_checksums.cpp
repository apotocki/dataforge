/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#include <algorithm>
#include <array>
#include <iterator>
#include <random>
#include <span>
#include <vector>

#include "test_common.hpp"
#include "dataforge/checksum/bsd.hpp"
#include "dataforge/checksum/adler32.hpp"
#include "dataforge/checksum/crc.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

void bsd_checksum_test()
{
    std::string example0 = "The quick brown fox jumps over the lazy dog.";
    DATAFORGE_PUSH_TEST(int8 | bsd_checksum, example0, (std::array<uint16_t, 1>{ 0x62E5 }));
    DATAFORGE_PUSH_TEST(int8 | bsd_checksum / int16 | le, example0, (std::array<unsigned char, 2>{ 0xe5, 0x62 }));

    // bytes above 0x7F in a char string (negative where char is signed) are added as bytes
    std::string high = "\xff\x80\x41";
    DATAFORGE_PUSH_TEST(int8 | bsd_checksum, high, (std::array<uint16_t, 1>{ 0xC0C0 }));
}

void adler32_test()
{
    std::string example0 = "The quick brown fox jumps over the lazy dog.";
    DATAFORGE_PUSH_TEST(int8 | adler32, example0, (std::array<uint32_t, 1>{ 0x6be41008 }));
    DATAFORGE_PUSH_TEST(int8 | adler32/ int32 | le, example0, (std::array<unsigned char, 4>{ 0x8, 0x10, 0xe4, 0x6b }));
}

void crc_test()
{
    std::string example0 = "123456789";
    DATAFORGE_PUSH_TEST(int8 | crc(crc8_type::DEFAULT), example0, (std::array<unsigned char, 1>{ 0xf4 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc8_type::CDMA2000), example0, (std::array<unsigned char, 1>{ 0xda }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc8_type::DARC), example0, (std::array<unsigned char, 1>{ 0x15 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc8_type::DVB_S2), example0, (std::array<unsigned char, 1>{ 0xbc }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc8_type::EBU), example0, (std::array<unsigned char, 1>{ 0x97 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc8_type::I_CODE), example0, (std::array<unsigned char, 1>{ 0x7e }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc8_type::ITU), example0, (std::array<unsigned char, 1>{ 0xa1 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc8_type::MAXIM), example0, (std::array<unsigned char, 1>{ 0xa1 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc8_type::ROHC), example0, (std::array<unsigned char, 1>{ 0xd0 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc8_type::WCDMA), example0, (std::array<unsigned char, 1>{ 0x25 }));

    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::CCITT_FALSE), example0, (std::array<uint16_t, 1>{ 0x29b1 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::ARC), example0, (std::array<uint16_t, 1>{ 0xbb3d }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::AUG_CCITT), example0, (std::array<uint16_t, 1>{ 0xe5cc }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::BUYPASS), example0, (std::array<uint16_t, 1>{ 0xfee8 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::CDMA2000), example0, (std::array<uint16_t, 1>{ 0x4c06 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::DDS_110), example0, (std::array<uint16_t, 1>{ 0x9ecf }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::DECT_R), example0, (std::array<uint16_t, 1>{ 0x007e }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::DECT_X), example0, (std::array<uint16_t, 1>{ 0x007f }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::DNP), example0, (std::array<uint16_t, 1>{ 0xea82 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::EN_13757), example0, (std::array<uint16_t, 1>{ 0xc2b7 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::GENIBUS), example0, (std::array<uint16_t, 1>{ 0xd64e }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::MAXIM), example0, (std::array<uint16_t, 1>{ 0x44c2 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::MCRF4XX), example0, (std::array<uint16_t, 1>{ 0x6f91 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::RIELLO), example0, (std::array<uint16_t, 1>{ 0x63d0 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::T10_DIF), example0, (std::array<uint16_t, 1>{ 0xd0db }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::TELEDISK), example0, (std::array<uint16_t, 1>{ 0x0fb3 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::TMS37157), example0, (std::array<uint16_t, 1>{ 0x26b1 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::USB), example0, (std::array<uint16_t, 1>{ 0xb4c8 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::A), example0, (std::array<uint16_t, 1>{ 0xbf05 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::KERMIT), example0, (std::array<uint16_t, 1>{ 0x2189 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::MODBUS), example0, (std::array<uint16_t, 1>{ 0x4b37 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::X_25), example0, (std::array<uint16_t, 1>{ 0x906e }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc16_type::XMODEM), example0, (std::array<uint16_t, 1>{ 0x31c3 }));

    DATAFORGE_PUSH_TEST(int8 | crc(crc32_type::DEFAULT), example0, (std::array<uint32_t, 1>{ 0xCBF43926 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc32_type::BZIP2), example0, (std::array<uint32_t, 1>{ 0xFC891918 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc32_type::C), example0, (std::array<uint32_t, 1>{ 0xE3069283 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc32_type::D), example0, (std::array<uint32_t, 1>{ 0x87315576 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc32_type::MPEG2), example0, (std::array<uint32_t, 1>{ 0x0376E6E7 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc32_type::POSIX), example0, (std::array<uint32_t, 1>{ 0x765E7680 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc32_type::Q), example0, (std::array<uint32_t, 1>{ 0x3010BF7F }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc32_type::JAMCRC), example0, (std::array<uint32_t, 1>{ 0x340BC6D9 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc32_type::XFER), example0, (std::array<uint32_t, 1>{ 0xBD0BE338 }));

    DATAFORGE_PUSH_TEST(int8 | crc(crc64_type::DEFAULT), example0, (std::array<uint64_t, 1>{ 0x6C40DF5F0B497347 }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc64_type::WE), example0, (std::array<uint64_t, 1>{ 0x62EC59E3F1A4F00A }));
    DATAFORGE_PUSH_TEST(int8 | crc(crc64_type::XZ), example0, (std::array<uint64_t, 1>{ 0x995DC9BBDF1939FA }));
}

}

#endif // DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

// Every profile: the forced ones have a CRC-32 of their own.

// the folding constants of CRC-32 as published (Gopal et al., the reflected ones)
static_assert(crc_detail::crc32_constants_v<0x04C11DB7, true>.fold64[0] == 0x154442bd4);
static_assert(crc_detail::crc32_constants_v<0x04C11DB7, true>.fold64[1] == 0x1c6e41596);
static_assert(crc_detail::crc32_constants_v<0x04C11DB7, true>.fold16[0] == 0x1751997d0);
static_assert(crc_detail::crc32_constants_v<0x04C11DB7, true>.fold16[1] == 0x0ccaa009e);

// the named CRC-32s (by hardware where the profile and the CPU have it, and slicing-by-8) against the same parameters
// as a custom CRC (byte by byte)
void crc32_backends_test()
{
    struct variant { crc32_type type; uint32_t polynomial, init, out; bool reflected; };
    static constexpr variant variants[] = {
        { crc32_type::DEFAULT, 0x04C11DB7, 0xFFFFFFFF, 0xFFFFFFFF, true },
        { crc32_type::BZIP2, 0x04C11DB7, 0xFFFFFFFF, 0xFFFFFFFF, false },
        { crc32_type::C, 0x1EDC6F41, 0xFFFFFFFF, 0xFFFFFFFF, true },
        { crc32_type::D, 0xA833982B, 0xFFFFFFFF, 0xFFFFFFFF, true },
        { crc32_type::MPEG2, 0x04C11DB7, 0xFFFFFFFF, 0, false },
        { crc32_type::POSIX, 0x04C11DB7, 0, 0xFFFFFFFF, false },
        { crc32_type::Q, 0x814141AB, 0, 0, false },
        { crc32_type::JAMCRC, 0x04C11DB7, 0xFFFFFFFF, 0, true },
        { crc32_type::XFER, 0x000000AF, 0, 0, false }
    };

    std::mt19937 rnd{ 32 };
    std::vector<unsigned char> data(4096 + 8);
    for (auto& b : data) b = static_cast<unsigned char>(rnd());

    std::vector<size_t> sizes;
    for (size_t n = 0; n <= 210; ++n) sizes.push_back(n);
    for (size_t n : { 1000, 4095, 4096 }) sizes.push_back(n);

    auto expected_of = [](variant const& v, std::span<const unsigned char> s) {
        uint32_t r = 0;
        auto it = quark_push_iterator(int8 | crc_custom_qrk<32>(v.polynomial, v.init, v.out, v.reflected, v.reflected), &r);
        *it = s;
        it.finish();
        return r;
    };

    for (auto const& v : variants) {
        crc_detail::crc32_constants const constants{ v.polynomial, v.reflected };
        // one iterator for all: finish() starts the next CRC anew
        std::vector<uint32_t> whole;
        auto whole_it = quark_push_iterator(int8 | crc(v.type), std::back_inserter(whole));
        for (size_t offset = 0; offset < 8; ++offset) {
            for (size_t n : sizes) {
                auto const s = std::span<const unsigned char>{ data }.subspan(offset, n);
                uint32_t const expected = expected_of(v, s);

                *whole_it = s;
                whole_it.finish();
                ASSERT_EQ(whole.back(), expected) << "type " << static_cast<int>(v.type) << ", offset " << offset << ", size " << n;

                // the portable code, whatever the profile
                uint32_t const portable = v.out ^ (v.reflected
                    ? crc_detail::crc32_slice8<true>(constants, v.init, s.data(), n)
                    : crc_detail::crc32_slice8<false>(constants, v.init, s.data(), n));
                ASSERT_EQ(portable, expected) << "type " << static_cast<int>(v.type) << ", offset " << offset << ", size " << n;

                // in parts of 1 - 150 bytes
                uint32_t parts = 0;
                auto parts_it = quark_push_iterator(int8 | crc(v.type), &parts);
                uint32_t updated = 0;
                for (auto rest = s; !rest.empty();) {
                    auto const part = rest.first(std::min<size_t>(rest.size(), 1 + rnd() % 150));
                    *parts_it = part;
                    updated = crc32_update(updated, part);
                    rest = rest.subspan(part.size());
                }
                parts_it.finish();
                ASSERT_EQ(parts, expected) << "type " << static_cast<int>(v.type) << ", offset " << offset << ", size " << n;
                if (v.type == crc32_type::DEFAULT) {
                    ASSERT_EQ(updated, expected) << "offset " << offset << ", size " << n;
                    ASSERT_EQ(crc32_update(0, s), expected) << "offset " << offset << ", size " << n;
                }
            }
        }
    }
}

}
