/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#include "test_common.hpp"

#include <list>
#include <string>

#include "dataforge/basic/group.hpp"
#include "dataforge/basic/buffer.hpp"
#include "dataforge/compression/deflate.hpp"
#include "dataforge/compression/bzip2.hpp"
#include "dataforge/compression/lzma.hpp"
#include "dataforge/compression/lz4.hpp"
#include "dataforge/compression/zstd.hpp"
#include "dataforge/base_xx/base16.hpp"
#include "dataforge/base_xx/base64.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

void group_test()
{
    DATAFORGE_TEST(int8 | grouped_chars(2, "0x"_sp, ""_sp, ", "_sp, 4, ",\n "_sp), "0123456789AABBCCDDEEFF"_bs, "0x01, 0x23, 0x45, 0x67,\n 0x89, 0xAA, 0xBB, 0xCC,\n 0xDD, 0xEE, 0xFF"_bs);
}

void deflate_test()
{
    auto sp0 = "test string"_sp;
    auto sp1 = "one more test string"_sp;
    auto sp = "test stringone more test string"_sp;
    std::vector<char> result;
    auto cvt_it = quark_push_iterator{
        int8 | buffer<uint8_t>(256) / int8 | deflated(false, 256, 8) | inflated(false)
        , std::back_inserter(result)};
    *cvt_it = sp0;
    *cvt_it = sp1;
    cvt_it.finish();

    EXPECT_TRUE(equal_to(result, sp)) << "ERROR in deflate_test";
    
    std::vector<std::span<const char>> spans{ sp0, sp1 };
    DATAFORGE_PULL_TEST(int8 | deflated(false, 256, 8) | int8, spans, sp);
}

void bzip2_test()
{
    auto sp0 = "test string"_sp;
    auto sp1 = "one more test string"_sp;
    auto sp = "test stringone more test string"_sp;

    std::vector<char> result;
    auto cvt_it = quark_push_iterator{
        int8 | bzip2(256) | int8,
        std::back_inserter(result)
    };
    *cvt_it = sp0;
    *cvt_it = sp1;
    cvt_it.finish();

    EXPECT_TRUE(equal_to(result, sp)) << "ERROR in bzip2_test";

    // also testing all pull data provider types
    
    std::vector<std::span<const char>> spans{ sp0, sp1 };
    DATAFORGE_PULL_TEST(int8 | bzip2(256) | int8, spans, sp);

    std::vector<char> spans2;
    spans2.insert(spans2.end(), sp0.begin(), sp0.end());
    spans2.insert(spans2.end(), sp1.begin(), sp1.end());
    DATAFORGE_PULL_TEST(int8 | bzip2(256) | int8, spans2, sp);

    std::list<std::span<const char>> spans3;
    spans3.push_back(sp0);
    spans3.push_back(sp1);
    DATAFORGE_PULL_TEST(int8 | bzip2(256) | int8, spans3, sp);

    std::list<char> spans4;
    spans4.insert(spans4.end(), sp0.begin(), sp0.end());
    spans4.insert(spans4.end(), sp1.begin(), sp1.end());
    DATAFORGE_PULL_TEST(int8 | bzip2(256) | int8, spans4, sp);

    std::list<std::string> spans5;
    spans5.push_back(std::string(sp0.begin(), sp0.end()));
    spans5.push_back(std::string(sp1.begin(), sp1.end()));
    DATAFORGE_PULL_TEST(int8 | bzip2(256) | int8, spans5, sp);

    std::string spans6;
    spans6.insert(spans6.end(), sp0.begin(), sp0.end());
    spans6.insert(spans6.end(), sp1.begin(), sp1.end());
    DATAFORGE_PULL_TEST(int8 | bzip2(256) | int8, spans6, sp);

    DATAFORGE_PULL_TEST(int8 | bzip2(256) | int8, sp, sp);
}

void lzma_test()
{
    auto sp0 = "test string"_sp;
    auto sp1 = "one more test string"_sp;
    auto sp = "test stringone more test string"_sp;

    std::vector<char> result;
    auto cvt_it = quark_push_iterator{
        int8 | lzma2f("lzma2:preset=9e") | int8,
        std::back_inserter(result)
    };
    *cvt_it = sp0;
    *cvt_it = sp1;
    cvt_it.finish();
    EXPECT_TRUE(equal_to(result, sp)) << "ERROR in lzma2_test";

    std::vector<std::span<const char>> spans{ sp0, sp1 };
    DATAFORGE_PULL_TEST(int8 | lzma2f("lzma2:preset=8e") | int8, spans, sp);

    result.clear();
    auto cvt_it2 = quark_push_iterator{
        int8 | lzma1() | int8,
        std::back_inserter(result)
    };
    *cvt_it2 = sp0;
    *cvt_it2 = sp1;
    cvt_it2.finish();
    EXPECT_TRUE(equal_to(result, sp)) << "ERROR in lzma1_test";
}

void lz4_test()
{
    auto sp0 = "test string"_sp;
    auto sp1 = "one more test string"_sp;
    auto sp = "test stringone more test string"_sp;

    std::vector<char> result;
    auto cvt_it = quark_push_iterator{
        int8 | lz4() | int8,
        std::back_inserter(result)
    };
    *cvt_it = sp0;
    *cvt_it = sp1;
    cvt_it.finish();
    EXPECT_TRUE(equal_to(result, sp)) << "ERROR in lz4_test";
    std::vector<std::span<const char>> spans{ sp0, sp1 };
    DATAFORGE_PULL_TEST(int8 | lz4() | int8, spans, sp);
}


namespace {

template <typename ChainT>
std::vector<unsigned char> zstd_run(ChainT chain, std::span<const unsigned char> input)
{
    std::vector<unsigned char> result;
    (quark_push_iterator{ std::move(chain), std::back_inserter(result) } << input).finish();
    return result;
}

// compressible, not trivially: a few words in a pseudo-random order
std::vector<unsigned char> zstd_sample(size_t n)
{
    static const char* words[] = { "alpha ", "beta ", "gamma ", "delta ", "epsilon ", "zeta ", "eta ", "theta " };
    std::vector<unsigned char> r;
    r.reserve(n + 16);
    uint32_t x = 12345;
    while (r.size() < n) {
        x = x * 1103515245u + 12345u;
        for (const char* w = words[(x >> 16) & 7]; *w; ++w) r.push_back(static_cast<unsigned char>(*w));
    }
    r.resize(n);
    return r;
}

}

void zstd_test()
{
    auto sp0 = "test string"_sp;
    auto sp1 = "one more test string"_sp;
    auto sp = "test stringone more test string"_sp;

    std::vector<char> result;
    auto cvt_it = quark_push_iterator{
        int8 | zstd() | int8,
        std::back_inserter(result)
    };
    *cvt_it = sp0;
    *cvt_it = sp1;
    cvt_it.finish();
    EXPECT_TRUE(equal_to(result, sp)) << "ERROR in zstd_test";
    std::vector<std::span<const char>> spans{ sp0, sp1 };
    DATAFORGE_PULL_TEST(int8 | zstd() | int8, spans, sp);

    // the iterator is reusable after finish: a new frame
    result.clear();
    *cvt_it = sp1;
    cvt_it.finish();
    EXPECT_TRUE(equal_to(result, sp1)) << "ERROR in zstd_test (second frame)";

    // a frame of the zstd command line tool (zstd 1.5.7: printf 'test string' | zstd -19 --check), the checksum in it;
    // and the magic number of ours
    std::vector<unsigned char> const ref_frame{
        0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x68, 0x59, 0x00, 0x00, 0x74, 0x65, 0x73, 0x74, 0x20, 0x73, 0x74,
        0x72, 0x69, 0x6e, 0x67, 0x98, 0xb1, 0xc6, 0xe3 };
    DATAFORGE_TEST(zstd() | int8, ref_frame, "test string"_bs);
    auto ours = zstd_run(int8 | zstd(), "test string"_bs);
    ASSERT_GE(ours.size(), 4u);
    EXPECT_TRUE(equal_to(std::span{ ours.data(), 4 }, std::span{ ref_frame.data(), 4 })) << "ERROR in zstd_test (magic)";

    // the levels, the checksum, long distance matching; output buffers of 16 bytes to go through every loop
    auto big = zstd_sample(300000);
    std::vector<std::span<const unsigned char>> big_spans;
    for (size_t pos = 0; pos < big.size(); pos += 7001) {
        big_spans.push_back(std::span{ big }.subspan(pos, (std::min)(size_t{ 7001 }, big.size() - pos)));
    }
    DATAFORGE_TEST(int8 | zstd() | int8, big_spans, big);
    DATAFORGE_TEST(int8 | zstd(-5, false, 0, false, 16) | int8, big_spans, big);
    DATAFORGE_TEST(int8 | zstd(1, true, 0, false, 16) | int8, big_spans, big);
    DATAFORGE_TEST(int8 | zstd(19, true, 0, true) | int8, big_spans, big);
    DATAFORGE_TEST(int8 | zstd(ZSTD_maxCLevel(), true, 0, false, 1) | int8, big_spans, big);
    auto fast = zstd_run(int8 | zstd(1), big);
    auto strong = zstd_run(int8 | zstd(19), big);
    EXPECT_LT(fast.size(), big.size() / 3) << "ERROR in zstd_test (level 1 ratio)";
    EXPECT_LE(strong.size(), fast.size()) << "ERROR in zstd_test (level 19 vs 1)";
    DATAFORGE_TEST(zstd(0, false, 0, false, 16) | int8, strong, big);

    // the empty input: compression gives a frame, extraction of it and of nothing gives nothing
    auto empty_frame = zstd_run(int8 | zstd(), std::span<const unsigned char>{});
    EXPECT_FALSE(empty_frame.empty()) << "ERROR in zstd_test (empty frame)";
    EXPECT_TRUE(zstd_run(zstd() | int8, empty_frame).empty()) << "ERROR in zstd_test (empty frame extraction)";
    EXPECT_TRUE(zstd_run(zstd() | int8, std::span<const unsigned char>{}).empty()) << "ERROR in zstd_test (empty extraction)";

    // concatenated frames, a skippable frame between them
    {
        auto f0 = zstd_run(int8 | zstd(), "test string"_bs);
        auto f1 = zstd_run(int8 | zstd(3, true), "one more test string"_bs);
        std::vector<unsigned char> joined = f0;
        unsigned char const skippable[] = { 0x50, 0x2a, 0x4d, 0x18, 0x03, 0x00, 0x00, 0x00, 'a', 'b', 'c' };
        joined.insert(joined.end(), std::begin(skippable), std::end(skippable));
        joined.insert(joined.end(), f1.begin(), f1.end());
        DATAFORGE_TEST(zstd() | int8, joined, "test stringone more test string"_bs);
    }

    // a dictionary (raw content); its buffer is needed only until the iterator is built
    {
        std::vector<unsigned char> dict = zstd_sample(4096);
        auto plain = zstd_sample(600);
        auto with_dict = zstd_run(int8 | zstd(dict, 3), plain);
        auto without_dict = zstd_run(int8 | zstd(3), plain);
        EXPECT_LT(with_dict.size(), without_dict.size()) << "ERROR in zstd_test (dictionary ratio)";
        DATAFORGE_TEST(zstd(dict) | int8, with_dict, plain);
        CONV_EXCEPTION_TEST(zstd() | int8, with_dict, "zstd extraction failed");

        std::vector<unsigned char> out;
        std::vector<unsigned char> dict_copy = dict;
        auto enc = quark_push_iterator{ int8 | zstd(dict_copy, 3), std::back_inserter(out) };
        std::fill(dict_copy.begin(), dict_copy.end(), static_cast<unsigned char>(0xee));
        dict_copy.clear();
        dict_copy.shrink_to_fit();
        (enc << plain).finish();
        EXPECT_TRUE(equal_to(out, with_dict)) << "ERROR in zstd_test (dictionary lifetime)";
    }

    // errors
    CONV_EXCEPTION_TEST(zstd() | int8, "not a zstd frame"_bs, "zstd extraction failed, the input is not in the zstd format");
    {
        // smaller than the output buffer: the first step of the pull test reaches the end
        auto frame = zstd_run(int8 | zstd(), zstd_sample(20000));
        frame.resize(frame.size() / 2);
        CONV_EXCEPTION_TEST(zstd() | int8, frame, "zstd extraction failed, the input ends inside a frame");
    }
    {
        // a window of 2^22 is more than a limit of 2^20 allows
        auto frame = zstd_run(int8 | zstd(3, false, 22), zstd_sample(size_t{ 1 } << 21));
        DATAFORGE_TEST(zstd(0, false, 22) | int8, frame, zstd_sample(size_t{ 1 } << 21));
        CONV_EXCEPTION_TEST(zstd(0, false, 20) | int8, frame, "zstd extraction failed, the frame needs a larger window than allowed");
    }
    {
        auto frame = zstd_run(int8 | zstd(3, true), "test string"_bs);
        frame.back() ^= 1; // the checksum
        CONV_EXCEPTION_TEST(zstd() | int8, frame, "zstd extraction failed, checksum mismatch");
    }
    CONV_EXCEPTION_TEST(int8 | zstd(3, false, 99), "x"_bs, "zstd parameter is not supported or out of bounds");
}

}

#endif // DATAFORGE_TEST_FULL_SUITE
