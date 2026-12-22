/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The decompressors at the end of their input: several streams one after another, bytes after the last one, an input cut
// short. Each case is pushed whole and in pieces, and pulled.
#include "test_common.hpp"

#include <iterator>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "dataforge/quark_push_iterator.hpp"
#include "dataforge/pull_converter.hpp"
#include "dataforge/compression/deflate.hpp"
#include "dataforge/compression/bzip2.hpp"
#include "dataforge/compression/lz4.hpp"
#include "dataforge/compression/zstd.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

namespace {

using namespace std::literals;

constexpr std::string_view failed = "<error>";

template <typename QuarkT>
std::string pushed(QuarkT quark, std::string_view in, size_t piece)
{
    std::string out;
    try {
        quark_push_iterator it{ std::move(quark), std::back_inserter(out) };
        for (size_t i = 0; i < in.size(); i += piece) it << in.substr(i, piece);
        it.finish();
    } catch (std::exception const&) {
        return std::string{ failed };
    }
    return out;
}

template <typename QuarkT>
std::string pulled(QuarkT quark, std::string_view in, size_t piece)
{
    std::vector<std::string_view> pieces;
    for (size_t i = 0; i < in.size(); i += piece) pieces.push_back(in.substr(i, piece));
    std::string out;
    try {
        pull_converter cvt{ std::move(quark), pieces };
        for (auto sp = cvt.pull(); !sp.empty(); sp = cvt.pull()) {
            out.append(reinterpret_cast<const char*>(sp.data()), sp.size());
        }
    } catch (std::exception const&) {
        return std::string{ failed };
    }
    return out;
}

// the decompressed `in`, whatever the way it is given
template <typename MakeT>
void check(MakeT const& make, std::string_view in, std::string_view expected, char const* what)
{
    for (size_t piece : { size_t(1), size_t(7), size_t(4096), size_t(1) << 30 }) {
        if (piece == 1 && in.size() > 100000) continue;
        EXPECT_TRUE(pushed(make(), in, piece) == expected) << what << ", pushed by " << piece;
        EXPECT_TRUE(pulled(make(), in, piece) == expected) << what << ", pulled by " << piece;
    }
}

std::string large_text()
{
    std::string text;
    for (int i = 0; i < 60000; ++i) text += "line " + std::to_string(i * 7919 % 100003) + "\n";
    return text; // larger than the output buffers and than an LZ4 block of 64 KB
}

// compress, decompress: the quarks; many: several streams make one input
template <typename CompressT, typename DecompressT>
void end_of_input_test(CompressT const& compress, DecompressT const& decompress, bool many)
{
    std::string const large = large_text();
    std::string const a = pushed(compress(), "Hello "sv, 1000), b = pushed(compress(), "World!"sv, 1000);
    std::string const c = pushed(compress(), large, 65536);

    check(decompress, a, "Hello "sv, "one");
    check(decompress, c, large, "large");
    check(decompress, a + b, many ? "Hello World!"sv : failed, "two");
    check(decompress, c + a + c, many ? std::string_view{ large + "Hello " + large } : failed, "large, small, large");
    check(decompress, a + std::string(8, '\0'), failed, "zeros after the end");
    check(decompress, a + "tail", failed, "a text after the end");
    check(decompress, a + "t", failed, "a byte after the end");
    for (size_t n = 1; n < a.size(); ++n) check(decompress, std::string_view{ a }.substr(0, n), failed, "cut");
    for (size_t n : { c.size() / 3, c.size() / 2, c.size() - 1 }) check(decompress, std::string_view{ c }.substr(0, n), failed, "large, cut");
    if (many) check(decompress, a + b.substr(0, b.size() - 1), failed, "the second one cut");
    check(decompress, "Hello World, not compressed"sv, failed, "not compressed");
}

}

TEST(Decompression, deflate)
{
    end_of_input_test([] { return int8 | deflated() / int8; }, [] { return int8 | inflated() / int8; }, false);
}

TEST(Decompression, gzip)
{
    end_of_input_test([] { return int8 | deflated(true) / int8; }, [] { return int8 | inflated(true) / int8; }, true);
}

TEST(Decompression, bzip2)
{
    end_of_input_test([] { return int8 | bzip2() / int8; }, [] { return bzip2() | int8; }, true);
}

TEST(Decompression, lz4)
{
    end_of_input_test([] { return int8 | lz4() / int8; }, [] { return lz4() | int8; }, true);
    // blocks of 4 MB, larger than the output buffer
    end_of_input_test([] { return int8 | lz4(0, (std::numeric_limits<size_t>::max)(), LZ4F_max4MB) / int8; }, [] { return lz4() | int8; }, true);
}

TEST(Decompression, zstd)
{
    end_of_input_test([] { return int8 | zstd(3, true) / int8; }, [] { return zstd() | int8; }, true);
}

// a converter used again after reset()
TEST(Decompression, reset)
{
    auto again = [](auto compress, auto decompress) {
        std::string const packed = pushed(compress, "Hello"sv, 1000);
        std::string out;
        std::vector<std::string_view> in{ std::string_view{ packed } };
        pull_converter cvt{ std::move(decompress), in };
        for (int i = 0; i < 3; ++i) {
            for (auto sp = cvt.pull(); !sp.empty(); sp = cvt.pull()) out.append(reinterpret_cast<const char*>(sp.data()), sp.size());
            cvt.reset(in);
        }
        EXPECT_EQ(out, "HelloHelloHello");
    };
    again(int8 | deflated() / int8, int8 | inflated() / int8);
    again(int8 | deflated(true) / int8, int8 | inflated(true) / int8);
    again(int8 | bzip2() / int8, bzip2() | int8);
    again(int8 | lz4() / int8, lz4() | int8);
}

}

#endif
