/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// Out-of-order output (output_patch, output_commit): ostream_sink and the `linearized` quark, with a
// test quark that writes records with a length placeholder and fills it in when the record is closed.
#include "test_common.hpp"

#include <sstream>
#include <string>

#include "dataforge/basic/ostream_sink.hpp"
#include "dataforge/basic/linearize.hpp"
#include "dataforge/base_xx/base16.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

namespace {

// Records of up to record_size bytes, each after its 4-byte little-endian length. The length is
// written as a placeholder and patched when the record is closed (full, or at finish), then the
// record is committed.
struct length_prefixed_qrk : cvt_qrk<void>
{
    size_t record_size;
    explicit length_prefixed_qrk(size_t rs) : record_size{ rs } {}
};

class length_prefixed_pusher
{
    size_t record_size_;
    uint64_t emitted_ = 0;      // bytes emitted so far
    uint64_t header_at_ = 0;    // the offset of the open record's header
    size_t in_record_ = 0;
    bool open_ = false;

    template <typename ConsumerT>
    void open(ConsumerT& cons)
    {
        static constexpr unsigned char placeholder[4] = { 0xEE, 0xEE, 0xEE, 0xEE };
        header_at_ = emitted_;
        cons(std::span<const unsigned char>{ placeholder });
        emitted_ += 4;
        in_record_ = 0;
        open_ = true;
    }

    template <typename ConsumerT>
    void close(ConsumerT& cons)
    {
        unsigned char len[4];
        for (int i = 0; i < 4; ++i) len[i] = static_cast<unsigned char>(in_record_ >> (8 * i));
        cons(output_patch{ header_at_, std::span<const unsigned char>{ len } });
        cons(output_commit{ emitted_ });
        open_ = false;
    }

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename SrcT>
    length_prefixed_pusher(SrcT const&, length_prefixed_qrk const& q) : record_size_{ q.record_size } {}

    template <CompatibleSpan<unsigned char> SpanT, typename ConsumerT>
    void push(SpanT s, ConsumerT cons)
    {
        auto bytes = span_cast<const unsigned char>(std::span{ s.data(), s.size() });
        while (!bytes.empty()) {
            if (!open_) open(cons);
            size_t n = (std::min)(bytes.size(), record_size_ - in_record_);
            cons(bytes.first(n));
            emitted_ += n;
            in_record_ += n;
            bytes = bytes.subspan(n);
            if (in_record_ == record_size_) close(cons);
        }
    }

    template <Integral<8> T, typename ConsumerT>
    void push(T v, ConsumerT cons)
    {
        const unsigned char b = static_cast<unsigned char>(v);
        push(std::span<const unsigned char>{ &b, 1 }, cons);
    }

    template <typename ConsumerT>
    void finish(ConsumerT cons)
    {
        if (open_) close(cons);
        emitted_ = 0;
    }

    void reset() noexcept { emitted_ = 0; open_ = false; }
};

}

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, length_prefixed_qrk>
{
    using type = length_prefixed_pusher;
};

namespace {

// "hello world!" in records of 5 bytes
const std::string expected_records =
    std::string("\x05\x00\x00\x00hello", 9) + std::string("\x05\x00\x00\x00 worl", 9) + std::string("\x02\x00\x00\x00" "d!", 6);

}

void output_patch_test()
{
    // a seekable stream, after data already in it
    {
        std::stringstream ss;
        ss << "XY";
        auto it = quark_push_iterator(int8 | length_prefixed_qrk{ 5 }, ostream_sink{ ss });
        it << "hel"_sp;
        it << "lo world!"_sp;
        it.finish();
        EXPECT_EQ(ss.str(), "XY" + expected_records);
    }

    // linearized into a back_inserter: the committed records come out before finish()
    {
        std::string out;
        auto it = quark_push_iterator(int8 | length_prefixed_qrk{ 5 } | linearized, std::back_inserter(out));
        it << "hello wor"_sp;
        EXPECT_EQ(out, expected_records.substr(0, 9));
        it << "ld!"_sp;
        EXPECT_EQ(out, expected_records.substr(0, 18));
        it.finish();
        EXPECT_EQ(out, expected_records);
    }

    // linearized, then another quark
    {
        std::string out;
        auto it = quark_push_iterator(int8 | length_prefixed_qrk{ 5 } | linearized / int8 | base16u, std::back_inserter(out));
        it << "hello world!"_sp;
        it.finish();
        EXPECT_EQ(out, "0500000068656C6C6F0500000020776F726C0200000064" "21");
    }

    // a type-erased pipeline into the sink
    {
        std::stringstream ss;
        dynamic_push_converter<unsigned char> cvt{ int8 | length_prefixed_qrk{ 5 }, ostream_sink{ ss } };
        cvt.push("hello world!"_bs);
        cvt.finish();
        EXPECT_EQ(ss.str(), expected_records);
    }

    // the errors of a wrong producer
    {
        std::string out;
        linearizer lin{ int8, linearized };
        auto cons = [&out](auto s) { out.append(reinterpret_cast<const char*>(s.data()), s.size()); };
        lin.push("abcd"_bs, cons);
        const unsigned char two[2] = { 'X', 'Y' };
        EXPECT_THROW(lin.push(output_patch{ 3, std::span<const unsigned char>{ two } }, cons), std::out_of_range);
        lin.push(output_patch{ 2, std::span<const unsigned char>{ two } }, cons);
        lin.push(output_commit{ 2 }, cons);
        EXPECT_EQ(out, "ab");
        EXPECT_THROW(lin.push(output_patch{ 1, std::span<const unsigned char>{ two } }, cons), std::logic_error);
        lin.finish(cons);
        EXPECT_EQ(out, "abXY");

        std::stringstream ss;
        ostream_sink sink{ ss };
        sink("abc"_bs);
        EXPECT_THROW(sink(output_patch{ 2, std::span<const unsigned char>{ two } }), std::out_of_range);
        sink(output_patch{ 1, std::span<const unsigned char>{ two } });
        EXPECT_EQ(ss.str(), "aXY");
    }
}

}

#endif // DATAFORGE_TEST_FULL_SUITE
