/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include "utf_codec.hpp"

namespace dataforge {

template <typename ErrorHandlerT>
class utf8_to_utf16
    : public generic_pusher<ErrorHandlerT>
    , public basic_puller<utf8_to_utf16<ErrorHandlerT>, char8_t, char16_t, 2> // a replacement + the byte fed again
{
    using base_t = generic_pusher<ErrorHandlerT>;
    using base_t::on_error;
    using base_t::on_invalid;

    utf8_decoder dec_;

public:
    template <typename SomeErrorHandlerT>
    explicit utf8_to_utf16(utf8_qrk<ErrorHandlerT> const& quark, utf16_qrk<SomeErrorHandlerT> const&)
        : base_t{ quark }
    {}

    void reset()
    {
        dec_.reset();
    }

    template <CompatibleSpan<char8_t> SpanT, typename ConsumerT>
    void push(SpanT chars, ConsumerT cons)
    {
        for (auto c : chars) {
            push(c, cons);
        }
    }

    template <Integral<8> CT, typename ConsumerT>
    void push(const CT val, ConsumerT cons)
    {
        auto emit = [&cons](char32_t c) { emit_utf16(c, cons); };
        for (;;) {
            int32_t r = dec_.feed(static_cast<uint8_t>(val));
            if (r >= 0) {
                emit_utf16(static_cast<char32_t>(r), cons);
                return;
            }
            if (r == utf8_decoder::need_more) return;
            on_invalid(emit, "wrong utf8 character", val, *this);
            if (r != utf8_decoder::ill_formed_unfinished) return;
        }
    }

    template <typename ConsumerT>
    void finish(ConsumerT cons)
    {
        if (dec_.unfinished()) {
            dec_.reset();
            on_invalid([&cons](char32_t c) { emit_utf16(c, cons); }, "unfinished utf8 sequence", *this);
        }
    }
};

template <typename FromEHT, typename ToEHT>
struct cvt_resolver<utf8_qrk<FromEHT>, utf16_qrk<ToEHT>>
{
    using type = utf8_to_utf16<FromEHT>;
};

}
