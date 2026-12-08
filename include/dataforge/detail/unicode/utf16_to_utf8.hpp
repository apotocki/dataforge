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
class utf16_to_utf8
    : public generic_pusher<ErrorHandlerT>
    , public basic_puller<utf16_to_utf8<ErrorHandlerT>, char16_t, char8_t, 6> // a replacement + the unit fed again
{
    using base_t = generic_pusher<ErrorHandlerT>;
    using base_t::on_error;
    using base_t::on_invalid;

    char16_t st; // a high surrogate waiting for its low one

public:
    template <typename ErrorHandlerT2>
    explicit utf16_to_utf8(utf16_qrk<ErrorHandlerT> const& quark, utf8_qrk<ErrorHandlerT2> const&)
        : base_t{ quark }, st{0}
    {}

    void reset()
    {
        st = 0;
    }

    template <CompatibleSpan<char16_t> SpanT, typename ConsumerT>
    void push(SpanT chars, ConsumerT cons)
    {
        for (auto c : chars) {
            push(c, cons);
        }
    }

    template <IntegralAtLeast<16> CT, typename ConsumerT>
    void push(CT val, ConsumerT cons)
    {
        auto emit = [&cons](char32_t c) { emit_utf8(c, cons); };
        for (;;) {
            if (!st) {
                if (val < UTF16_SUR_HIGH_START || val > UTF16_SUR_LOW_END) {
                    emit_utf8(static_cast<char32_t>(val), cons);
                } else if (val <= UTF16_SUR_HIGH_END) { // found high surrogate
                    st = static_cast<char16_t>(val);
                } else {
                    on_invalid(emit, "wrong utf16 character (unexpected low surrogate)", val, *this);
                }
                return;
            }
            if (val >= UTF16_SUR_LOW_START && val <= UTF16_SUR_LOW_END) {
                char32_t lead = st;
                char32_t trail = static_cast<char32_t>(val);
                st = 0;
                emit_utf8((lead << 10) + trail - UTF16_SURROGATE_OFFSET, cons);
                return;
            }
            // the high surrogate is ill-formed alone; `val` starts anew
            st = 0;
            on_invalid(emit, "wrong utf16 character (low surrogate is expected)", val, *this);
        }
    }

    template <typename ConsumerT>
    void finish(ConsumerT cons)
    {
        if (st) {
            st = 0;
            on_invalid([&cons](char32_t c) { emit_utf8(c, cons); }, "unfinished utf16 sequence", *this);
        }
    }
};

template <typename FromEHT, typename ToEHT>
struct cvt_resolver<utf16_qrk<FromEHT>, utf8_qrk<ToEHT>>
{
    using type = utf16_to_utf8<FromEHT>;
};

}
