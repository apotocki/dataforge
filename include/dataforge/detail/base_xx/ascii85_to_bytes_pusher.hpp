/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

namespace dataforge {

// Skips spaces and line breaks. The text may stand between the marks "<~" and "~>" (Adobe), or only end with "~>" (PDF,
// PostScript); after "~>" nothing but spaces is expected. A group above 2^32 - 1 and a digit alone at the end are errors.
template <typename ErrorHandlerT>
class ascii85_to_bytes_pusher : public generic_pusher<ErrorHandlerT>
{
    using base_t = generic_pusher<ErrorHandlerT>;
    using base_t::on_error;

    enum class state_type : uint_least8_t { begin, body, tilde, closed }; // tilde: the '~' of "~>" is read

    uint_least64_t tuple;
    uint_least8_t count;
    bool y_abbr;
    state_type state;

    constexpr static uint_least32_t powers[5] = { 85 * 85 * 85 * 85, 85 * 85 * 85, 85 * 85, 85, 1 };

public:
    using input_element_type = char;
    using output_element_type = unsigned char;

    template <IntegralBasedQuark<8> DestT>
    ascii85_to_bytes_pusher(ascii85_qrk<ErrorHandlerT> const& srctag, DestT const&)
        : base_t{ srctag }
        , tuple{0}, count{0}, y_abbr{srctag.y_abbr}, state{state_type::begin}
    {}

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    inline void push(SpanT ivals, ConsumerT cons)
    {
        for (auto ival : ivals) {
            push(ival, cons);
        }
    }

    template <std::integral LEIT, typename ConsumerT>
    void push(const LEIT c, ConsumerT cons)
    {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r') return;
        
        if (state == state_type::closed || (state == state_type::tilde && c != '>')) {
            on_error("Unexpected character", c, *this);
            return;
        }
        if (state == state_type::tilde) {
            state = state_type::closed;
            return;
        }
        if (c == '~') {
            if (state == state_type::begin && count == 1 && tuple == uint_least64_t{ '<' - '!' } * powers[0]) { // "<~"
                reset();
                state = state_type::body;
            } else {
                state = state_type::tilde;
            }
            return;
        }
        if (count) {
            state = state_type::body;
        } else if (c == 'z' || (c == 'y' && y_abbr)) {
            const unsigned char v = c == 'z' ? 0 : 0x20;
            const unsigned char buff[4] = { v, v, v, v };
            state = state_type::body;
            cons(std::span{ buff });
            return;
        }

        if (c < '!' || c > 'u') {
            on_error("Unexpected character", c, *this);
            return;
        }
        tuple += uint_least64_t(c - '!') * powers[count++];
        if (count < 5) return;
        if (tuple > 0xFFFFFFFFu) {
            on_error("Ascii85 group is out of range", *this);
        }
        for (int i = 0; i < 4; ++i) {
            cons(static_cast<unsigned char>(tuple >> ((3 - i) * 8)));
        }
        reset();
    }

    template <typename ConsumerT>
    void finish(ConsumerT cons)
    {
        if (state == state_type::tilde) {
            on_error("EOF, but '>' is expected after '~'", *this);
        }
        if (count == 1) {
            on_error("EOF, but one more Ascii85 character is expected", *this);
        }
        if (count) {
            tuple += powers[count - 1] - 1; // as if filled up with 'u'
            if (tuple > 0xFFFFFFFFu) {
                on_error("Ascii85 group is out of range", *this);
            }
        }
        for (int i = 1; i < count; ++i) {
            cons(static_cast<unsigned char>(tuple >> ((4 - i) * 8)));
        }
    }

    inline void reset() noexcept
    {
        tuple = 0;
        count = 0;
    }
};

template <typename FromEHT, IntegralBasedQuark<8> ToQuarkT>
struct cvt_resolver<ascii85_qrk<FromEHT>, ToQuarkT>
{
    using type = buffered_puller<ascii85_to_bytes_pusher<FromEHT>>;
};

}
