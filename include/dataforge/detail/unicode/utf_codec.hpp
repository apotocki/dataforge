/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <cstdint>
#include <span>

#include "utf16.hpp"

namespace dataforge {

inline constexpr bool is_unicode_scalar_value(char32_t c) noexcept
{
    return c < UTF16_SUR_HIGH_START32 || (c > UTF16_SUR_LOW_END32 && c <= 0x10FFFF);
}

// Puts the UTF-8 form of a Unicode scalar value through `cons`.
template <typename ConsumerT>
void emit_utf8(char32_t uchar, ConsumerT& cons)
{
    if (uchar <= 0x007F) {
        cons(static_cast<char8_t>(uchar));
    } else if (uchar <= 0x07FF) {
        const char8_t elems[] = { static_cast<char8_t>(0xC0 | (uchar >> 6)), static_cast<char8_t>(0x80 | (uchar & 0x3F)) };
        cons(std::span{ elems, 2 });
    } else if (uchar <= 0xFFFF) {
        const char8_t elems[] = {
            static_cast<char8_t>(0xE0 | (uchar >> 12)),
            static_cast<char8_t>(0x80 | ((uchar >> 6) & 0x3F)),
            static_cast<char8_t>(0x80 | (uchar & 0x3F)) };
        cons(std::span{ elems, 3 });
    } else {
        const char8_t elems[] = {
            static_cast<char8_t>(0xF0 | (uchar >> 18)),
            static_cast<char8_t>(0x80 | ((uchar >> 12) & 0x3F)),
            static_cast<char8_t>(0x80 | ((uchar >> 6) & 0x3F)),
            static_cast<char8_t>(0x80 | (uchar & 0x3F)) };
        cons(std::span{ elems, 4 });
    }
}

// Puts the UTF-16 form of a Unicode scalar value through `cons`.
template <typename ConsumerT>
void emit_utf16(char32_t uchar, ConsumerT& cons)
{
    if (uchar <= 0xFFFF) {
        cons(static_cast<char16_t>(uchar));
    } else {
        const char16_t elems[] = {
            static_cast<char16_t>(UTF16_LEAD_OFFSET + (uchar >> 10)),
            static_cast<char16_t>(UTF16_SUR_LOW_START + (uchar & 0x3FF))
        };
        cons(std::span{ elems, 2 });
    }
}

// Incremental UTF-8 decoder that accepts only the well-formed byte sequences of Unicode 3.9,
// Table 3-7: overlong forms, encoded surrogates and values above U+10FFFF are ill-formed.
class utf8_decoder
{
    char32_t data_ = 0;
    uint8_t num_ = 0;           // continuation bytes still expected
    uint8_t lo_ = 0x80, hi_ = 0xBF; // the range of the next continuation byte

public:
    enum : int32_t {
        need_more = -1,         // inside a sequence
        ill_formed = -2,        // the byte can't start a sequence
        ill_formed_unfinished = -3 // the byte can't continue the unfinished sequence: that sequence
                                   // is ill-formed and the byte must be fed again
    };

    // A code point when a sequence is complete, otherwise one of the values above.
    int32_t feed(uint8_t c) noexcept
    {
        if (!num_) {
            if (c < 0x80) return c;
            if (c >= 0xC2 && c <= 0xDF) {
                num_ = 1; data_ = c & 0x1F; lo_ = 0x80; hi_ = 0xBF;
            } else if (c >= 0xE0 && c <= 0xEF) {
                num_ = 2; data_ = c & 0x0F;
                lo_ = c == 0xE0 ? 0xA0 : 0x80;
                hi_ = c == 0xED ? 0x9F : 0xBF;
            } else if (c >= 0xF0 && c <= 0xF4) {
                num_ = 3; data_ = c & 0x07;
                lo_ = c == 0xF0 ? 0x90 : 0x80;
                hi_ = c == 0xF4 ? 0x8F : 0xBF;
            } else {
                return ill_formed;
            }
            return need_more;
        }
        if (c < lo_ || c > hi_) {
            num_ = 0;
            return ill_formed_unfinished;
        }
        lo_ = 0x80; hi_ = 0xBF;
        data_ = (data_ << 6) | (c & 0x3F);
        return --num_ ? need_more : static_cast<int32_t>(data_);
    }

    bool unfinished() const noexcept { return num_ != 0; }

    void reset() noexcept { data_ = 0; num_ = 0; lo_ = 0x80; hi_ = 0xBF; }
};

}
