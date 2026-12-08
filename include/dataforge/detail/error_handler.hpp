/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <stdexcept>

namespace dataforge {

struct throw_error_handler
{
    static constexpr bool is_stateless = true;

    template <typename ... ArgTs>
    void operator()(const char* errmsg, ArgTs&& ...) const
    {
        throw std::runtime_error(errmsg);
    }
};

// Doesn't throw on an ill-formed sequence of a Unicode encoding form (UTF-8, UTF-16, UTF-32):
// the converter puts `replacement` (U+FFFD REPLACEMENT CHARACTER by default) in its output
// instead, one per maximal ill-formed subpart (Unicode 3.9, "U+FFFD Substitution of Maximal
// Subparts"). Given to the source quark: utf8_qrk<replace_error_handler>{} | utf16.
struct replace_error_handler
{
    char32_t replacement = 0xFFFD;

    char32_t replacement_codepoint() const noexcept { return replacement; }

    template <typename ... ArgTs>
    void operator()(const char*, ArgTs&& ...) const noexcept {}
};

}
