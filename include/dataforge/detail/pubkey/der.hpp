/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The DER pieces of the public-key formats: the length, INTEGER (of big-endian bytes), OCTET STRING,
// SEQUENCE, and a reader of definite, minimal lengths.

#include <cstring>
#include <span>
#include <vector>

namespace dataforge::der_detail {

inline void der_length(std::vector<unsigned char>& o, size_t n)
{
    if (n < 0x80) {
        o.push_back(static_cast<unsigned char>(n));
        return;
    }
    unsigned char b[sizeof(size_t)];
    size_t k = 0;
    for (; n; n >>= 8) b[k++] = static_cast<unsigned char>(n);
    o.push_back(static_cast<unsigned char>(0x80 | k));
    while (k) o.push_back(b[--k]);
}

inline void der_integer(std::vector<unsigned char>& o, const unsigned char* p, size_t n)
{
    while (n > 1 && !*p) { ++p; --n; }
    const bool pad = (*p & 0x80) != 0;
    o.push_back(0x02);
    der_length(o, n + pad);
    if (pad) o.push_back(0);
    o.insert(o.end(), p, p + n);
}

inline void der_octets(std::vector<unsigned char>& o, const unsigned char* p, size_t n)
{
    o.push_back(0x04);
    der_length(o, n);
    o.insert(o.end(), p, p + n);
}

inline std::vector<unsigned char> der_sequence(std::vector<unsigned char> const& content)
{
    std::vector<unsigned char> o;
    o.push_back(0x30);
    der_length(o, content.size());
    o.insert(o.end(), content.begin(), content.end());
    return o;
}

struct der_reader
{
    std::span<const unsigned char> s;

    // the content of the next element of the tag (definite, minimal length); false if malformed
    bool next(unsigned char tag, std::span<const unsigned char>& content) noexcept
    {
        if (s.size() < 2 || s[0] != tag) return false;
        size_t len = s[1], pos = 2;
        if (len & 0x80) {
            const size_t k = len & 0x7f;
            if (k == 0 || k > sizeof(size_t) || s.size() < 2 + k || s[2] == 0) return false;
            len = 0;
            for (size_t i = 0; i < k; ++i) len = (len << 8) | s[2 + i];
            if (len < 0x80) return false;
            pos += k;
        }
        if (len > s.size() - pos) return false;
        content = s.subspan(pos, len);
        s = s.subspan(pos + len);
        return true;
    }

    // a non-negative minimal INTEGER of at most size bytes, as size big-endian bytes
    bool integer(unsigned char* out, size_t size) noexcept
    {
        std::span<const unsigned char> c;
        if (!next(0x02, c) || c.empty() || (c[0] & 0x80)) return false;
        if (c.size() > 1 && c[0] == 0) {
            if (!(c[1] & 0x80)) return false;
            c = c.subspan(1);
        }
        if (c.size() > size) return false;
        std::memset(out, 0, size - c.size());
        std::memcpy(out + size - c.size(), c.data(), c.size());
        return true;
    }
};

}
