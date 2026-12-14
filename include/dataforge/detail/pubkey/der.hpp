/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The DER pieces of the public-key formats: the length, INTEGER (of big-endian bytes), OCTET STRING,
// BIT STRING, OBJECT IDENTIFIER, SEQUENCE, any tag, and a reader of definite, minimal lengths.

#include <cstring>
#include <span>
#include <string_view>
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

// an element of any tag (0x30 SEQUENCE, 0xa0 [0] constructed, 0x81 [1] primitive, ...)
inline void der_tlv(std::vector<unsigned char>& o, unsigned char tag, const unsigned char* p, size_t n)
{
    o.push_back(tag);
    der_length(o, n);
    o.insert(o.end(), p, p + n);
}

inline void der_tlv(std::vector<unsigned char>& o, unsigned char tag, std::span<const unsigned char> content)
{
    der_tlv(o, tag, content.data(), content.size());
}

// an INTEGER of 0 to 127
inline void der_small_integer(std::vector<unsigned char>& o, unsigned char v)
{
    o.push_back(0x02);
    o.push_back(1);
    o.push_back(v);
}

// a BIT STRING of whole bytes
inline void der_bit_string(std::vector<unsigned char>& o, const unsigned char* p, size_t n)
{
    o.push_back(0x03);
    der_length(o, n + 1);
    o.push_back(0);
    o.insert(o.end(), p, p + n);
}

// the OBJECT IDENTIFIER (the whole element) of a dotted form such as "1.2.840.10045.2.1"
inline std::vector<unsigned char> der_oid(std::string_view dotted)
{
    std::vector<unsigned long long> arcs;
    unsigned long long v = 0;
    for (char ch : dotted) {
        if (ch == '.') { arcs.push_back(v); v = 0; }
        else v = v * 10 + static_cast<unsigned>(ch - '0');
    }
    arcs.push_back(v);
    std::vector<unsigned char> c;
    for (size_t i = 1; i < arcs.size(); ++i) {
        unsigned long long a = i == 1 ? arcs[0] * 40 + arcs[1] : arcs[i]; // the first two arcs make one
        unsigned char b[10];
        size_t k = 0;
        do { b[k++] = static_cast<unsigned char>(a & 0x7f); a >>= 7; } while (a);
        while (k) {
            --k;
            c.push_back(static_cast<unsigned char>(b[k] | (k ? 0x80 : 0)));
        }
    }
    std::vector<unsigned char> o;
    der_tlv(o, 0x06, c.data(), c.size());
    return o;
}

struct der_reader
{
    std::span<const unsigned char> s;

    bool empty() const noexcept { return s.empty(); }

    // the tag of the next element, or -1 at the end
    int peek() const noexcept { return s.empty() ? -1 : s[0]; }

    // the content of the next element of the tag (definite, minimal length); false if malformed
    bool next(unsigned char tag, std::span<const unsigned char>& content) noexcept
    {
        std::span<const unsigned char> whole;
        return next(tag, content, whole);
    }

    // also the whole element, the tag and the length included
    bool next(unsigned char tag, std::span<const unsigned char>& content, std::span<const unsigned char>& whole) noexcept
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
        whole = s.subspan(0, pos + len);
        s = s.subspan(pos + len);
        return true;
    }

    // a BIT STRING of whole bytes (no unused bits): its bytes
    bool bit_string(std::span<const unsigned char>& bits) noexcept
    {
        std::span<const unsigned char> c;
        if (!next(0x03, c) || c.empty() || c[0] != 0) return false;
        bits = c.subspan(1);
        return true;
    }

    // a minimal INTEGER of 0 to 127
    bool small_integer(unsigned& v) noexcept
    {
        std::span<const unsigned char> c;
        if (!next(0x02, c) || c.size() != 1 || (c[0] & 0x80)) return false;
        v = c[0];
        return true;
    }

    // a non-negative minimal INTEGER of any size: its big-endian bytes without the leading zero (none for 0)
    bool unsigned_integer(std::span<const unsigned char>& magnitude) noexcept
    {
        std::span<const unsigned char> c;
        if (!next(0x02, c) || c.empty() || (c[0] & 0x80)) return false;
        if (c.size() > 1 && c[0] == 0 && !(c[1] & 0x80)) return false;
        magnitude = c[0] == 0 ? c.subspan(1) : c;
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
