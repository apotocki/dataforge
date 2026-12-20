/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The headers of the RAR 1.5-4.x format: blocks of
//     CRC16 (the low half of the CRC32 of the rest of the header), type, flags, size (2 bytes each but the type)
// followed by the fields of the type and, with the flag 0x8000, by a data area (its size: the 4 bytes after
// the common fields, or the packed size of a file header). Types: 0x72 the marker (the signature), 0x73 the
// main header, 0x74 a file, 0x7a a service header (CMT, STM, ACL, RR, ...), 0x7b the end of the archive (of
// a volume); 0x75-0x79 (RAR 2.x comments, authenticity, old service blocks, recovery, signature) are skipped.
//
// Written from the RAR 2.x-4.x technical note of RARLAB and libarchive's RAR reader (BSD-2-Clause).

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

// included by rar_extractor.hpp, after the types of compression/rar.hpp

namespace dataforge::rar4_detail {

inline constexpr unsigned char main_head = 0x73, file_head = 0x74, comm_head = 0x75, av_head = 0x76, sub_head = 0x77,
    protect_head = 0x78, sign_head = 0x79, newsub_head = 0x7a, endarc_head = 0x7b;

namespace mflags {
    inline constexpr unsigned volume = 0x0001, comment = 0x0002, lock = 0x0004, solid = 0x0008, new_numbering = 0x0010,
        av = 0x0020, protect = 0x0040, password = 0x0080, first_volume = 0x0100, encrypt_version = 0x0200;
}

namespace fflags {
    inline constexpr unsigned split_before = 0x0001, split_after = 0x0002, password = 0x0004, comment = 0x0008,
        solid = 0x0010, directory = 0x00e0, large = 0x0100, unicode = 0x0200, salt = 0x0400, version = 0x0800,
        ext_time = 0x1000, ext_flags = 0x2000;
}

inline constexpr unsigned long_block = 0x8000;

inline uint32_t le(std::span<const unsigned char> s, size_t at, unsigned n) noexcept
{
    uint32_t v = 0;
    for (unsigned i = 0; i < n; ++i) v |= uint32_t(s[at + i]) << (8 * i);
    return v;
}

// days from 1970-01-01 of a date of the proleptic Gregorian calendar
inline int64_t days_from_civil(int64_t y, unsigned m, unsigned d) noexcept
{
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

// a DOS date and time (local, 2-second steps) as nanoseconds since 1970-01-01 of that local time
inline int64_t dos_local_ns(uint32_t t) noexcept
{
    const unsigned sec = 2 * (t & 0x1f), min = (t >> 5) & 0x3f, hour = (t >> 11) & 0x1f;
    unsigned day = (t >> 16) & 0x1f, mon = (t >> 21) & 0x0f;
    const int64_t year = 1980 + ((t >> 25) & 0x7f);
    if (mon < 1) mon = 1;
    if (mon > 12) mon = 12;
    if (day < 1) day = 1;
    const int64_t s = days_from_civil(year, mon, day) * 86400 + hour * 3600 + min * 60 + sec;
    return s * 1000000000LL;
}

inline rar_time local_time(int64_t ns) noexcept
{
    rar_time t;
    t.fmt = rar_time::format::local_nanoseconds;
    t.value = static_cast<uint64_t>(ns);
    return t;
}

inline void append_utf8(std::string& s, uint32_t cp)
{
    if (cp < 0x80) {
        s += static_cast<char>(cp);
    } else if (cp < 0x800) {
        s += static_cast<char>(0xc0 | (cp >> 6));
        s += static_cast<char>(0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
        s += static_cast<char>(0xe0 | (cp >> 12));
        s += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
        s += static_cast<char>(0x80 | (cp & 0x3f));
    } else {
        s += static_cast<char>(0xf0 | (cp >> 18));
        s += static_cast<char>(0x80 | ((cp >> 12) & 0x3f));
        s += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
        s += static_cast<char>(0x80 | (cp & 0x3f));
    }
}

// The name of a file header. With the Unicode flag it is UTF-8, or an 8-bit name, a zero byte and the
// Unicode name coded against it (UTF-16: each code either a byte with the high byte zero, a byte with the
// high byte given once, a full 16-bit unit, or a run of the 8-bit name's bytes with an added value).
// Without the flag the name is in the codepage of the archiving system and is given as stored.
inline std::string decode_name(std::span<const unsigned char> p, bool unicode)
{
    size_t zero = 0;
    while (zero < p.size() && p[zero]) ++zero;
    std::string r;
    if (!unicode || zero == p.size()) {
        r.assign(reinterpret_cast<const char*>(p.data()), zero);
    } else {
        std::u16string w;
        const size_t end = p.size();
        size_t off = zero + 1;
        const unsigned char high = off < end ? p[off++] : 0;
        unsigned flag_bits = 0;
        unsigned char flag_byte = 0;
        while (off < end && w.size() < end) {
            if (!flag_bits) {
                flag_byte = p[off++];
                flag_bits = 8;
            }
            flag_bits -= 2;
            switch ((flag_byte >> flag_bits) & 3) {
            case 0:
                if (off >= end) continue;
                w += static_cast<char16_t>(p[off++]);
                break;
            case 1:
                if (off >= end) continue;
                w += static_cast<char16_t>((high << 8) | p[off++]);
                break;
            case 2:
                if (off + 1 >= end) { off = end; continue; }
                w += static_cast<char16_t>(p[off] | (p[off + 1] << 8));
                off += 2;
                break;
            case 3: {
                if (off >= end) continue;
                unsigned len = p[off++];
                unsigned char extra = 0, hi = 0;
                if (len & 0x80) {
                    if (off >= end) continue;
                    extra = p[off++];
                    hi = high;
                }
                len = (len & 0x7f) + 2;
                for (; len && w.size() < end; --len) {
                    const size_t cp = w.size();
                    const unsigned char lo = static_cast<unsigned char>((cp < zero ? p[cp] : 0) + extra);
                    w += static_cast<char16_t>((hi << 8) | lo);
                }
                break;
            }
            }
        }
        for (size_t i = 0; i < w.size(); ++i) {
            uint32_t c = w[i];
            if (c >= 0xd800 && c < 0xdc00 && i + 1 < w.size() && w[i + 1] >= 0xdc00 && w[i + 1] < 0xe000) {
                c = 0x10000 + ((c - 0xd800) << 10) + (w[i + 1] - 0xdc00u);
                ++i;
            }
            if (!c) break;
            append_utf8(r, c);
        }
    }
    for (auto& c : r) {
        if (c == '\\') c = '/';
    }
    return r;
}

// A file or service header (the fields after the common 7 bytes).
struct file_fields
{
    rar_entry e;
    uint64_t packed = 0;
    unsigned unpack_version = 0;
    std::optional<std::array<unsigned char, 8>> salt;
    std::span<const unsigned char> service_data;
};

inline bool parse_file(std::span<const unsigned char> f, unsigned flags, bool service, file_fields& r)
{
    r = file_fields{};
    rar_entry& e = r.e;
    if (f.size() < 25) return false;
    uint64_t packed = le(f, 0, 4), unpacked = le(f, 4, 4);
    const unsigned host = f[8];
    e.crc32 = le(f, 9, 4);
    const uint32_t ftime = le(f, 13, 4);
    r.unpack_version = f[17];
    const unsigned method = f[18];
    const size_t name_size = le(f, 19, 2);
    e.attributes = le(f, 21, 4);
    size_t p = 25;
    bool unknown_size = unpacked == 0xffffffffu;
    if (flags & fflags::large) {
        if (f.size() < p + 8) return false;
        packed |= uint64_t(le(f, p, 4)) << 32;
        const uint32_t hi = le(f, p + 4, 4);
        unknown_size = unknown_size && hi == 0xffffffffu;
        unpacked |= uint64_t(hi) << 32;
        p += 8;
    }
    if (f.size() < p + name_size) return false;
    e.name = decode_name(f.subspan(p, name_size), (flags & fflags::unicode) != 0);
    p += name_size;
    if (flags & fflags::salt) {
        if (f.size() < p + 8) return false;
        std::array<unsigned char, 8> s;
        std::copy(f.begin() + static_cast<ptrdiff_t>(p), f.begin() + static_cast<ptrdiff_t>(p + 8), s.begin());
        r.salt = s;
        p += 8;
    }
    int64_t mtime = dos_local_ns(ftime);
    std::optional<int64_t> times[4] = { mtime, {}, {}, {} };   // modified, created, accessed, archived
    if (flags & fflags::ext_time) {
        if (f.size() < p + 2) return false;
        const unsigned tf = le(f, p, 2);
        p += 2;
        for (int i = 3; i >= 0; --i) {
            const unsigned mode = (tf >> (i * 4)) & 15;
            if (!(mode & 8)) {
                if (i != 3) times[3 - i].reset();
                continue;
            }
            int64_t t = mtime;
            if (i != 3) {
                if (f.size() < p + 4) return false;
                t = dos_local_ns(le(f, p, 4));
                p += 4;
            }
            const unsigned count = mode & 3;
            if (f.size() < p + count) return false;
            uint32_t rem = 0;
            for (unsigned j = 0; j < count; ++j) rem = (uint32_t(f[p++]) << 16) | (rem >> 8);
            t += int64_t(rem) * 100;
            if (mode & 4) t += 1000000000LL;
            times[3 - i] = t;
        }
    }
    e.modified = local_time(*times[0]);
    if (times[1]) e.created = local_time(*times[1]);
    if (times[2]) e.accessed = local_time(*times[2]);
    if (service && p < f.size()) r.service_data = f.subspan(p);

    e.host_os = host == 3 || host == 4 || host == 5 ? rar_host_os::unix_os : rar_host_os::windows;
    e.directory = !service && (flags & fflags::directory) == fflags::directory;
    if (!unknown_size) e.unpacked_size = unpacked;
    e.packed_size = packed;
    r.packed = packed;
    e.method = method >= 0x30 && method <= 0x35 ? method - 0x30 : 0xff;
    e.unpack_version = r.unpack_version;
    e.solid = (flags & fflags::solid) != 0;
    if (!e.directory) e.dictionary_size = uint64_t{ 0x10000 } << ((flags >> 5) & 7);
    e.encrypted = (flags & fflags::password) != 0;
    if (e.encrypted && r.salt) {
        rar_encryption c;
        c.version = 3;
        c.kdf_log2 = 18;
        std::copy(r.salt->begin(), r.salt->end(), c.salt.begin());
        e.encryption = c;
    }
    e.split_before = (flags & fflags::split_before) != 0;
    e.split_after = (flags & fflags::split_after) != 0;
    if (e.host_os == rar_host_os::unix_os && (e.attributes & 0xf000) == 0xa000) e.redirection = rar_redirection::unix_symlink;
    return true;
}

}
