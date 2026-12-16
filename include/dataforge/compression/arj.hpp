/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// ARJ archives (ARJ 2.x, ARJ32, Open-Source ARJ), read and written in push pipelines.
//
// Reading:
//
//     auto it = quark_push_iterator(arj() | int8, sink);
//     it << archive_bytes;   // in any portions
//     it.finish();
//
// The sink is a callable that gets, in this order:
//     arj_archive_begin   the main header (name, comment, times)
//     for each entry:
//         arj_entry_begin                 the header of the entry (name, sizes, time, attributes)
//         std::span<const unsigned char>  the data of the entry, in portions (none for a directory)
//         arj_entry_end                   the entry is complete; its CRC-32 is checked
//     arj_archive_end     the end-of-archive header
// The references in the events are valid only during the call.
//
// Compression methods 0 (stored), 1-3 and 4 (fastest) are read. A self-extracting archive is read
// too: bytes before the main header are skipped. Not read (an error is reported): encrypted entries
// (garbled, GOST40), entries split between volumes.
//
// Writing: int8 | arj(header) takes, for each entry, arj_entry_begin (the fields set by the caller:
// name, comment, method 0-4, file_type, modified, host_os, flags, file_mode, host_data, accessed,
// created), then its data (bytes or spans of bytes; none for a directory), then arj_entry_end (or the
// next arj_entry_begin, or finish(), which also writes the end of the archive). The sizes, the CRC,
// the filespec position are computed. Each entry's header is written before its data and filled in
// afterwards with output_patch, so the output goes to a seekable sink or through `linearized`:
//
//     std::ofstream f("out.arj", std::ios::binary);
//     auto it = quark_push_iterator(int8 | arj(header), ostream_sink{ f });
//     arj_entry e;
//     e.name = "dir/file.txt"; e.method = 1; e.modified = { dos_time, false };
//     it << arj_entry_begin{ e } << file_bytes << arj_entry_end{ e };
//     it.finish();
//
// The times are stored as given: give UNIX times with host_os = arj_host_os::unix_os, DOS times
// otherwise. An empty file is stored with method 0; otherwise the entry is written with the method
// asked for, whatever the result: choosing method 0 for data that does not compress is the caller's
// decision (int8 | arj_codec(method) tells the compressed size).
//
// Data compressed by the caller is written as is when the entry begins with
// arj_compressed_entry_begin: its entry gives the method, original_size and crc (of the original
// data), the data that follow are the compressed stream (int8 | arj_codec(method)), and only their
// size is counted. So a caller that compressed a file to see whether it shrinks does not compress it
// twice: it writes the compressed stream this way, or the original with method 0. The archiver does
// not check the stream against the size and the CRC (an archive reader does).
//
// arj_codec(method, original_size) | int8 decodes one raw compressed stream of an entry (the data
// after the entry's headers), push and pull. The stream has no end marker: the original size is
// required, and the input after it is ignored. int8 | arj_codec(method) encodes one.

#include <cstdint>
#include <optional>
#include <string>
#include <utility>

#include "../detail/quarks.hpp"

namespace dataforge {

enum class arj_host_os : uint8_t
{
    msdos = 0, primos = 1, unix_os = 2, // not `unix`: a predefined macro of GCC in the GNU modes
    amiga = 3, macos = 4, os2 = 5, apple_gs = 6, atari_st = 7,
    next = 8, vax_vms = 9, win95 = 10, win32 = 11
};

enum class arj_file_type : uint8_t
{
    binary = 0, text = 1, comment_header = 2, directory = 3, volume_label = 4, chapter_label = 5
};

namespace arj_flags {
    inline constexpr uint8_t garbled = 0x01;  // encrypted with a password
    inline constexpr uint8_t ansipage = 0x02; // main header: ANSI code page; entry: old secured
    inline constexpr uint8_t volume = 0x04;   // continues in the next volume
    inline constexpr uint8_t extfile = 0x08;  // entry: continues from the previous volume; main: ARJ-PROTECT
    inline constexpr uint8_t pathsym = 0x10;  // the path separators were translated to '/'
    inline constexpr uint8_t backup = 0x20;
    inline constexpr uint8_t secured = 0x40;
    inline constexpr uint8_t altname = 0x80;  // main header: dual name
}

// A time of an ARJ header. MS-DOS packed local time (bits 25-31 year - 1980, 21-24 month, 16-20 day,
// 11-15 hours, 5-10 minutes, 0-4 seconds / 2), except for archives made on UNIX, which store the
// seconds since 1970-01-01 UTC.
struct arj_time
{
    uint32_t value = 0;
    bool is_unix = false;

    struct fields { int year, month, day, hour, minute, second; };

    // The calendar fields: local time for a DOS time, UTC for a UNIX time.
    fields calendar() const noexcept
    {
        if (!is_unix) {
            return { static_cast<int>(value >> 25) + 1980, static_cast<int>((value >> 21) & 0x0F),
                static_cast<int>((value >> 16) & 0x1F), static_cast<int>((value >> 11) & 0x1F),
                static_cast<int>((value >> 5) & 0x3F), static_cast<int>(value & 0x1F) * 2 };
        }
        // days to civil date (H. Hinnant's algorithm)
        int64_t days = value / 86400;
        int64_t secs = value % 86400;
        days += 719468;
        int64_t era = days / 146097;
        int64_t doe = days - era * 146097;
        int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        int64_t mp = (5 * doy + 2) / 153;
        int64_t d = doy - (153 * mp + 2) / 5 + 1;
        int64_t m = mp < 10 ? mp + 3 : mp - 9;
        int64_t y = yoe + era * 400 + (m <= 2 ? 1 : 0);
        return { static_cast<int>(y), static_cast<int>(m), static_cast<int>(d),
            static_cast<int>(secs / 3600), static_cast<int>(secs / 60 % 60), static_cast<int>(secs % 60) };
    }
};

// The fields common to the main header and the entry headers.
struct arj_header_base
{
    uint8_t archiver_version = 0;   // the version of ARJ that made it
    uint8_t min_version = 0;        // needed to extract
    arj_host_os host_os = arj_host_os::msdos;
    uint8_t flags = 0;              // arj_flags
    std::string name;               // as stored: the code page of the host
    std::string comment;
};

struct arj_archive_header : arj_header_base
{
    uint8_t security_version = 0;
    arj_time created;
    arj_time modified;
    uint32_t archive_size = 0;      // of a secured archive
    uint32_t security_envelope_position = 0;
    uint16_t security_envelope_size = 0;
};

struct arj_entry : arj_header_base
{
    uint8_t method = 0;             // 0 stored, 1-3 compressed, 4 fastest
    arj_file_type file_type = arj_file_type::binary;
    arj_time modified;
    uint32_t compressed_size = 0;
    uint32_t original_size = 0;
    uint32_t crc = 0;               // CRC-32 of the original data
    uint16_t filespec_position = 0; // where the file name starts in `name` (after the path)
    uint16_t file_mode = 0;         // MS-DOS attributes, or the UNIX mode for a UNIX host
    uint16_t host_data = 0;
    // in the extended part of the header (ARJ 2.62 and later)
    std::optional<uint32_t> ext_file_position; // of the part of a split entry
    std::optional<arj_time> accessed;
    std::optional<arj_time> created;
};

struct arj_archive_begin { arj_archive_header const& header; };
struct arj_entry_begin { arj_entry const& entry; };
struct arj_compressed_entry_begin { arj_entry const& entry; }; // writing only: see above
struct arj_entry_end { arj_entry const& entry; };
struct arj_archive_end {};

template <typename ErrorHandlerT>
struct arj_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_quark_t = cvt_qrk<ErrorHandlerT>;

    arj_archive_header header; // written by the archiver; not used when reading

    explicit arj_qrk(arj_archive_header h = {}, ErrorHandlerT const& eh = ErrorHandlerT{})
        : cvt_quark_t{ eh }, header{ std::move(h) }
    {}
};

// reading: arj() | int8; writing: int8 | arj(header)
inline arj_qrk<throw_error_handler> arj(arj_archive_header header = {})
{
    return arj_qrk<throw_error_handler>{ std::move(header) };
}

template <typename ErrorHandlerT>
struct arj_codec_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_quark_t = cvt_qrk<ErrorHandlerT>;

    unsigned method;
    uint64_t original_size;

    explicit arj_codec_qrk(unsigned m, uint64_t osz, ErrorHandlerT const& eh = ErrorHandlerT{})
        : cvt_quark_t{ eh }, method{ m }, original_size{ osz }
    {}
};

// decoding: arj_codec(method, original_size) | int8; encoding: int8 | arj_codec(method)
inline arj_codec_qrk<throw_error_handler> arj_codec(unsigned method, uint64_t original_size = 0)
{
    return arj_codec_qrk<throw_error_handler>{ method, original_size };
}

}

#include "../detail/compression/arj_extractor.hpp"
#include "../detail/compression/arj_archiver.hpp"
