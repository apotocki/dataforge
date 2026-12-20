/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// RAR archives (the RAR 5.0 format, and the RAR 1.5-4.x one), read in push pipelines.
//
//     auto it = quark_push_iterator(rar() | int8, sink);
//     it << archive_bytes;   // in any portions; the volumes of a multi-volume archive one after another
//     it.finish();
//
// The sink is a callable that gets, in this order:
//     rar_archive_begin   the main archive header
//     for each file, and each service header (the archive comment CMT, NTFS streams STM, NTFS ACL, ...):
//         rar_entry_begin / rar_service_begin   the header (name, sizes, times, attributes, ...)
//         std::span<const unsigned char>        the data, in portions (none for a directory)
//         rar_entry_end / rar_service_end       complete; its CRC32 and BLAKE2sp are checked
//     rar_volume_begin    before the entries of each volume after the first
//     rar_archive_end     the end of the archive (of its last volume)
// The references in the events are valid only during the call. The quick open data (QO) and the recovery
// record (RR) are not reported. An entry (a file or a service header) split between volumes is reported
// once: its data continue after rar_volume_begin.
//
// Read: the compression methods 0 (stored) to 5 of the RAR 5 algorithm (RAR 5.0 and later, version 0) and
// of its version 1 (RAR 7.0 and later, dictionaries over 4 GiB up to 64 GiB, not only powers of 2), with
// its filters (delta, x86 E8 / E8E9, ARM), solid archives, multi-volume archives, self-extracting
// archives (the bytes before the signature are skipped), encrypted entries and encrypted headers (rar -p,
// rar -hp: AES-256, the key derived from the password by PBKDF2-HMAC-SHA256):
//
//     auto it = quark_push_iterator(rar("password") | int8, sink);
//
// The password is the UTF-8 string RAR was given; it is copied when the converter (the iterator) is made.
// A wrong password is reported ("rar: wrong password") when the header has a password check value, as RAR
// writes by default; otherwise as a CRC error. An encrypted entry without a password is an error. With
// encrypted headers RAR pads the archive comment to a whole number of AES blocks and counts the padding
// in its size and CRC: the data of that CMT are given as stored, the text ends at the first zero byte.
//
// RAR 1.5-4.x archives (rar_archive_header::format 4): the compression methods 0 to 5 of the RAR 2.9
// algorithm (RAR 2.9-4.x, unpack versions 29 and 36): LZ with the standard filters of its virtual machine
// (delta, x86 E8 / E8E9, RGB, audio; they are recognized by their code and run natively) and PPMd variant H,
// solid and multi-volume archives, the NEWSUB service headers (CMT, STM, ...), Unix symlinks, encryption
// (rar -p, rar -hp: AES-128, the key derived from the password by RAR's iterated SHA-1). Times are local
// (rar_time::format::local_nanoseconds). The format has no password check: a wrong password shows as a CRC
// error or bad data. Not read (an error is reported): the compression of RAR 1.5 and 2.0 (unpack versions
// 15, 20, 26), the encryption of RAR 2.0 and older, the Itanium filter and other custom VM code, the old
// comment and authenticity blocks of RAR 2.x (they are skipped).
//
// max_dictionary bounds the dictionary of a compressed entry: an entry that declares a larger one is
// refused. The window allocated is the dictionary rounded up to a power of 2 (a dictionary of 4352 MiB
// takes 8 GiB). The default is the largest dictionary of the version 0 algorithm, 4 GiB, as RAR itself
// refuses larger ones unless allowed (-mdx): give a higher bound for the archives of RAR 7 with larger
// dictionaries, a lower one to read archives from untrusted sources.
//
// Written independently from the RAR 5.0 archive format description of RARLAB (the container) and
// libarchive's RAR 5 reader by Grzegorz Antoniak (BSD-2-Clause; the decompression algorithm and its
// filters); the RAR 1.5-4.x container, the RAR 2.9 algorithm and its encryption from libarchive's RAR reader
// (BSD-2-Clause) and the archives themselves, PPMd variant H from the public domain Ppmd7.c of Igor Pavlov;
// not derived from UnRAR.

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "../detail/quarks.hpp"

namespace dataforge {

enum class rar_host_os : uint8_t
{
    windows = 0, unix_os = 1 // not `unix`: a predefined macro of GCC in the GNU modes
};

enum class rar_redirection : uint8_t
{
    none = 0, unix_symlink = 1, windows_symlink = 2, windows_junction = 3, hard_link = 4, file_copy = 5
};

// A time of a RAR header, as stored.
struct rar_time
{
    enum class format : uint8_t
    {
        windows_filetime,   // 100 ns intervals since 1601-01-01 UTC
        unix_seconds,       // seconds since 1970-01-01 UTC
        unix_nanoseconds,   // nanoseconds since 1970-01-01 UTC
        local_nanoseconds   // RAR 1.5-4.x: nanoseconds since 1970-01-01 of the local time of the archiving
                            // system, its zone unknown (a DOS time and the fraction of the extended times)
    };

    format fmt = format::unix_seconds;
    uint64_t value = 0;

    // nanoseconds since 1970-01-01 UTC (negative before); a local time as if it were UTC
    int64_t unix_ns() const noexcept
    {
        switch (fmt) {
        case format::windows_filetime: return (static_cast<int64_t>(value) - 116444736000000000LL) * 100;
        case format::unix_seconds: return static_cast<int64_t>(value) * 1000000000LL;
        default: return static_cast<int64_t>(value);
        }
    }
};

namespace rar_archive_flags {
    inline constexpr uint64_t volume = 0x0001;          // a part of a multi-volume set
    inline constexpr uint64_t volume_number = 0x0002;   // the volume number is present (all volumes but the first)
    inline constexpr uint64_t solid = 0x0004;
    inline constexpr uint64_t recovery_record = 0x0008;
    inline constexpr uint64_t locked = 0x0010;
}

// The main archive header (of each volume).
struct rar_archive_header
{
    unsigned format = 5;                        // 5: the RAR 5.0 format; 4: the RAR 1.5-4.x format
    uint64_t flags = 0;                         // rar_archive_flags
    bool encrypted_headers = false;             // rar -hp: the headers after the signature are encrypted
    uint64_t volume_number = 0;                 // 0 for the first volume (RAR 4: counted, and checked at the end
                                                // of the volume when it has its number)
    std::optional<std::string> original_name;   // the metadata record: the original archive name (UTF-8)
    std::optional<rar_time> original_time;      // and its creation time
};

// The file encryption record: AES-256-CBC with the key derived from the password, the salt and 2^kdf_log2
// iterations of PBKDF2-HMAC-SHA256. RAR 1.5-4.x (version 3): AES-128-CBC, the key and the IV derived from the
// password and an 8-byte salt (the first 8 bytes of salt) by the SHA-1 KDF of RAR 3 (2^18 rounds); no check.
struct rar_encryption
{
    unsigned version = 0;                       // 0: AES-256 (RAR 5); 3: AES-128 (RAR 2.9-4.x)
    bool tweaked_checksums = false;             // the CRC32 and BLAKE2sp stored depend on the key
    unsigned kdf_log2 = 0;
    std::array<unsigned char, 16> salt{};
    std::array<unsigned char, 16> iv{};
    std::optional<std::array<unsigned char, 12>> check;    // the password check value
};

struct rar_unix_owner
{
    std::optional<std::string> user;    // in the native encoding of the host
    std::optional<std::string> group;
    std::optional<uint64_t> uid;
    std::optional<uint64_t> gid;
};

// A file header or a service header.
struct rar_entry
{
    std::string name;                           // UTF-8, '/' between the path parts; of a service: CMT, STM, ACL, ...
    rar_host_os host_os = rar_host_os::windows;
    uint64_t attributes = 0;                    // of the host: Windows attributes or the UNIX mode
    bool directory = false;
    std::optional<uint64_t> unpacked_size;      // none when the header says it is unknown
    uint64_t packed_size = 0;                   // the data area of the header (of the first part of a split entry)
    std::optional<rar_time> modified, created, accessed;
    std::optional<uint32_t> crc32;              // of the unpacked data
    std::optional<std::array<unsigned char, 32>> blake2sp; // of the unpacked data
    unsigned method = 0;                        // 0 stored, 1 (fastest) to 5 (best)
    unsigned algorithm_version = 0;             // 0: RAR 5.0, 1: RAR 7.0 (RAR 5 format)
    unsigned unpack_version = 0;                // RAR 1.5-4.x: the version to extract (29: RAR 2.9-4.x, 20: 2.0, ...)
    bool solid = false;                         // continues the dictionary of the preceding file
    uint64_t dictionary_size = 0;               // needed to extract
    bool encrypted = false;
    std::optional<rar_encryption> encryption;   // of an encrypted entry
    bool split_before = false;                  // the data continue from the previous volume
    bool split_after = false;                   // the data continue in the next volume
    std::optional<uint64_t> version;            // the file version (rar -ver)
    rar_redirection redirection = rar_redirection::none;
    bool redirection_to_directory = false;
    std::string redirection_target;             // UTF-8
    std::optional<rar_unix_owner> unix_owner;
    std::vector<unsigned char> service_data;    // the service data record of a service header
};

struct rar_archive_begin { rar_archive_header const& header; };
struct rar_volume_begin { rar_archive_header const& header; };
struct rar_entry_begin { rar_entry const& entry; };
struct rar_entry_end { rar_entry const& entry; };
struct rar_service_begin { rar_entry const& entry; };
struct rar_service_end { rar_entry const& entry; };
struct rar_archive_end {};

template <typename ErrorHandlerT>
struct rar_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_quark_t = cvt_qrk<ErrorHandlerT>;

    uint64_t max_dictionary;
    std::string_view password;  // UTF-8; read when the converter is made

    explicit rar_qrk(uint64_t maxdict, std::string_view pw = {}, ErrorHandlerT const& eh = ErrorHandlerT{})
        : cvt_quark_t{ eh }, max_dictionary{ maxdict }, password{ pw }
    {}
};

inline rar_qrk<throw_error_handler> rar(uint64_t max_dictionary = uint64_t{ 1 } << 32)
{
    return rar_qrk<throw_error_handler>{ max_dictionary };
}

inline rar_qrk<throw_error_handler> rar(std::string_view password, uint64_t max_dictionary = uint64_t{ 1 } << 32)
{
    return rar_qrk<throw_error_handler>{ max_dictionary, password };
}

}

#include "../detail/compression/rar_extractor.hpp"
