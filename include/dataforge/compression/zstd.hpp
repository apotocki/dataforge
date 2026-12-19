/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include "../detail/quarks.hpp"
#include "../detail/compression/zstd.hpp"

namespace dataforge {

/*
    Zstandard (RFC 8878) through libzstd's streaming API. One quark for both directions: `int8 | zstd() | int8`
    compresses on the left and decompresses on the right.

    compression_level: ZSTD_minCLevel() (negative: the fast levels) to ZSTD_maxCLevel() (22); 0 is the default (3).
    checksum: compression appends the XXH64 content checksum to each frame; decompression always checks one that is there.
    window_log: compression: the window (log2 of its size; 0: the one of the level; ZSTD_WINDOWLOG_MIN..ZSTD_WINDOWLOG_MAX).
        decompression: the largest window a frame may ask for (0: libzstd's default, 2^27 = 128 MiB); a frame that needs
        more is refused, which bounds the memory a hostile input can take. Give the same value on both sides when the
        compression uses a larger window (or long_distance_matching, which makes it 2^27).
    long_distance_matching: compression only: long distance matching, for large inputs with distant repetitions.
    dictionary: a dictionary (zstd --train, or raw content), used in both directions. It is copied when the converter
        (the iterator) is built: the buffer is needed only until then.
    buffer_size: the size of the output buffer; 0: ZSTD_CStreamOutSize() / ZSTD_DStreamOutSize() (about 128 KiB).

    Decompression takes any number of concatenated frames, skippable frames among them; an input that stops inside a
    frame is an error on finish. An empty input is an empty output.
*/
template <typename ErrorHandlerT>
struct zstd_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_quark_t = cvt_qrk<ErrorHandlerT>;

    std::span<const unsigned char> dictionary;
    size_t buffer_size;
    int compression_level;
    int window_log;
    bool checksum;
    bool long_distance_matching;

    explicit zstd_qrk(int level, bool cs, int wlog, bool ldm, std::span<const unsigned char> dict, size_t bsz, ErrorHandlerT const& eh = ErrorHandlerT{})
        : cvt_quark_t{ eh }
        , dictionary{ dict }
        , buffer_size{ bsz }
        , compression_level{ level }
        , window_log{ wlog }
        , checksum{ cs }
        , long_distance_matching{ ldm }
    {}
};

inline zstd_qrk<throw_error_handler> zstd(int compression_level = ZSTD_CLEVEL_DEFAULT, bool checksum = false, int window_log = 0, bool long_distance_matching = false, size_t buffer_size = 0)
{
    return zstd_qrk<throw_error_handler>(compression_level, checksum, window_log, long_distance_matching, {}, buffer_size);
}

inline zstd_qrk<throw_error_handler> zstd(std::span<const unsigned char> dictionary, int compression_level = ZSTD_CLEVEL_DEFAULT, bool checksum = false, int window_log = 0, bool long_distance_matching = false, size_t buffer_size = 0)
{
    return zstd_qrk<throw_error_handler>(compression_level, checksum, window_log, long_distance_matching, dictionary, buffer_size);
}

}

#include "../detail/compression/zstd_compressor.hpp"
#include "../detail/compression/zstd_extractor.hpp"
