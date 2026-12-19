/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <new>
#include <span>
#include <cstddef>

#include <zstd.h>
#include <zstd_errors.h>

namespace dataforge::zstd_detail {

// The context of libzstd and the output buffer, in one allocation (the buffer follows the struct): a converter
// holds one pointer and moves cheaply.
struct state
{
    union {
        ZSTD_CCtx* cctx_;
        ZSTD_DCtx* dctx_;
    };

    size_t buffer_size;
    size_t avail_out{ 0 };
    size_t last_hint{ 0 };     // the last result of ZSTD_compressStream2 (ZSTD_e_end) / ZSTD_decompressStream
    bool compressing_;
    bool started_{ false };    // extraction: some input came since the last frame end (or the reset)
    bool ending_{ false };     // pull: the provider has no more input
    bool finished_{ false };   // pull: all of the output is given

    unsigned char* out() noexcept { return reinterpret_cast<unsigned char*>(this) + sizeof(state); }
    bool full() const noexcept { return avail_out == buffer_size; }

    ZSTD_outBuffer out_buffer() noexcept { return ZSTD_outBuffer{ out(), buffer_size, avail_out }; }

    std::span<const unsigned char> detach_out_span() noexcept
    {
        size_t sz = avail_out;
        avail_out = 0;
        return std::span{ out(), sz };
    }

    // ZSTD_compressStream2 with the output buffer; the result is libzstd's (an error code or the bytes still to flush)
    size_t compress(ZSTD_inBuffer& in, ZSTD_EndDirective mode) noexcept
    {
        if (!cctx_) return no_context_error();
        ZSTD_outBuffer ob = out_buffer();
        size_t r = ZSTD_compressStream2(cctx_, &ob, &in, mode);
        avail_out = ob.pos;
        return r;
    }

    // ZSTD_decompressStream with the output buffer; the result is libzstd's (an error code, 0 at a frame end, or a hint)
    size_t extract(ZSTD_inBuffer& in) noexcept
    {
        if (!dctx_) return no_context_error();
        if (in.pos < in.size) started_ = true;
        ZSTD_outBuffer ob = out_buffer();
        size_t r = ZSTD_decompressStream(dctx_, &ob, &in);
        avail_out = ob.pos;
        if (!ZSTD_isError(r)) {
            last_hint = r;
            if (!r) started_ = false;
        }
        return r;
    }

    // a new session; the parameters and the dictionary stay
    void reset() noexcept
    {
        avail_out = 0;
        last_hint = 0;
        started_ = ending_ = finished_ = false;
        if (compressing_) {
            if (cctx_) ZSTD_CCtx_reset(cctx_, ZSTD_reset_session_only);
        } else {
            if (dctx_) ZSTD_DCtx_reset(dctx_, ZSTD_reset_session_only);
        }
    }

    // the message for an error result of libzstd
    static const char* error_message(size_t r, bool compressing) noexcept
    {
        switch (ZSTD_getErrorCode(r)) {
        case ZSTD_error_memory_allocation: return "zstd memory allocation failed";
        case ZSTD_error_prefix_unknown: return "zstd extraction failed, the input is not in the zstd format";
        case ZSTD_error_frameParameter_windowTooLarge: return "zstd extraction failed, the frame needs a larger window than allowed";
        case ZSTD_error_checksum_wrong: return "zstd extraction failed, checksum mismatch";
        case ZSTD_error_dictionary_wrong: return "zstd extraction failed, wrong dictionary";
        case ZSTD_error_parameter_unsupported:
        case ZSTD_error_parameter_outOfBound: return "zstd parameter is not supported or out of bounds";
        default: return compressing ? "zstd compression failed" : "zstd extraction failed";
        }
    }

private:
    // the result of a call without a context (its creation failed and the error handler returned)
    static size_t no_context_error() noexcept
    {
        return static_cast<size_t>(-static_cast<std::ptrdiff_t>(ZSTD_error_init_missing));
    }

    state(size_t bsz, bool compressing) noexcept
        : buffer_size{ bsz }, compressing_{ compressing }
    {
        if (compressing) cctx_ = nullptr; else dctx_ = nullptr;
    }

    ~state() = default;

    // sets a parameter; an error is reported through errh
    template <typename ErrorH>
    void set(size_t r, ErrorH const& errh)
    {
        if (ZSTD_isError(r)) errh(error_message(r, compressing_), r);
    }

public:
    // Builds the state and the context with the parameters of the quark; errors go to errh(message, code). The state
    // is returned even when errh returns: destroy() it.
    template <typename QrkT, typename ErrorH>
    static state* create(QrkT const& qrk, bool compressing, ErrorH const& errh)
    {
        size_t bsz = qrk.buffer_size;
        if (!bsz) bsz = compressing ? ZSTD_CStreamOutSize() : ZSTD_DStreamOutSize();

        char* place = new char[sizeof(state) + bsz];
        state* s = new(place) state(bsz, compressing);
        try {
            s->init(qrk, errh);
        } catch (...) {
            s->destroy();
            throw;
        }
        return s;
    }

private:
    template <typename QrkT, typename ErrorH>
    void init(QrkT const& qrk, ErrorH const& errh)
    {
        state* const s = this;
        if (compressing_) {
            s->cctx_ = ZSTD_createCCtx();
            if (!s->cctx_) {
                errh("zstd compressor initialization error", size_t{ 0 });
                return;
            }
            s->set(ZSTD_CCtx_setParameter(s->cctx_, ZSTD_c_compressionLevel, qrk.compression_level), errh);
            s->set(ZSTD_CCtx_setParameter(s->cctx_, ZSTD_c_checksumFlag, qrk.checksum ? 1 : 0), errh);
            if (qrk.long_distance_matching) {
                s->set(ZSTD_CCtx_setParameter(s->cctx_, ZSTD_c_enableLongDistanceMatching, 1), errh);
            }
            if (qrk.window_log) {
                s->set(ZSTD_CCtx_setParameter(s->cctx_, ZSTD_c_windowLog, qrk.window_log), errh);
            }
            if (!qrk.dictionary.empty()) {
                s->set(ZSTD_CCtx_loadDictionary(s->cctx_, qrk.dictionary.data(), qrk.dictionary.size()), errh);
            }
        } else {
            s->dctx_ = ZSTD_createDCtx();
            if (!s->dctx_) {
                errh("zstd extractor initialization error", size_t{ 0 });
                return;
            }
            if (qrk.window_log) {
                s->set(ZSTD_DCtx_setParameter(s->dctx_, ZSTD_d_windowLogMax, qrk.window_log), errh);
            }
            if (!qrk.dictionary.empty()) {
                s->set(ZSTD_DCtx_loadDictionary(s->dctx_, qrk.dictionary.data(), qrk.dictionary.size()), errh);
            }
        }
    }

public:
    void destroy() noexcept
    {
        if (compressing_) {
            if (cctx_) ZSTD_freeCCtx(cctx_);
        } else {
            if (dctx_) ZSTD_freeDCtx(dctx_);
        }
        this->~state();
        delete[] reinterpret_cast<char*>(this);
    }
};

}
