/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The progress of the long public-key operations (the DSA domain parameters, the RSA keys, the keys and the
// signatures of SLH-DSA, the composite keys with RSA): an optional callback
//
//     bool progress(uint64_t done, uint64_t total);   // total == 0: unknown
//
// called on the calling thread, never concurrently, often enough to update a progress bar (in the
// operation's own units: a prime candidate or a Miller-Rabin round, the hash calls of the SLH-DSA leaves).
// Returning false cancels the operation: it throws operation_cancelled. The callback may also throw an
// exception of its own, which propagates unchanged. Either way the byte buffers of secrets the operation
// holds are wiped, as on normal completion. No callback: the behaviour and the results are the same as
// with one, and there is nothing to pay.

#include <algorithm>
#include <cstdint>
#include <exception>
#include <functional>
#include <vector>

namespace dataforge {

using progress_callback = std::function<bool(uint64_t done, uint64_t total)>;

// thrown when a progress callback returns false; not an error of the input (not an invalid_argument
// or a runtime_error)
class operation_cancelled : public std::exception
{
public:
    const char* what() const noexcept override { return "the operation was cancelled"; }
};

namespace progress_detail {

// done / total of one operation; with a known total the callback is called at most 1025 times (a step of total / 1024
// rounded up, and always at done == total)
class reporter
{
public:
    explicit reporter(progress_callback const& cb, uint64_t total = 0) noexcept
        : cb_{ cb ? &cb : nullptr }, total_{ total }, stride_{ total ? (total + 1023) / 1024 : 1 }, next_{ stride_ }
    {}

    reporter(reporter const&) = delete;
    reporter& operator=(reporter const&) = delete;

    bool active() const noexcept { return cb_ != nullptr; }

    void advance(uint64_t k = 1)
    {
        if (!cb_) return;
        done_ += k;
        if (done_ >= next_ || done_ == total_) {
            next_ = done_ + stride_;
            if (!(*cb_)(done_, total_)) throw operation_cancelled{};
        }
    }

private:
    progress_callback const* cb_;
    uint64_t done_ = 0, total_, stride_, next_;
};

// wipes a buffer of secrets when the scope is left, normally or by an exception
class wipe_guard
{
public:
    explicit wipe_guard(std::vector<unsigned char>& b) noexcept : b_{ b } {}
    wipe_guard(wipe_guard const&) = delete;
    wipe_guard& operator=(wipe_guard const&) = delete;
    ~wipe_guard()
    {
        volatile unsigned char* p = b_.data();
        for (size_t i = 0; i < b_.size(); ++i) p[i] = 0;
    }

private:
    std::vector<unsigned char>& b_;
};

}

}
