/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include "bzip2.hpp"

namespace dataforge {

// Any number of streams, one after another, as pbzip2 writes a large file and `cat a.bz2 b.bz2` makes one: their contents
// follow one another. Bytes after the last stream that aren't a stream are an error, and so is an input that stops before
// the end of a stream (on finish, pull: at the end of the input).
template <typename ErrorHandlerT>
class bzip2_extractor : public generic_pusher<ErrorHandlerT>
{
    using base_t = generic_pusher<ErrorHandlerT>;
    using base_t::on_error;

    bzip2_detail::state* state_;
    
public:
    template <IntegralBasedQuark<8> DestT>
    bzip2_extractor(bzip2_qrk<ErrorHandlerT> const& it, DestT const&)
        : base_t{ it }
    {
        initialize(it);
    }

    template <typename QuarkT>
    void initialize(QuarkT const& t)
    {
        state_ = bzip2_detail::state::create(static_cast<unsigned int>(t.buffer_size));

        int ret = BZ2_bzDecompressInit(&state_->strm_, 0, 0);

        if (ret != BZ_OK) {
            on_error("bzip2 extractor initialization error", ret, *this);
        }
    }

    bzip2_extractor(bzip2_extractor const&) = delete;
    bzip2_extractor(bzip2_extractor&& rhs)
        : base_t{ std::move(static_cast<base_t&>(rhs)) }
        , state_{ rhs.state_ }
    {
        rhs.state_ = nullptr;
    }

    bzip2_extractor& operator=(bzip2_extractor const&) = delete;
    bzip2_extractor& operator=(bzip2_extractor&& rhs)
    {
        base_t::operator= (std::move(static_cast<base_t&>(rhs)));
        if (state_) state_->destroy_extractor();
        state_ = rhs.state_;
        rhs.state_ = nullptr;
        return *this;
    }

    ~bzip2_extractor()
    {
        if (state_) state_->destroy_extractor();
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT cons)
    {
        set_input(span_cast<const unsigned char>(ivals));
        while (state_->strm_.avail_in) {
            if (!decompress_some()) return;
            if (!state_->strm_.avail_out) {
                cons(state_->span());
                state_->reset_buffer();
            }
        }
    }

    template <std::integral LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT && cons)
    {
        uint_least8_t val[1] = { static_cast<uint_least8_t>(ival) };
        push(std::span{val}, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    inline void finish(ConsumerT cons)
    {
        if (!state_->started_) return; // an empty input is an empty output
        for (;;) {
            bool ok = state_->ended_ || flush();
            auto us = state_->used_span();
            if (!us.empty()) {
                cons(us);
                state_->reset_buffer();
            }
            if (state_->ended_ || !ok) break;
            if (us.empty()) {
                on_error("bzip2 unexpected end of input data", *this);
                break;
            }
        }
    }

    inline void reset() noexcept
    {
        state_->restart_extractor();
        state_->strm_.avail_in = 0;
        state_->reset_buffer();
        state_->started_ = state_->eof_ = false;
    }

    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename ProviderT>
    std::span<const unsigned char> pull(std::span<const unsigned char>& input, ProviderT p)
    {
        for (;;) {
            if (input.empty() && !state_->eof_) {
                input = span_cast<const unsigned char>(p());
                state_->eof_ = input.empty();
            }
            if (!input.empty()) {
                set_input(input);
                bool ok = decompress_some();
                input = input.last(state_->strm_.avail_in);
                if (ok && state_->strm_.avail_out) continue;
                return detach_used_span();
            }
            if (state_->ended_ || !state_->started_) return detach_used_span();

            // the input is over: what libbzip2 still holds
            bool ok = flush();
            auto us = detach_used_span();
            if (!us.empty() || !ok) return us;
            if (!state_->ended_) {
                on_error("bzip2 unexpected end of input data", *this);
                return {};
            }
        }
    }

private:
    void set_input(std::span<const unsigned char> in)
    {
        state_->strm_.avail_in = static_cast<unsigned int>(in.size());
        state_->strm_.next_in = const_cast<char*>(reinterpret_cast<char const*>(in.data()));
        if (!in.empty()) state_->started_ = true;
    }

    // one decompress() of the input, which isn't empty; false after an error
    bool decompress_some()
    {
        if (state_->ended_) {
            int ret = state_->restart_extractor(); // the next stream
            if (ret != BZ_OK) {
                on_error("bzip2 extractor initialization error", ret, *this);
                return false;
            }
        }
        return check(state_->decompress());
    }

    // without input: what libbzip2 still holds
    bool flush()
    {
        state_->strm_.avail_in = 0;
        return check(state_->decompress());
    }

    bool check(int ret)
    {
        if (ret == BZ_STREAM_END) {
            state_->ended_ = true;
        } else if (ret < 0) {
            on_error(ret == BZ_DATA_ERROR ? "bzip2 extractor data error" : "bzip2 extractor error", ret, *this);
            return false;
        }
        return true;
    }

    std::span<const unsigned char> detach_used_span()
    {
        auto us = state_->used_span();
        state_->reset_buffer();
        return us;
    }
};

template <typename FromEHT, IntegralBasedQuark<8> ToQuarkT>
struct cvt_resolver<bzip2_qrk<FromEHT>, ToQuarkT>
{
    using type = bzip2_extractor<FromEHT>;
};

}
