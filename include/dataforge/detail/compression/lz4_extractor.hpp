/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include "lz4.hpp"

namespace dataforge {

// Any number of frames, one after another, skippable ones among them: their contents follow one another. An input that
// stops inside a frame is an error (on finish, pull: at the end of the input).
template <typename ErrorHandlerT>
class lz4_extractor : public generic_pusher<ErrorHandlerT>
{
    using base_t = generic_pusher<ErrorHandlerT>;
    using base_t::on_error;

    lz4_detail::state* state_;
    
public:
    template <IntegralBasedQuark<8> DestT>
    lz4_extractor(lz4_qrk<ErrorHandlerT> const& qrk, DestT const&)
        : base_t{ qrk }
    {
        state_ = lz4_detail::state::create(qrk, false);

        size_t ret = LZ4F_createDecompressionContext(&state_->ectx_, LZ4F_VERSION);

        if (LZ4F_isError(ret)) {
            on_error("lz4 extractor initialization error", ret, *this);
        }
    }

    lz4_extractor(lz4_extractor const&) = delete;
    lz4_extractor(lz4_extractor&& rhs)
        : base_t{ std::move(static_cast<base_t&>(rhs)) }
        , state_{ rhs.state_ }
    {
        rhs.state_ = nullptr;
    }

    lz4_extractor& operator=(lz4_extractor const&) = delete;
    lz4_extractor& operator=(lz4_extractor&& rhs)
    {
        base_t::operator= (std::move(static_cast<base_t&>(rhs)));
        if (state_) state_->destroy_extractor();
        state_ = rhs.state_;
        rhs.state_ = nullptr;
        return *this;
    }

    ~lz4_extractor()
    {
        if (state_) state_->destroy_extractor();
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT cons)
    {
        auto indata = span_cast<const unsigned char>(ivals);
        while (!indata.empty()) {
            size_t ret = state_->extract(indata);
            if (LZ4F_isError(ret)) {
                on_error("lz4 extraction failed", ret, *this);
                return;
            }
            if (state_->avail_out) cons(state_->detach_out_span());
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
        // what liblz4 still holds of a block larger than the buffer; nothing is left when the frame is complete
        while (state_->in_frame_) {
            std::span<const unsigned char> none;
            size_t ret = state_->extract(none);
            if (LZ4F_isError(ret) || !state_->avail_out) {
                state_->avail_out = 0;
                state_->in_frame_ = 1;
                break;
            }
            cons(state_->detach_out_span());
        }
        bool truncated = state_->in_frame_;
        reset();
        if (truncated) {
            on_error("lz4 extraction failed, the input ends inside a frame", *this);
        }
    }

    inline void reset() noexcept
    {
        state_->reset([this](const char* errstr, size_t r) { on_error(errstr, r, *this); });
    }

    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename ProviderT>
    std::span<const unsigned char> pull(std::span<const unsigned char>& input, ProviderT p)
    {
        for (;;) {
            if (state_->processing_finished_) return {};
            if (input.empty() && !state_->eof_) {
                input = span_cast<const unsigned char>(p());
                state_->eof_ = input.empty();
            }
            if (input.empty() && !state_->in_frame_) {
                state_->processing_finished_ = 1;
                return {};
            }

            size_t ret = state_->extract(input);
            if (LZ4F_isError(ret)) {
                state_->processing_finished_ = 1;
                on_error("lz4 extraction failed", ret, *this);
                return state_->detach_out_span();
            }
            if (state_->avail_out) return state_->detach_out_span();
            if (state_->eof_) {
                state_->processing_finished_ = 1;
                on_error("lz4 extraction failed, the input ends inside a frame", *this);
                return {};
            }
        }
    }
};

template <typename FromEHT, IntegralBasedQuark<8> ToQuarkT>
struct cvt_resolver<lz4_qrk<FromEHT>, ToQuarkT>
{
    using type = lz4_extractor<FromEHT>;
};

}
