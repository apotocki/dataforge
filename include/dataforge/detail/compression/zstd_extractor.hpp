/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include "zstd.hpp"

namespace dataforge {

template <typename ErrorHandlerT>
class zstd_extractor : public generic_pusher<ErrorHandlerT>
{
    using base_t = generic_pusher<ErrorHandlerT>;
    using base_t::on_error;

    zstd_detail::state* state_;

public:
    template <IntegralBasedQuark<8> DestT>
    zstd_extractor(zstd_qrk<ErrorHandlerT> const& qrk, DestT const&)
        : base_t{ qrk }
    {
        state_ = zstd_detail::state::create(qrk, false, [this](const char* errstr, size_t r) { on_error(errstr, r, *this); });
    }

    zstd_extractor(zstd_extractor const&) = delete;
    zstd_extractor(zstd_extractor&& rhs)
        : base_t{ std::move(static_cast<base_t&>(rhs)) }
        , state_{ rhs.state_ }
    {
        rhs.state_ = nullptr;
    }

    zstd_extractor& operator=(zstd_extractor const&) = delete;
    zstd_extractor& operator=(zstd_extractor&& rhs)
    {
        base_t::operator= (std::move(static_cast<base_t&>(rhs)));
        if (state_) state_->destroy();
        state_ = rhs.state_;
        rhs.state_ = nullptr;
        return *this;
    }

    ~zstd_extractor()
    {
        if (state_) state_->destroy();
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT cons)
    {
        auto isp = span_cast<const unsigned char>(ivals);
        ZSTD_inBuffer in{ isp.data(), isp.size(), 0 };
        for (;;) {
            size_t r = state_->extract(in);
            if (ZSTD_isError(r)) {
                on_error(zstd_detail::state::error_message(r, false), r, *this);
                return;
            }
            // a full buffer may leave output inside libzstd: call again even without input
            if (state_->full()) {
                cons(state_->detach_out_span());
            } else if (in.pos == in.size) {
                break;
            }
        }
        if (state_->avail_out) cons(state_->detach_out_span());
    }

    template <std::integral LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT && cons)
    {
        uint_least8_t val[1] = { static_cast<uint_least8_t>(ival) };
        push(std::span{ val }, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    inline void finish(ConsumerT)
    {
        bool truncated = state_->started_;
        reset();
        if (truncated) {
            on_error("zstd extraction failed, the input ends inside a frame", *this);
        }
    }

    inline void reset() noexcept
    {
        state_->reset();
    }

    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename ProviderT>
    std::span<const unsigned char> pull(std::span<const unsigned char>& input, ProviderT p)
    {
        for (;;) {
            if (state_->finished_) return {};
            if (input.empty() && !state_->ending_) {
                input = span_cast<const unsigned char>(p());
                if (input.empty()) state_->ending_ = true;
            }

            ZSTD_inBuffer in{ input.data(), input.size(), 0 };
            size_t r = state_->extract(in);
            input = input.subspan(in.pos);
            if (ZSTD_isError(r)) {
                state_->finished_ = true;
                on_error(zstd_detail::state::error_message(r, false), r, *this);
                return state_->detach_out_span();
            }
            if (state_->full()) return state_->detach_out_span();
            if (state_->ending_) {
                // all of the output is out of libzstd (the buffer is not full)
                state_->finished_ = true;
                if (state_->started_) {
                    on_error("zstd extraction failed, the input ends inside a frame", *this);
                }
                return state_->detach_out_span();
            }
        }
    }
};

template <typename FromEHT, IntegralBasedQuark<8> ToQuarkT>
struct cvt_resolver<zstd_qrk<FromEHT>, ToQuarkT>
{
    using type = zstd_extractor<FromEHT>;
};

}
