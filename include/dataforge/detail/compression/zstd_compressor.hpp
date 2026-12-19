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
class zstd_compressor : public generic_pusher<ErrorHandlerT>
{
    using base_t = generic_pusher<ErrorHandlerT>;
    using base_t::on_error;

    zstd_detail::state* state_;

public:
    template <IntegralBasedQuark<8> SrcT>
    zstd_compressor(SrcT const&, zstd_qrk<ErrorHandlerT> const& qrk)
        : base_t{ qrk }
    {
        state_ = zstd_detail::state::create(qrk, true, [this](const char* errstr, size_t r) { on_error(errstr, r, *this); });
    }

    zstd_compressor(zstd_compressor const&) = delete;
    zstd_compressor(zstd_compressor&& rhs)
        : base_t{ std::move(static_cast<base_t&>(rhs)) }
        , state_{ rhs.state_ }
    {
        rhs.state_ = nullptr;
    }

    zstd_compressor& operator=(zstd_compressor const&) = delete;
    zstd_compressor& operator=(zstd_compressor&& rhs)
    {
        base_t::operator= (std::move(static_cast<base_t&>(rhs)));
        if (state_) state_->destroy();
        state_ = rhs.state_;
        rhs.state_ = nullptr;
        return *this;
    }

    ~zstd_compressor()
    {
        if (state_) state_->destroy();
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT cons)
    {
        auto isp = span_cast<const unsigned char>(ivals);
        ZSTD_inBuffer in{ isp.data(), isp.size(), 0 };
        while (in.pos < in.size) {
            size_t r = state_->compress(in, ZSTD_e_continue);
            if (ZSTD_isError(r)) {
                on_error(zstd_detail::state::error_message(r, true), r, *this);
                return;
            }
            if (state_->full()) cons(state_->detach_out_span());
        }
    }

    template <std::integral LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT && cons)
    {
        char val[1] = { static_cast<char>(ival) };
        push(std::span{ val }, std::forward<ConsumerT>(cons));
    }

    // ends the frame; the next data begin a new one
    template <typename ConsumerT>
    inline void finish(ConsumerT cons)
    {
        ZSTD_inBuffer in{ nullptr, 0, 0 };
        for (;;) {
            size_t r = state_->compress(in, ZSTD_e_end);
            if (ZSTD_isError(r)) {
                on_error(zstd_detail::state::error_message(r, true), r, *this);
                break;
            }
            if (!r) break;
            if (state_->avail_out) cons(state_->detach_out_span());
        }
        if (state_->avail_out) cons(state_->detach_out_span());
        reset();
    }

    inline void reset()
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
            if (state_->ending_) {
                ZSTD_inBuffer in{ nullptr, 0, 0 };
                size_t r = state_->compress(in, ZSTD_e_end);
                if (ZSTD_isError(r)) {
                    on_error(zstd_detail::state::error_message(r, true), r, *this);
                    r = 0;
                }
                if (!r) state_->finished_ = true;
                return state_->detach_out_span(); // empty only when all is given
            }

            ZSTD_inBuffer in{ input.data(), input.size(), 0 };
            size_t r = state_->compress(in, ZSTD_e_continue);
            input = input.subspan(in.pos);
            if (ZSTD_isError(r)) {
                on_error(zstd_detail::state::error_message(r, true), r, *this);
                state_->finished_ = true;
                return state_->detach_out_span();
            }
            if (state_->full()) return state_->detach_out_span();
        }
    }
};

template <IntegralBasedQuark<8> FromQuarkT, typename ToEHT>
struct cvt_resolver<FromQuarkT, zstd_qrk<ToEHT>>
{
    using type = zstd_compressor<ToEHT>;
};

}
