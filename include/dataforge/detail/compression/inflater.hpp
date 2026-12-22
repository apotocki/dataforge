/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include "deflate.hpp"

namespace dataforge {

// Bare deflate data are one stream: bytes after its end are an error. A gzip file is any number of members, one after
// another (RFC 1952, 2.2): their contents follow one another, and bytes after the last one that aren't a member are an
// error. An input that stops before the end is an error on finish (pull: at the end of the input).
template <typename ErrorHandlerT>
class inflater : public generic_pusher<ErrorHandlerT>
{
    using base_t = generic_pusher<ErrorHandlerT>;
    using base_t::on_error;

    deflate_detail::state * state_;

public:
    template <IntegralBasedQuark<8> SrcT>
    inflater(SrcT const&, inflate_qrk<ErrorHandlerT> const& it)
        : base_t{ it }
    {
        initialize(it);
    }

    template <IntegralBasedQuark<8> DestT>
    inflater(deflate_qrk<ErrorHandlerT> const& dt, DestT const&)
        : base_t{ dt }
    {
        initialize(dt);
    }

    template <typename QuarkT>
    void initialize(QuarkT const& t)
    {
        state_ = deflate_detail::state::create(static_cast<uInt>(t.buffer_size));
        state_->gzip_ = t.gzip;

        int ret = inflateInit2(&state_->strm_, t.gzip ? 16 + MAX_WBITS : -15);

        if (ret != Z_OK) {
            on_error("inflate initialization error", ret, *this);
        }
    }

    inflater(inflater const&) = delete;
    inflater(inflater&& rhs)
        : base_t{std::move(static_cast<base_t&>(rhs))}
        , state_{ rhs.state_ }
    {
        rhs.state_ = nullptr;
    }

    inflater& operator=(inflater const&) = delete;
    inflater& operator=(inflater&& rhs)
    {
        base_t::operator= (std::move(static_cast<base_t&>(rhs)));
        if (state_) state_->destroy_inflate();
        state_ = rhs.state_;
        rhs.state_ = nullptr;
        return *this;
    }

    ~inflater()
    {
        if (state_) state_->destroy_inflate();
    }

    template <SpanOfIntegrals<8> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT cons)
    {
        set_input(span_cast<const unsigned char>(ivals));
        while (state_->strm_.avail_in) {
            if (!inflate_some()) return;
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
        for (;;) {
            if (!state_->ended_) flush();
            auto us = state_->used_span();
            if (!us.empty()) {
                cons(us);
                state_->reset_buffer();
            }
            if (state_->ended_) break;
            if (!us.empty() && (state_->ret == Z_OK || state_->ret == Z_BUF_ERROR)) continue;
            on_error("inflate can't flush", state_->ret, *this);
            break;
        }
    }

    inline void reset() noexcept
    {
        ::inflateReset(&state_->strm_);
        state_->strm_.avail_in = 0;
        state_->reset_buffer();
        state_->ret = Z_OK;
        state_->started_ = state_->ended_ = state_->eof_ = false;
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
                bool ok = inflate_some();
                input = input.last(state_->strm_.avail_in);
                if (ok && state_->strm_.avail_out) continue;
                return detach_used_span();
            }
            if (state_->ended_ || !state_->started_) return detach_used_span();

            // the input is over: what zlib still holds
            flush();
            auto us = detach_used_span();
            if (!us.empty()) return us;
            if (!state_->ended_) {
                on_error("inflate can't flush", state_->ret, *this);
                return {};
            }
        }
    }

private:
    void set_input(std::span<const unsigned char> in)
    {
        state_->strm_.avail_in = static_cast<uInt>(in.size());
        state_->strm_.next_in = const_cast<Bytef*>(reinterpret_cast<Bytef const*>(in.data()));
        if (!in.empty()) state_->started_ = true;
    }

    // one inflate() of the input, which isn't empty; false after an error
    bool inflate_some()
    {
        if (state_->ended_) {
            if (!state_->gzip_) {
                on_error("inflate error, there are data after the end of the stream", *this);
                return false;
            }
            state_->ended_ = false;
            ::inflateReset(&state_->strm_); // the next member; the input and the output stay as they are
        }
        state_->ret = ::inflate(&state_->strm_, Z_NO_FLUSH);
        if (state_->ret == Z_STREAM_END) {
            state_->ended_ = true;
        } else if (state_->ret != Z_OK && state_->ret != Z_BUF_ERROR) {
            on_error(state_->ret == Z_DATA_ERROR ? "inflate data error" : "inflate error", state_->ret, *this);
            return false;
        }
        return true;
    }

    // without input: what zlib still holds
    void flush()
    {
        state_->strm_.avail_in = 0;
        state_->ret = ::inflate(&state_->strm_, Z_FINISH);
        if (state_->ret == Z_STREAM_END) state_->ended_ = true;
    }

    std::span<const unsigned char> detach_used_span()
    {
        auto us = state_->used_span();
        state_->reset_buffer();
        return us;
    }
};

//template <typename FromEHT, IntegralBasedQuark<8> ToQuarkT>
//struct cvt_resolver<deflate_qrk<FromEHT>, ToQuarkT>
//{
//    using type = inflater<FromEHT>;
//};

template <typename FromEHT, IntegralBasedQuark<8> ToQuarkT>
struct cvt_resolver<deflate_qrk<FromEHT>, ToQuarkT>
{
    using type = inflater<FromEHT>;
};

template <IntegralBasedQuark<8> FromQuarkT, typename ToEHT>
struct cvt_resolver<FromQuarkT, inflate_qrk<ToEHT>>
{
    using type = inflater<ToEHT>;
};

}
