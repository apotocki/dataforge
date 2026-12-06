/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The converter of an additive stream cipher: output = input ^ keystream, the same operation
// in both directions.
//
// KeystreamT:
//   static constexpr size_t block_size;
//   template <typename QrkT> void init(QrkT const& q);    // may throw std::invalid_argument
//   const char* next_block(unsigned char* out);           // block_size bytes; error or nullptr
//   void reset();                                         // back to the state after init()
//   static constexpr const char* reuse_error;
//
// An encrypter (EncryptV) encrypts one message: after it has produced output, finish() or
// reset() locks it, and further input reports reuse_error (the same key and nonce for two
// messages give away the xor of the plaintexts). A decrypter restarts the keystream.

#include <cstdint>
#include <cstring>
#include <memory>
#include <span>

#include "../quarks.hpp"
#include "data_ops.hpp"

namespace dataforge {

template <class KeystreamT, typename ErrorHandlerT, bool EncryptV>
class stream_cipher_converter : public generic_pusher<ErrorHandlerT>
{
    static constexpr size_t bsz = KeystreamT::block_size;
    static constexpr size_t out_size = 4 * bsz;

    struct state
    {
        KeystreamT ks;
        unsigned char block[bsz];
        unsigned char out[out_size];
        size_t pos = bsz;   // used bytes of block
        bool used = false;  // has produced output
        bool locked = false;
    };

    template <typename A, typename B>
    static decltype(auto) quark(A const& a, B const& b) noexcept
    {
        if constexpr (EncryptV) return (b); else return (a);
    }

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    // (source quark, cipher quark) for an encrypter, (cipher quark, destination quark) for a decrypter
    template <typename A, typename B>
    stream_cipher_converter(A const& a, B const& b)
        : generic_pusher<ErrorHandlerT>{ quark(a, b) }
        , st_{ std::make_shared<state>() }
    {
        st_->ks.init(quark(a, b));
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT&& cons)
    {
        if (check_lock()) return;
        auto data = span_cast<const unsigned char>(ivals);
        while (!data.empty()) {
            size_t n = (std::min)(data.size(), out_size);
            if (!apply(data.data(), st_->out, n)) return;
            cons(std::span<const unsigned char>{ st_->out, n });
            data = data.subspan(n);
        }
    }

    template <Integral<8> LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT&& cons)
    {
        push(std::span{ &ival, 1 }, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    void finish(ConsumerT&&)
    {
        reset();
    }

    template <typename ProviderT>
    std::span<const output_element_type> pull(std::span<const input_element_type>& input, ProviderT p)
    {
        if (check_lock()) return {};
        if (input.empty()) {
            input = span_cast<const input_element_type>(p());
            if (input.empty()) return {};
        }
        size_t n = (std::min)(input.size(), out_size);
        if (!apply(input.data(), st_->out, n)) return {};
        input = input.subspan(n);
        return { st_->out, n };
    }

    void reset() noexcept
    {
        st_->ks.reset();
        st_->pos = bsz;
        if constexpr (EncryptV) {
            if (st_->used) st_->locked = true;
        }
    }

private:
    bool check_lock() const
    {
        if constexpr (EncryptV) {
            if (st_->locked) {
                this->on_error(KeystreamT::reuse_error, *this);
                return true;
            }
        }
        return false;
    }

    // out = in ^ keystream; false on error (reported)
    bool apply(const unsigned char* in, unsigned char* out, size_t n)
    {
        state& s = *st_;
        s.used = true;
        while (n) {
            if (s.pos == bsz) {
                if (const char* err = s.ks.next_block(s.block); err) {
                    this->on_error(err, *this);
                    return false;
                }
                s.pos = 0;
            }
            size_t k = (std::min)(n, bsz - s.pos);
            const unsigned char* kb = s.block + s.pos;
            for (size_t i = 0; i < k; ++i) out[i] = static_cast<unsigned char>(in[i] ^ kb[i]);
            s.pos += k;
            in += k;
            out += k;
            n -= k;
        }
        return true;
    }

    std::shared_ptr<state> st_;
};

}
