/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// belt-mac, STB 34.101.31: message authentication code (64 bits).
//
//   r = E(0), s = 0
//   s = E(s ^ X_i)                        for every block but the last one
//   last block complete:   T = E(s ^ X_n ^ phi1(r))
//   last block incomplete (or the message is empty): X_n || 1 0..0, T = E(s ^ X_n* ^ phi2(r))
//   phi1(r) = (r1, r2, r3, r0 ^ r1),  phi2(r) = (r0 ^ r3, r0, r1, r2)   (32-bit words, little-endian)
//   the MAC is the first 64 bits of T

#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>

#include "../utility/data_ops.hpp"
#include "../quarks.hpp"
#include "belt_encrypt.hpp"

namespace dataforge {

template <typename ErrorHandlerT>
class belt_mac_converter : public generic_pusher<ErrorHandlerT>
{
    static constexpr size_t bsz = 16;

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;
    static constexpr size_t mac_size = 8;

    template <typename SrcQrkT, typename QrkT>
    belt_mac_converter(SrcQrkT const&, QrkT const& q)
        : generic_pusher<ErrorHandlerT>{ q }
    {
        const size_t ksz = q.key.size();
        if (ksz != 16 && ksz != 24 && ksz != 32) {
            throw std::invalid_argument("belt-mac: wrong key size");
        }
        // the key expansion of STB 34.101.31 (as belt_cipher::expand_key)
        std::fill(key_, key_ + 8, 0);
        le_copy<8, 32>(q.key.data(), ksz, key_);
        if (ksz == 16) {
            std::copy(key_, key_ + 4, key_ + 4);
        } else if (ksz == 24) {
            key_[6] = key_[0] ^ key_[1] ^ key_[2];
            key_[7] = key_[3] ^ key_[4] ^ key_[5];
        }
        uint_least32_t zero[4] = {};
        belt_detail::belt_encrypt(key_, zero, r_); // r = E(0)
        reset();
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT&&)
    {
        input(span_cast<const unsigned char>(ivals));
    }

    template <Integral<8> LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT&& cons)
    {
        push(std::span{ &ival, 1 }, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    void finish(ConsumerT&& cons)
    {
        compute_mac();
        reset();
        cons(std::span<const unsigned char>{ mac_, mac_size });
    }

    template <typename ProviderT>
    std::span<const output_element_type> pull(std::span<const input_element_type>& input_span, ProviderT p)
    {
        if (done_) return {};
        for (;;) {
            if (input_span.empty()) {
                input_span = span_cast<const input_element_type>(p());
                if (input_span.empty()) break;
            }
            input(input_span);
            input_span = {};
        }
        compute_mac();
        done_ = true;
        return { mac_, mac_size };
    }

    void reset() noexcept
    {
        std::fill(s_, s_ + 4, 0);
        n_ = 0;
        done_ = false;
    }

private:
    // the last block (complete or not) is kept in buf_ until more data comes or the end
    void input(std::span<const unsigned char> data)
    {
        while (!data.empty()) {
            if (n_ == bsz) {
                process(buf_);
                n_ = 0;
            }
            if (!n_ && data.size() > bsz) {
                process(data.data());
                data = data.subspan(bsz);
                continue;
            }
            size_t k = (std::min)(bsz - n_, data.size());
            std::memcpy(buf_ + n_, data.data(), k);
            n_ += k;
            data = data.subspan(k);
        }
    }

    // s = E(s ^ X)
    void process(const unsigned char* block)
    {
        uint_least32_t x[4];
        le_copy<8, 32>(block, bsz, x);
        for (size_t i = 0; i < 4; ++i) x[i] ^= s_[i];
        belt_detail::belt_encrypt(key_, x, s_);
    }

    void compute_mac()
    {
        unsigned char last[bsz] = {};
        std::memcpy(last, buf_, n_);
        uint_least32_t m[4];
        if (n_ == bsz) {
            le_copy<8, 32>(last, bsz, m);
            m[0] ^= r_[1];
            m[1] ^= r_[2];
            m[2] ^= r_[3];
            m[3] ^= r_[0] ^ r_[1];
        } else {
            last[n_] = 0x80;
            le_copy<8, 32>(last, bsz, m);
            m[0] ^= r_[0] ^ r_[3];
            m[1] ^= r_[0];
            m[2] ^= r_[1];
            m[3] ^= r_[2];
        }
        for (size_t i = 0; i < 4; ++i) m[i] ^= s_[i];
        uint_least32_t t[4];
        belt_detail::belt_encrypt(key_, m, t);
        le_copy<32, 8>(t, 2, mac_);
    }

    uint_least32_t key_[8];
    uint_least32_t r_[4];
    uint_least32_t s_[4];
    unsigned char buf_[bsz];
    unsigned char mac_[mac_size];
    size_t n_ = 0;
    bool done_ = false;
};

}
