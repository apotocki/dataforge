/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Poly1305, RFC 8439 section 2.5: a one-time authenticator.
//
//   key = r || s (16 bytes each, little-endian numbers), r is clamped
//   for every 16-byte block m (the last one may be shorter): acc = (acc + (m || 0x01)) * r mod 2^130 - 5
//   tag = (acc + s) mod 2^128, 16 bytes little-endian
//
// The arithmetic uses five 26-bit limbs and 64-bit products (the 32-bit "donna" layout):
// portable, no 128-bit integers, no data dependent branches.

#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>

#include "../utility/data_ops.hpp"
#include "../quarks.hpp"

namespace dataforge {

namespace poly1305_detail {

inline uint_least32_t load_le32(const unsigned char* p) noexcept
{
    return uint_least32_t(p[0]) | (uint_least32_t(p[1]) << 8) | (uint_least32_t(p[2]) << 16) | (uint_least32_t(p[3]) << 24);
}

inline void store_le32(unsigned char* p, uint_least32_t v) noexcept
{
    p[0] = static_cast<unsigned char>(v);
    p[1] = static_cast<unsigned char>(v >> 8);
    p[2] = static_cast<unsigned char>(v >> 16);
    p[3] = static_cast<unsigned char>(v >> 24);
}

}

class poly1305_state
{
public:
    static constexpr size_t key_size = 32;
    static constexpr size_t tag_size = 16;

    void init(const unsigned char* key) noexcept
    {
        using poly1305_detail::load_le32;
        // r &= 0x0ffffffc0ffffffc0ffffffc0fffffff, split into 26-bit limbs
        r_[0] = (load_le32(key + 0)) & 0x3ffffff;
        r_[1] = (load_le32(key + 3) >> 2) & 0x3ffff03;
        r_[2] = (load_le32(key + 6) >> 4) & 0x3ffc0ff;
        r_[3] = (load_le32(key + 9) >> 6) & 0x3f03fff;
        r_[4] = (load_le32(key + 12) >> 8) & 0x00fffff;
        for (size_t i = 0; i < 4; ++i) pad_[i] = load_le32(key + 16 + 4 * i);
        std::fill(h_, h_ + 5, 0);
        left_ = 0;
    }

    void update(const unsigned char* m, size_t n) noexcept
    {
        if (left_) {
            size_t k = (std::min)(16 - left_, n);
            std::memcpy(buf_ + left_, m, k);
            left_ += k;
            m += k;
            n -= k;
            if (left_ < 16) return;
            blocks(buf_, 1, 1u << 24);
            left_ = 0;
        }
        if (size_t full = n / 16; full) {
            blocks(m, full, 1u << 24);
            m += full * 16;
            n -= full * 16;
        }
        if (n) {
            std::memcpy(buf_, m, n);
            left_ = n;
        }
    }

    // pads the pending partial block with zeros to 16 bytes (the AEAD construction)
    void pad16() noexcept
    {
        if (left_) {
            std::memset(buf_ + left_, 0, 16 - left_);
            blocks(buf_, 1, 1u << 24);
            left_ = 0;
        }
    }

    void finish(unsigned char* tag) noexcept
    {
        if (left_) {
            buf_[left_] = 1;
            std::memset(buf_ + left_ + 1, 0, 16 - left_ - 1);
            blocks(buf_, 1, 0);
            left_ = 0;
        }
        uint_least32_t h0 = h_[0], h1 = h_[1], h2 = h_[2], h3 = h_[3], h4 = h_[4];

        // full carry
        uint_least32_t c;
        c = h1 >> 26; h1 &= 0x3ffffff;
        h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
        h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
        h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
        h1 += c;

        // g = h + 5 - 2^130; take g if it is not negative
        uint_least32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
        uint_least32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
        uint_least32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
        uint_least32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
        uint_least32_t g4 = (h4 + c - (1u << 26)) & 0xffffffff;

        uint_least32_t mask = ((g4 >> 31) - 1) & 0xffffffff; // all ones if g4 >= 0
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask & 0xffffffff;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4;

        // h mod 2^128, + s
        h0 = (h0 | (h1 << 26)) & 0xffffffff;
        h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff;
        h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff;
        h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff;

        uint_least64_t f;
        f = uint_least64_t(h0) + pad_[0];             h0 = static_cast<uint_least32_t>(f & 0xffffffff);
        f = uint_least64_t(h1) + pad_[1] + (f >> 32); h1 = static_cast<uint_least32_t>(f & 0xffffffff);
        f = uint_least64_t(h2) + pad_[2] + (f >> 32); h2 = static_cast<uint_least32_t>(f & 0xffffffff);
        f = uint_least64_t(h3) + pad_[3] + (f >> 32); h3 = static_cast<uint_least32_t>(f & 0xffffffff);

        poly1305_detail::store_le32(tag + 0, h0);
        poly1305_detail::store_le32(tag + 4, h1);
        poly1305_detail::store_le32(tag + 8, h2);
        poly1305_detail::store_le32(tag + 12, h3);
    }

private:
    // hibit: 2^128 in the top limb for full blocks, 0 for the padded last block
    void blocks(const unsigned char* m, size_t nblocks, uint_least32_t hibit) noexcept
    {
        using poly1305_detail::load_le32;
        const uint_least64_t r0 = r_[0], r1 = r_[1], r2 = r_[2], r3 = r_[3], r4 = r_[4];
        const uint_least64_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
        uint_least32_t h0 = h_[0], h1 = h_[1], h2 = h_[2], h3 = h_[3], h4 = h_[4];

        for (; nblocks; --nblocks, m += 16) {
            h0 += (load_le32(m + 0)) & 0x3ffffff;
            h1 += (load_le32(m + 3) >> 2) & 0x3ffffff;
            h2 += (load_le32(m + 6) >> 4) & 0x3ffffff;
            h3 += (load_le32(m + 9) >> 6) & 0x3ffffff;
            h4 += (load_le32(m + 12) >> 8) | hibit;

            uint_least64_t d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
            uint_least64_t d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
            uint_least64_t d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
            uint_least64_t d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
            uint_least64_t d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

            uint_least32_t c;
            c = static_cast<uint_least32_t>(d0 >> 26); h0 = static_cast<uint_least32_t>(d0) & 0x3ffffff;
            d1 += c; c = static_cast<uint_least32_t>(d1 >> 26); h1 = static_cast<uint_least32_t>(d1) & 0x3ffffff;
            d2 += c; c = static_cast<uint_least32_t>(d2 >> 26); h2 = static_cast<uint_least32_t>(d2) & 0x3ffffff;
            d3 += c; c = static_cast<uint_least32_t>(d3 >> 26); h3 = static_cast<uint_least32_t>(d3) & 0x3ffffff;
            d4 += c; c = static_cast<uint_least32_t>(d4 >> 26); h4 = static_cast<uint_least32_t>(d4) & 0x3ffffff;
            h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
            h1 += c;
        }
        h_[0] = h0; h_[1] = h1; h_[2] = h2; h_[3] = h3; h_[4] = h4;
    }

    uint_least32_t r_[5];
    uint_least32_t h_[5];
    uint_least32_t pad_[4]; // s
    unsigned char buf_[16];
    size_t left_ = 0;
};

// The poly1305(key) MAC quark's converter: the 16-byte tag of the whole input.
// The key is a one-time key: after the tag has been produced the converter is locked.
template <typename ErrorHandlerT>
class poly1305_converter : public generic_pusher<ErrorHandlerT>
{
public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename SrcQrkT, typename QrkT>
    poly1305_converter(SrcQrkT const&, QrkT const& q)
        : generic_pusher<ErrorHandlerT>{ q }
    {
        if (q.key.size() != poly1305_state::key_size) {
            throw std::invalid_argument("poly1305: wrong key size, 32 bytes expected");
        }
        state_.init(q.key.data());
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT&&)
    {
        if (check_lock()) return;
        auto sp = span_cast<const unsigned char>(ivals);
        state_.update(sp.data(), sp.size());
    }

    template <Integral<8> LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT&& cons)
    {
        push(std::span{ &ival, 1 }, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    void finish(ConsumerT&& cons)
    {
        if (check_lock()) return;
        state_.finish(tag_);
        locked_ = true;
        cons(std::span<const unsigned char>{ tag_, poly1305_state::tag_size });
    }

    template <typename ProviderT>
    std::span<const output_element_type> pull(std::span<const input_element_type>& input_span, ProviderT p)
    {
        if (done_) return {};
        if (check_lock()) return {};
        for (;;) {
            if (input_span.empty()) {
                input_span = span_cast<const input_element_type>(p());
                if (input_span.empty()) break;
            }
            state_.update(input_span.data(), input_span.size());
            input_span = {};
        }
        state_.finish(tag_);
        locked_ = done_ = true;
        return { tag_, poly1305_state::tag_size };
    }

    void reset() noexcept {}

private:
    bool check_lock() const
    {
        if (locked_) {
            this->on_error("poly1305: one-time key reuse, create a new quark with a fresh key for another message", *this);
            return true;
        }
        return false;
    }

    poly1305_state state_;
    unsigned char tag_[poly1305_state::tag_size];
    bool locked_ = false;
    bool done_ = false;
};

}
