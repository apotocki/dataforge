/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// RC4 (RFC 6229 test vectors), generalized to an S-box of 2^n entries of n bits (n = 1..16;
// n = 8 is the usual RC4). The n-bit outputs are packed into bytes from the least significant
// bit; the first skip_bits bits of the keystream are dropped (RC4-drop[N] is N * 8 bits).

#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace dataforge {

// The keystream of RC4 for stream_cipher_converter.
class rc4_keystream
{
public:
    static constexpr size_t block_size = 64;
    static constexpr const char* reuse_error =
        "rc4: key reuse, create a new quark with another key to encrypt another message";

    // q.key, q.n, q.skip_bits
    template <typename QrkT>
    void init(QrkT const& q)
    {
        init(q.key, q.n, q.skip_bits);
    }

    void init(std::span<const unsigned char> key, unsigned int n, uint_least64_t skip_bits)
    {
        if (key.empty()) throw std::invalid_argument("rc4: empty key");
        if (n < 1 || n > 16) throw std::invalid_argument("rc4: wrong word size, 1..16 bits expected");
        n_ = n;
        const size_t size = size_t(1) << n;
        mask_ = static_cast<uint_least32_t>(size - 1);

        // the key schedule
        s_.resize(size);
        for (size_t i = 0; i < size; ++i) s_[i] = static_cast<uint_least16_t>(i);
        uint_least32_t j = 0;
        for (size_t i = 0; i < size; ++i) {
            j = (j + s_[i] + key[i % key.size()]) & mask_;
            std::swap(s_[i], s_[j]);
        }
        i_ = j_ = 0;
        buf_ = 0;
        bits_ = 0;

        // the dropped part
        while (skip_bits) {
            if (!bits_) {
                buf_ = next_word();
                bits_ = n_;
            }
            unsigned int k = static_cast<unsigned int>((std::min)(uint_least64_t(bits_), skip_bits));
            buf_ >>= k;
            bits_ -= k;
            skip_bits -= k;
        }

        s0_ = s_;
        i0_ = i_; j0_ = j_; buf0_ = buf_; bits0_ = bits_;
    }

    void reset()
    {
        s_ = s0_;
        i_ = i0_; j_ = j0_; buf_ = buf0_; bits_ = bits0_;
    }

    const char* next_block(unsigned char* out) noexcept
    {
        for (size_t k = 0; k < block_size; ++k) {
            while (bits_ < 8) {
                buf_ |= next_word() << bits_;
                bits_ += n_;
            }
            out[k] = static_cast<unsigned char>(buf_ & 0xff);
            buf_ >>= 8;
            bits_ -= 8;
        }
        return nullptr;
    }

private:
    uint_least32_t next_word() noexcept
    {
        i_ = (i_ + 1) & mask_;
        j_ = (j_ + s_[i_]) & mask_;
        std::swap(s_[i_], s_[j_]);
        return s_[(s_[i_] + s_[j_]) & mask_];
    }

    std::vector<uint_least16_t> s_, s0_; // s0_: the state after the key schedule and the dropped part
    uint_least32_t mask_ = 0;
    uint_least32_t i_ = 0, j_ = 0, i0_ = 0, j0_ = 0;
    uint_least32_t buf_ = 0, buf0_ = 0; // keystream bits not output yet
    unsigned int bits_ = 0, bits0_ = 0;
    unsigned int n_ = 8;
};

}
