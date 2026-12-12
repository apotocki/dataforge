/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Kupyna (DSTU 7564:2014, Ukraine), as the reference implementation of the authors: a hash of 8 to
// 512 bits (a multiple of 8) on the Kalyna round (the same S-boxes and MDS matrix).
//
//   the state: 8 columns (512 bits, a hash up to 256 bits, 10 rounds) or 16 (1024 bits, 14 rounds)
//   of 64-bit little-endian words; byte r of a column is row r; the initial state is 0 but
//   the first byte, the state size in bytes
//   compression: h = h ^ P(h ^ m) ^ Q(m) (as Groestl)
//   P round: the column j ^= (j * 0x10) ^ round in row 0, then S-boxes, the row shift, MixColumns
//   Q round: the column j += 0x00f0f0f0f0f0f0f3 ^ ((((n - j - 1) * 0x10) ^ round) << 56), then the same
//   row r shifts by r columns (row 7 of the 1024-bit state by 11)
//   padding: 0x80, zeros, the 96-bit message length in bits (little-endian); the output is the
//   last bytes of h ^ P(h)
//
// The tables are indexed by the data: not protected against cache-timing attacks.

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <vector>

#include "../quarks.hpp"
#include "../ciphers/kalyna.hpp" // kalyna_detail::get_tables (the S-boxes and the MDS matrix)

namespace dataforge::kupyna_detail {

// S-boxes, the row shift and MixColumns on n columns
inline void sub_shift_mix(uint_least64_t* s, size_t n) noexcept
{
    auto const& t = kalyna_detail::get_tables().te;
    uint_least64_t r[16];
    for (size_t c = 0; c < n; ++c) {
        uint_least64_t w = 0;
        for (unsigned int row = 0; row < 8; ++row) {
            const size_t shift = (row == 7 && n == 16) ? 11 : row;
            w ^= t[row][kalyna_detail::byte(s[(c + n - shift) % n], row)];
        }
        r[c] = w;
    }
    std::memcpy(s, r, n * 8);
}

inline void p(uint_least64_t* s, size_t n, unsigned int rounds) noexcept
{
    for (unsigned int round = 0; round < rounds; ++round) {
        for (size_t j = 0; j < n; ++j) s[j] ^= (j * 0x10) ^ round;
        sub_shift_mix(s, n);
    }
}

inline void q(uint_least64_t* s, size_t n, unsigned int rounds) noexcept
{
    for (unsigned int round = 0; round < rounds; ++round) {
        for (size_t j = 0; j < n; ++j) {
            s[j] += 0x00f0f0f0f0f0f0f3ull ^ (static_cast<uint_least64_t>(((n - j - 1) * 0x10) ^ round) << 56);
        }
        sub_shift_mix(s, n);
    }
}

// Has the interface of a hash implementation for the digest pusher
class kupyna_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    template <typename QrkT>
    explicit kupyna_impl(QrkT const& q)
    {
        if (q.bits < 8 || q.bits > 512 || q.bits % 8) throw std::invalid_argument("kupyna: wrong hash size, 8 to 512 bits, a multiple of 8, expected");
        size_ = q.bits / 8;
        n_ = q.bits <= 256 ? 8 : 16;
        rounds_ = q.bits <= 256 ? 10 : 14;
        digest_.resize(size_);
        reset();
    }

    size_t digest_length() const noexcept { return size_; }
    std::span<digest_word_type> digest_span() noexcept { return { digest_.data(), size_ }; }

    // the block size in bytes (for HMAC)
    size_t rate() const noexcept { return n_ * 8; }

    void reset() noexcept
    {
        std::memset(h_, 0, sizeof h_);
        h_[0] = n_ * 8;
        buf_len_ = 0;
        total_ = 0;
    }

    void input(const void* vdata, size_t len) noexcept
    {
        const unsigned char* p = static_cast<const unsigned char*>(vdata);
        const size_t bsz = n_ * 8;
        total_ += len;
        while (len) {
            const size_t k = (std::min)(len, bsz - buf_len_);
            std::memcpy(buf_ + buf_len_, p, k);
            buf_len_ += k; p += k; len -= k;
            if (buf_len_ == bsz) {
                compress(buf_);
                buf_len_ = 0;
            }
        }
    }

    void finalize() noexcept
    {
        const size_t bsz = n_ * 8;
        // 0x80, zeros, the 96-bit length in bits: one or two blocks
        unsigned char pad[2 * 128] = {};
        std::memcpy(pad, buf_, buf_len_);
        pad[buf_len_] = 0x80;
        const size_t total_len = buf_len_ + 1 + 12 <= bsz ? bsz : 2 * bsz;
        const uint_least64_t lo = static_cast<uint_least64_t>(total_) << 3, hi = static_cast<uint_least64_t>(total_) >> 61;
        for (int i = 0; i < 8; ++i) pad[total_len - 12 + i] = static_cast<unsigned char>(lo >> (8 * i));
        pad[total_len - 4] = static_cast<unsigned char>(hi);
        for (size_t b = 0; b < total_len; b += bsz) compress(pad + b);

        uint_least64_t t[16];
        std::memcpy(t, h_, n_ * 8);
        p(t, n_, rounds_);
        for (size_t j = 0; j < n_; ++j) t[j] ^= h_[j];
        unsigned char bytes[128];
        for (size_t j = 0; j < n_; ++j) {
            for (int i = 0; i < 8; ++i) bytes[8 * j + i] = static_cast<unsigned char>(t[j] >> (8 * i));
        }
        std::memcpy(digest_.data(), bytes + bsz - size_, size_);
    }

private:
    void compress(const unsigned char* block) noexcept
    {
        uint_least64_t m[16], x[16];
        for (size_t j = 0; j < n_; ++j) {
            uint_least64_t w = 0;
            for (int i = 7; i >= 0; --i) w = (w << 8) | block[8 * j + i];
            m[j] = w;
            x[j] = w ^ h_[j];
        }
        p(x, n_, rounds_);
        q(m, n_, rounds_);
        for (size_t j = 0; j < n_; ++j) h_[j] ^= x[j] ^ m[j];
    }

    uint_least64_t h_[16];
    unsigned char buf_[128];
    size_t buf_len_ = 0;
    uint_least64_t total_ = 0; // bytes
    size_t size_ = 32, n_ = 8;
    unsigned int rounds_ = 10;
    std::vector<unsigned char> digest_;
};

}
