/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <algorithm>
#include <bit>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <vector>

#include "../quarks.hpp"
#include "sha3.hpp"

namespace dataforge::kmac_detail {

// The Keccak sponge of cSHAKE (NIST SP 800-185): the padding byte 0x04 and an output of any
// length (the state is permuted again after each rate bytes)
struct cshake_sponge : sha3_detail::keccak_ctx<24>
{
    // security: 128 or 256 (the rate is 168 or 136 bytes)
    explicit cshake_sponge(size_t security)
        : keccak_ctx{ security, 0, 0x04 }
    {}

    // after finalize()
    void squeeze(unsigned char* out, size_t n)
    {
        for (;;) {
            const size_t m = (std::min)(n, block_size_);
            for (size_t i = 0; i < m; ++i) out[i] = static_cast<unsigned char>(hash_[i / 8] >> (8 * (i % 8)));
            out += m;
            n -= m;
            if (!n) break;
            alignas(8) static constexpr unsigned char zeros[max_block_size] = {};
            process_block(zeros);
        }
    }

    // left_encode(x), right_encode(x): the bytes of x, big-endian, at least one, with their
    // count before or after
    void left_encode(uint_least64_t x) { encode(x, true); }
    void right_encode(uint_least64_t x) { encode(x, false); }

    // encode_string(s) = left_encode(bit length of s) || s
    void encode_string(std::span<const unsigned char> s)
    {
        left_encode(static_cast<uint_least64_t>(s.size()) * 8);
        input(s.data(), s.size());
    }

    // zeros up to a multiple of the rate, after `written` bytes of bytepad(X, rate)
    void pad_to_rate(uint_least64_t written)
    {
        static constexpr unsigned char zeros[max_block_size] = {};
        const size_t r = static_cast<size_t>(written % block_size_);
        if (r) input(zeros, block_size_ - r);
    }

    static size_t encoded_size(uint_least64_t x) noexcept
    {
        size_t n = 1;
        while (n < 8 && (x >> (8 * n))) ++n;
        return n + 1;
    }

private:
    void encode(uint_least64_t x, bool left)
    {
        unsigned char b[9];
        const size_t n = encoded_size(x) - 1;
        for (size_t i = 0; i < n; ++i) b[(left ? 1 : 0) + i] = static_cast<unsigned char>(x >> (8 * (n - 1 - i)));
        b[left ? 0 : n] = static_cast<unsigned char>(n);
        input(b, n + 1);
    }
};

// KMAC128, KMAC256 and the XOF variants (NIST SP 800-185 section 4):
// KMAC(K, X, L, S) = cSHAKE(bytepad(encode_string(K), rate) || X || right_encode(L), L, "KMAC", S)
// L is 0 in the XOF variant. Has the interface of a hash implementation for the digest pusher;
// the key and the customization string are absorbed when it is made.
class kmac_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    template <typename QrkT>
    explicit kmac_impl(QrkT const& q)
        : init_{ q.security }, running_{ q.security }, size_{ q.size }, xof_{ q.xof }
    {
        if (!size_) throw std::invalid_argument("kmac: the output size must be positive");
        if (size_ > (std::numeric_limits<uint_least64_t>::max)() / 8) throw std::invalid_argument("kmac: the output is too long");

        const uint_least64_t rate = init_.rate();
        static constexpr unsigned char name[] = { 'K', 'M', 'A', 'C' };

        // bytepad(encode_string("KMAC") || encode_string(S), rate)
        init_.left_encode(rate);
        init_.encode_string(name);
        init_.encode_string(q.custom);
        init_.pad_to_rate(cshake_sponge::encoded_size(rate) + cshake_sponge::encoded_size(32) + 4
            + cshake_sponge::encoded_size(q.custom.size() * 8ull) + q.custom.size());

        // bytepad(encode_string(K), rate)
        init_.left_encode(rate);
        init_.encode_string(q.key);
        init_.pad_to_rate(cshake_sponge::encoded_size(rate) + cshake_sponge::encoded_size(q.key.size() * 8ull) + q.key.size());

        running_ = init_;
        tag_.resize(size_);
    }

    size_t digest_length() const noexcept { return size_; }

    std::span<digest_word_type> digest_span() noexcept { return { tag_.data(), size_ }; }

    void input(const void* data, size_t len) { running_.input(data, len); }

    void finalize()
    {
        running_.right_encode(xof_ ? 0 : static_cast<uint_least64_t>(size_) * 8);
        running_.finalize();
        running_.squeeze(tag_.data(), size_);
    }

    void reset() { running_ = init_; }

private:
    cshake_sponge init_;    // after the prefix and the key
    cshake_sponge running_;
    size_t size_;
    bool xof_;
    std::vector<unsigned char> tag_;
};

}
