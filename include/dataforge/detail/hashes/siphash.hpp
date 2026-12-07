/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <bit>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>

#include "../quarks.hpp"

namespace dataforge::siphash_detail {

inline uint_least64_t load_le64(const unsigned char* p) noexcept
{
    uint_least64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

inline uint_least64_t rotl64(uint_least64_t v, int n) noexcept
{
    return (v << n) | (v >> (64 - n));
}

// SipHash-c-d (Aumasson, Bernstein, "SipHash: a fast short-input PRF", 2012) with a 64 or
// 128-bit output (the 128-bit variant of the reference implementation). Has the interface of a
// hash implementation for the digest pusher. The 16-byte key is read when it is made.
class siphash_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    template <typename QrkT>
    explicit siphash_impl(QrkT const& q)
        : size_{ q.size }, crounds_{ q.crounds }, drounds_{ q.drounds }
    {
        if (q.key.size() != 16) throw std::invalid_argument("siphash: wrong key size, 16 bytes expected");
        if (!crounds_ || !drounds_) throw std::invalid_argument("siphash: the number of rounds must be at least 1");
        k0_ = load_le64(q.key.data());
        k1_ = load_le64(q.key.data() + 8);
        reset();
    }

    size_t digest_length() const noexcept { return size_; }

    std::span<digest_word_type> digest_span() noexcept { return { tag_, size_ }; }

    void reset() noexcept
    {
        v_[0] = k0_ ^ 0x736f6d6570736575ull;
        v_[1] = k1_ ^ 0x646f72616e646f6dull;
        v_[2] = k0_ ^ 0x6c7967656e657261ull;
        v_[3] = k1_ ^ 0x7465646279746573ull;
        if (size_ == 16) v_[1] ^= 0xee;
        buf_len_ = 0;
        total_ = 0;
    }

    void input(const void* vdata, size_t len) noexcept
    {
        const unsigned char* p = static_cast<const unsigned char*>(vdata);
        total_ += len;
        if (buf_len_) {
            while (len && buf_len_ < 8) { buf_[buf_len_++] = *p++; --len; }
            if (buf_len_ < 8) return;
            compress(load_le64(buf_));
            buf_len_ = 0;
        }
        for (; len >= 8; p += 8, len -= 8) compress(load_le64(p));
        std::memcpy(buf_, p, len);
        buf_len_ = len;
    }

    void finalize() noexcept
    {
        // the last word: the remaining bytes and the length mod 256 in the top byte
        uint_least64_t b = static_cast<uint_least64_t>(total_ & 0xff) << 56;
        for (size_t i = 0; i < buf_len_; ++i) b |= static_cast<uint_least64_t>(buf_[i]) << (8 * i);
        compress(b);

        v_[2] ^= size_ == 16 ? 0xee : 0xff;
        rounds(drounds_);
        store_le64(tag_, v_[0] ^ v_[1] ^ v_[2] ^ v_[3]);
        if (size_ == 16) {
            v_[1] ^= 0xdd;
            rounds(drounds_);
            store_le64(tag_ + 8, v_[0] ^ v_[1] ^ v_[2] ^ v_[3]);
        }
    }

private:
    static void store_le64(unsigned char* p, uint_least64_t v) noexcept
    {
        for (int i = 0; i < 8; ++i) p[i] = static_cast<unsigned char>(v >> (8 * i));
    }

    void rounds(unsigned int n) noexcept
    {
        uint_least64_t& v0 = v_[0];
        uint_least64_t& v1 = v_[1];
        uint_least64_t& v2 = v_[2];
        uint_least64_t& v3 = v_[3];
        while (n--) {
            v0 += v1; v1 = rotl64(v1, 13); v1 ^= v0; v0 = rotl64(v0, 32);
            v2 += v3; v3 = rotl64(v3, 16); v3 ^= v2;
            v0 += v3; v3 = rotl64(v3, 21); v3 ^= v0;
            v2 += v1; v1 = rotl64(v1, 17); v1 ^= v2; v2 = rotl64(v2, 32);
        }
    }

    void compress(uint_least64_t m) noexcept
    {
        v_[3] ^= m;
        rounds(crounds_);
        v_[0] ^= m;
    }

    uint_least64_t k0_, k1_;
    uint_least64_t v_[4];
    uint_least64_t total_;
    size_t size_;
    unsigned int crounds_, drounds_;
    size_t buf_len_;
    unsigned char buf_[8];
    unsigned char tag_[16];
};

}
