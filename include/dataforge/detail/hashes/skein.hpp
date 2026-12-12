/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Skein (Ferguson, Lucks, Schneier, Whiting, Bellare, Kohno, Callas, Walker; version 1.3) on the
// tweakable block cipher Threefish with a 256, 512 or 1024-bit state; the output may have any
// length (a multiple of 8 bits here). Skein-MAC when a key is given.
//
//   UBI(G, M, type): the message in blocks (the last one zero-padded, an empty message is one zero
//   block), each H = Threefish(key H, tweak, M_i) ^ M_i; the tweak holds the bytes processed so far,
//   the type, the first and the final flags
//   K = 0, or UBI(0, key, Key); G0 = UBI(K, config, Cfg) with the config "SHA3", version 1, the
//   output length in bits; G1 = UBI(G0, M, Msg); the output: UBI(G1, LE64(i), Out) for i = 0, 1, ...
//
// Threefish: see detail/ciphers/threefish.hpp.

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <vector>

#include "../quarks.hpp"
#include "../ciphers/threefish.hpp"

namespace dataforge::skein_detail {

inline uint_least64_t load64(const unsigned char* p) noexcept
{
    uint_least64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

// Threefish-(64 Nw) encryption of p with the key k and the tweak t
template <size_t Nw>
void threefish(const uint_least64_t* k, const uint_least64_t* t, const uint_least64_t* p, uint_least64_t* out) noexcept
{
    threefish_detail::schedule<Nw> s;
    s.set_key(k);
    s.set_tweak(t);
    s.encrypt(p, out);
}

enum : unsigned int { type_key = 0, type_cfg = 4, type_msg = 48, type_out = 63 };

// UBI with a streaming message
template <size_t Nw>
class ubi
{
public:
    static constexpr size_t block_bytes = Nw * 8;

    void start(const uint_least64_t* g, unsigned int type) noexcept
    {
        std::memcpy(h_, g, sizeof h_);
        type_ = type;
        pos_ = 0;
        buf_len_ = 0;
        first_ = true;
    }

    void update(const unsigned char* p, size_t n) noexcept
    {
        while (n) {
            // a full block is processed only when more data follows: the last one is final
            if (buf_len_ == block_bytes) {
                process(block_bytes, false);
                buf_len_ = 0;
            }
            const size_t k = (std::min)(n, block_bytes - buf_len_);
            std::memcpy(buf_ + buf_len_, p, k);
            buf_len_ += k; p += k; n -= k;
        }
    }

    // the chaining value into h
    void finish(uint_least64_t* h) noexcept
    {
        std::memset(buf_ + buf_len_, 0, block_bytes - buf_len_);
        process(buf_len_, true);
        std::memcpy(h, h_, sizeof h_);
    }

private:
    void process(size_t len, bool final) noexcept
    {
        pos_ += len;
        const uint_least64_t t[2] = {
            static_cast<uint_least64_t>(pos_),
            (uint_least64_t(type_) << 56) | (first_ ? uint_least64_t{ 1 } << 62 : 0) | (final ? uint_least64_t{ 1 } << 63 : 0)
        };
        uint_least64_t m[Nw];
        for (size_t i = 0; i < Nw; ++i) m[i] = load64(buf_ + 8 * i);
        threefish<Nw>(h_, t, m, h_);
        for (size_t i = 0; i < Nw; ++i) h_[i] ^= m[i];
        first_ = false;
    }

    uint_least64_t h_[Nw] = {};
    unsigned char buf_[block_bytes] = {};
    size_t buf_len_ = 0;
    uint_least64_t pos_ = 0; // up to 2^64 - 1 bytes (the tweak has 96 bits)
    unsigned int type_ = type_msg;
    bool first_ = true;
};

// Has the interface of a hash implementation for the digest pusher; the key and the config are
// processed when it is made.
template <size_t Nw>
class skein_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    template <typename QrkT>
    explicit skein_impl(QrkT const& q)
        : size_{ q.bits / 8 }
    {
        if (!q.bits || q.bits % 8) throw std::invalid_argument("skein: wrong output size, a positive multiple of 8 bits expected");
        uint_least64_t k[Nw] = {};
        ubi<Nw> u;
        if (!q.key.empty()) {
            u.start(k, type_key);
            u.update(q.key.data(), q.key.size());
            u.finish(k);
        }
        unsigned char cfg[32] = { 'S', 'H', 'A', '3', 1, 0, 0, 0 };
        const uint_least64_t bits = q.bits;
        for (int i = 0; i < 8; ++i) cfg[8 + i] = static_cast<unsigned char>(bits >> (8 * i));
        u.start(k, type_cfg);
        u.update(cfg, sizeof cfg);
        u.finish(g0_);
        std::memset(k, 0, sizeof k);
        digest_.resize(size_);
        reset();
    }

    size_t digest_length() const noexcept { return size_; }
    std::span<digest_word_type> digest_span() noexcept { return { digest_.data(), size_ }; }

    // the block size in bytes (for HMAC)
    static constexpr size_t rate() noexcept { return Nw * 8; }

    void reset() noexcept { msg_.start(g0_, type_msg); }

    void input(const void* data, size_t len) noexcept { msg_.update(static_cast<const unsigned char*>(data), len); }

    void finalize() noexcept
    {
        uint_least64_t g1[Nw], o[Nw];
        msg_.finish(g1);
        ubi<Nw> u;
        for (uint_least64_t i = 0, pos = 0; pos < size_; ++i) {
            unsigned char c[8];
            for (int b = 0; b < 8; ++b) c[b] = static_cast<unsigned char>(i >> (8 * b));
            u.start(g1, type_out);
            u.update(c, 8);
            u.finish(o);
            for (size_t b = 0; b < Nw * 8 && pos < size_; ++b, ++pos) digest_[pos] = static_cast<unsigned char>(o[b / 8] >> (8 * (b % 8)));
        }
    }

private:
    size_t size_;
    uint_least64_t g0_[Nw];
    ubi<Nw> msg_;
    std::vector<unsigned char> digest_;
};

}
