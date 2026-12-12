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
// Threefish: Nw words (4, 8, 16); 72 rounds (80 for Threefish-1024) of MIX (a += b, b = b <<< R ^ a)
// on the word pairs of the reference implementation; a subkey every 4 rounds from the key words, their
// parity word (C240 ^ ...), the tweak and the subkey number.

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <vector>

#include "../quarks.hpp"

namespace dataforge::skein_detail {

inline uint_least64_t rol(uint_least64_t v, unsigned int n) noexcept { return (v << n) | (v >> (64 - n)); }

inline uint_least64_t load64(const unsigned char* p) noexcept
{
    uint_least64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

template <size_t Nw> struct threefish_params;

template <> struct threefish_params<4>
{
    static constexpr unsigned int rounds = 72;
    static constexpr unsigned char rot[8][2] = { { 14, 16 }, { 52, 57 }, { 23, 40 }, { 5, 37 }, { 25, 33 }, { 46, 12 }, { 58, 22 }, { 32, 32 } };
    // the word pairs of the 4 rounds of a subkey period: (idx[2j], idx[2j+1])
    static constexpr unsigned char idx[4][4] = { { 0, 1, 2, 3 }, { 0, 3, 2, 1 }, { 0, 1, 2, 3 }, { 0, 3, 2, 1 } };
};

template <> struct threefish_params<8>
{
    static constexpr unsigned int rounds = 72;
    static constexpr unsigned char rot[8][4] = {
        { 46, 36, 19, 37 }, { 33, 27, 14, 42 }, { 17, 49, 36, 39 }, { 44, 9, 54, 56 },
        { 39, 30, 34, 24 }, { 13, 50, 10, 17 }, { 25, 29, 39, 43 }, { 8, 35, 56, 22 }
    };
    static constexpr unsigned char idx[4][8] = {
        { 0, 1, 2, 3, 4, 5, 6, 7 }, { 2, 1, 4, 7, 6, 5, 0, 3 }, { 4, 1, 6, 3, 0, 5, 2, 7 }, { 6, 1, 0, 7, 2, 5, 4, 3 }
    };
};

template <> struct threefish_params<16>
{
    static constexpr unsigned int rounds = 80;
    static constexpr unsigned char rot[8][8] = {
        { 24, 13, 8, 47, 8, 17, 22, 37 }, { 38, 19, 10, 55, 49, 18, 23, 52 },
        { 33, 4, 51, 13, 34, 41, 59, 17 }, { 5, 20, 48, 41, 47, 28, 16, 25 },
        { 41, 9, 37, 31, 12, 47, 44, 30 }, { 16, 34, 56, 51, 4, 53, 42, 41 },
        { 31, 44, 47, 46, 19, 42, 44, 25 }, { 9, 48, 35, 52, 23, 31, 37, 20 }
    };
    static constexpr unsigned char idx[4][16] = {
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
        { 0, 9, 2, 13, 6, 11, 4, 15, 10, 7, 12, 3, 14, 5, 8, 1 },
        { 0, 7, 2, 5, 4, 3, 6, 1, 12, 15, 14, 13, 8, 11, 10, 9 },
        { 0, 15, 2, 11, 6, 13, 4, 9, 14, 1, 8, 5, 10, 3, 12, 7 }
    };
};

// Threefish-(64 Nw) encryption of p with the key k and the tweak t
template <size_t Nw>
void threefish(const uint_least64_t* k, const uint_least64_t* t, const uint_least64_t* p, uint_least64_t* out) noexcept
{
    using par = threefish_params<Nw>;
    uint_least64_t key[Nw + 1], tw[3] = { t[0], t[1], t[0] ^ t[1] };
    key[Nw] = 0x1bd11bdaa9fc1a22ull;
    for (size_t i = 0; i < Nw; ++i) {
        key[i] = k[i];
        key[Nw] ^= k[i];
    }
    uint_least64_t x[Nw];
    auto inject = [&](unsigned int s) {
        for (size_t i = 0; i < Nw; ++i) x[i] += key[(s + i) % (Nw + 1)];
        x[Nw - 3] += tw[s % 3];
        x[Nw - 2] += tw[(s + 1) % 3];
        x[Nw - 1] += s;
    };
    for (size_t i = 0; i < Nw; ++i) x[i] = p[i];
    inject(0);
    for (unsigned int d = 0; d < par::rounds; ++d) {
        const unsigned char* ix = par::idx[d % 4];
        const unsigned char* r = par::rot[d % 8];
        for (size_t j = 0; j < Nw / 2; ++j) {
            uint_least64_t& a = x[ix[2 * j]];
            uint_least64_t& b = x[ix[2 * j + 1]];
            a += b;
            b = rol(b, r[j]) ^ a;
        }
        if (d % 4 == 3) inject(d / 4 + 1);
    }
    for (size_t i = 0; i < Nw; ++i) out[i] = x[i];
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
