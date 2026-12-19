/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// BLAKE2sp (Aumasson, Neves, Wilcox-O'Hearn, Winnerlein, "BLAKE2: simpler, smaller, fast as MD5",
// 2013, section 2.10): 8 BLAKE2s leaves (fanout 8, depth 2, inner length 32, node offsets 0-7, the
// last one marked as the last node) take the input in 64-byte blocks in turn; their digests, in
// order, are the input of the root (node depth 1, the last node). The hash of RAR 5 archives.
// A portable implementation; a key of up to 32 bytes is optional (each leaf begins with its block).

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <vector>

#include "../quarks.hpp"

namespace dataforge::blake2sp_detail {

inline constexpr uint_least32_t iv[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

inline constexpr unsigned char sigma[10][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
    { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 }
};

constexpr size_t block_len = 64;
constexpr size_t out_len = 32;
constexpr unsigned parallelism = 8;

inline uint_least32_t ror(uint_least32_t v, int n) noexcept { return ((v >> n) | (v << (32 - n))) & 0xffffffff; }

inline uint_least32_t load32(const unsigned char* p) noexcept
{
    return uint_least32_t(p[0]) | (uint_least32_t(p[1]) << 8) | (uint_least32_t(p[2]) << 16) | (uint_least32_t(p[3]) << 24);
}

inline void store32(unsigned char* p, uint_least32_t v) noexcept
{
    p[0] = static_cast<unsigned char>(v); p[1] = static_cast<unsigned char>(v >> 8);
    p[2] = static_cast<unsigned char>(v >> 16); p[3] = static_cast<unsigned char>(v >> 24);
}

// One BLAKE2s node with the whole parameter block (RFC 7693 2.5, the BLAKE2 paper 2.8).
class node
{
public:
    // key_len: the key length of the parameter block; the key block itself is input by the caller
    void init(unsigned key_len, unsigned node_offset, unsigned node_depth, bool last_node) noexcept
    {
        // the parameter block: digest length, key length, fanout, depth | leaf length | node offset (48 bits:
        // the low 32 here, the high 16 in word 3) | node depth, inner length in word 3
        const uint_least32_t p0 = out_len | (uint_least32_t(key_len) << 8) | (uint_least32_t(parallelism) << 16) | (2u << 24);
        const uint_least32_t p3 = (uint_least32_t(node_depth) << 16) | (uint_least32_t(out_len) << 24);
        for (int i = 0; i < 8; ++i) h_[i] = iv[i];
        h_[0] ^= p0;
        h_[2] ^= node_offset;
        h_[3] ^= p3;
        t_ = 0;
        buflen_ = 0;
        last_node_ = last_node;
    }

    void update(const unsigned char* p, size_t n) noexcept
    {
        while (n) {
            // the last block is kept until final: it is compressed with the last-block flag
            if (buflen_ == block_len) {
                t_ += block_len;
                compress(buf_, false);
                buflen_ = 0;
            }
            size_t k = (std::min)(n, block_len - buflen_);
            std::memcpy(buf_ + buflen_, p, k);
            buflen_ += k;
            p += k;
            n -= k;
        }
    }

    void final(unsigned char* out) noexcept
    {
        t_ += buflen_;
        std::memset(buf_ + buflen_, 0, block_len - buflen_);
        compress(buf_, true);
        for (int i = 0; i < 8; ++i) store32(out + 4 * i, h_[i]);
    }

    void wipe() noexcept
    {
        volatile unsigned char* b = buf_;
        for (size_t i = 0; i < block_len; ++i) b[i] = 0;
    }

private:
    void compress(const unsigned char* block, bool last) noexcept
    {
        uint_least32_t m[16], v[16];
        for (int i = 0; i < 16; ++i) m[i] = load32(block + 4 * i);
        for (int i = 0; i < 8; ++i) { v[i] = h_[i]; v[i + 8] = iv[i]; }
        v[12] ^= static_cast<uint_least32_t>(t_ & 0xffffffff);
        v[13] ^= static_cast<uint_least32_t>(t_ >> 32);
        if (last) {
            v[14] ^= 0xffffffff;
            if (last_node_) v[15] ^= 0xffffffff;
        }
        auto g = [&v](int a, int b, int c, int d, uint_least32_t x, uint_least32_t y) {
            v[a] = (v[a] + v[b] + x) & 0xffffffff; v[d] = ror(v[d] ^ v[a], 16);
            v[c] = (v[c] + v[d]) & 0xffffffff;     v[b] = ror(v[b] ^ v[c], 12);
            v[a] = (v[a] + v[b] + y) & 0xffffffff; v[d] = ror(v[d] ^ v[a], 8);
            v[c] = (v[c] + v[d]) & 0xffffffff;     v[b] = ror(v[b] ^ v[c], 7);
        };
        for (int r = 0; r < 10; ++r) {
            const unsigned char* s = sigma[r];
            g(0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for (int i = 0; i < 8; ++i) h_[i] ^= v[i] ^ v[i + 8];
    }

    uint_least32_t h_[8];
    uint_least64_t t_;
    unsigned char buf_[block_len];
    size_t buflen_;
    bool last_node_;
};

// BLAKE2sp: the leaves take the 64-byte blocks of the input in turn (block k to leaf k mod 8).
class hasher
{
public:
    explicit hasher(std::span<const unsigned char> key = {})
    {
        if (key.size() > out_len) throw std::invalid_argument("blake2sp: the key is longer than 32 bytes");
        key_len_ = static_cast<unsigned>(key.size());
        if (key_len_) std::memcpy(key_, key.data(), key.size());
        reset();
    }

    ~hasher()
    {
        volatile unsigned char* k = key_;
        for (size_t i = 0; i < sizeof key_; ++i) k[i] = 0;
    }

    void reset() noexcept
    {
        for (unsigned i = 0; i < parallelism; ++i) {
            leaves_[i].init(key_len_, i, 0, i == parallelism - 1);
            if (key_len_) {
                unsigned char block[block_len] = {};
                std::memcpy(block, key_, key_len_);
                leaves_[i].update(block, block_len);
            }
        }
        pos_ = 0;
    }

    void update(const unsigned char* p, size_t n) noexcept
    {
        while (n) {
            const unsigned leaf = static_cast<unsigned>((pos_ / block_len) % parallelism);
            const size_t k = (std::min)(n, static_cast<size_t>(block_len - pos_ % block_len));
            leaves_[leaf].update(p, k);
            pos_ += k;
            p += k;
            n -= k;
        }
    }

    // the state is left finished: reset() before the next message
    void final(unsigned char* out) noexcept
    {
        node root;
        root.init(key_len_, 0, 1, true);
        unsigned char d[out_len];
        for (unsigned i = 0; i < parallelism; ++i) {
            leaves_[i].final(d);
            root.update(d, out_len);
        }
        root.final(out);
    }

private:
    node leaves_[parallelism];
    uint_least64_t pos_ = 0;
    unsigned char key_[out_len] = {};
    unsigned key_len_ = 0;
};

// Has the interface of a hash implementation for the digest pusher.
class blake2sp_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    template <typename QrkT>
    explicit blake2sp_impl(QrkT const& q) : h_{ q.key } {}

    static constexpr size_t digest_length() noexcept { return out_len; }
    std::span<digest_word_type> digest_span() noexcept { return { tag_, out_len }; }

    void input(const void* data, size_t len) noexcept { h_.update(static_cast<const unsigned char*>(data), len); }
    void finalize() noexcept { h_.final(tag_); }
    void reset() noexcept { h_.reset(); }

private:
    hasher h_;
    unsigned char tag_[out_len] = {};
};

}
