/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// BLAKE3 (O'Connor, Aumasson, Neves, Wilcox-O'Hearn, 2020), as its reference implementation:
// 1024-byte chunks of 64-byte blocks compressed by the BLAKE2s-like function (7 rounds), the chunk
// chaining values merged into a binary tree; the root node is compressed again with increasing
// counters for an output of any length. Three modes: hash, keyed_hash (a 32-byte key instead of
// the IV), derive_key (the context string hashed into a key, then the key material with it).
// A portable implementation: one chunk at a time, no SIMD.

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <vector>

#include "../quarks.hpp"

namespace dataforge {

enum class blake3_mode { hash, keyed_hash, derive_key };

namespace blake3_detail {

inline constexpr uint_least32_t iv[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

enum : uint_least32_t {
    chunk_start = 1, chunk_end = 2, parent = 4, root = 8, keyed_hash = 16, derive_key_context = 32, derive_key_material = 64
};

constexpr size_t block_len = 64;
constexpr size_t chunk_len = 1024;

inline uint_least32_t ror(uint_least32_t v, int n) noexcept { return ((v >> n) | (v << (32 - n))) & 0xffffffff; }

inline uint_least32_t load32(const unsigned char* p) noexcept
{
    return uint_least32_t(p[0]) | (uint_least32_t(p[1]) << 8) | (uint_least32_t(p[2]) << 16) | (uint_least32_t(p[3]) << 24);
}

inline void g(uint_least32_t* s, int a, int b, int c, int d, uint_least32_t mx, uint_least32_t my) noexcept
{
    s[a] = (s[a] + s[b] + mx) & 0xffffffff; s[d] = ror(s[d] ^ s[a], 16);
    s[c] = (s[c] + s[d]) & 0xffffffff;      s[b] = ror(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b] + my) & 0xffffffff; s[d] = ror(s[d] ^ s[a], 8);
    s[c] = (s[c] + s[d]) & 0xffffffff;      s[b] = ror(s[b] ^ s[c], 7);
}

// the 16 output words
inline void compress(const uint_least32_t* cv, const uint_least32_t* block, uint_least64_t counter, uint_least32_t len,
    uint_least32_t flags, uint_least32_t* out) noexcept
{
    static constexpr unsigned char perm[16] = { 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8 };
    uint_least32_t s[16] = {
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], iv[0], iv[1], iv[2], iv[3],
        static_cast<uint_least32_t>(counter & 0xffffffff), static_cast<uint_least32_t>(counter >> 32), len, flags
    };
    uint_least32_t m[16], t[16];
    std::memcpy(m, block, sizeof m);
    for (int r = 0; r < 7; ++r) {
        g(s, 0, 4, 8, 12, m[0], m[1]);
        g(s, 1, 5, 9, 13, m[2], m[3]);
        g(s, 2, 6, 10, 14, m[4], m[5]);
        g(s, 3, 7, 11, 15, m[6], m[7]);
        g(s, 0, 5, 10, 15, m[8], m[9]);
        g(s, 1, 6, 11, 12, m[10], m[11]);
        g(s, 2, 7, 8, 13, m[12], m[13]);
        g(s, 3, 4, 9, 14, m[14], m[15]);
        if (r < 6) {
            for (int i = 0; i < 16; ++i) t[i] = m[perm[i]];
            std::memcpy(m, t, sizeof m);
        }
    }
    for (int i = 0; i < 8; ++i) {
        out[i] = s[i] ^ s[i + 8];
        out[i + 8] = s[i + 8] ^ cv[i];
    }
}

// the input of a compression whose result is not known yet: a chunk end or a parent node
struct output
{
    uint_least32_t cv[8];
    uint_least32_t block[16];
    uint_least64_t counter;
    uint_least32_t len;
    uint_least32_t flags;

    void chaining_value(uint_least32_t* r) const noexcept
    {
        uint_least32_t w[16];
        compress(cv, block, counter, len, flags, w);
        std::memcpy(r, w, 32);
    }

    // the root: blocks of 64 bytes with the counter 0, 1, ...
    void root_bytes(unsigned char* out, size_t n) const noexcept
    {
        for (uint_least64_t c = 0; n; ++c) {
            uint_least32_t w[16];
            compress(cv, block, c, len, flags | root, w);
            const size_t k = (std::min)(n, block_len);
            for (size_t i = 0; i < k; ++i) out[i] = static_cast<unsigned char>(w[i / 4] >> (8 * (i % 4)));
            out += k;
            n -= k;
        }
    }
};

class hasher
{
public:
    hasher() noexcept = default;

    hasher(const uint_least32_t* key, uint_least32_t flags) noexcept
        : flags_{ flags }
    {
        std::memcpy(key_, key, sizeof key_);
        reset();
    }

    void reset() noexcept
    {
        std::memcpy(cv_, key_, sizeof cv_);
        chunk_counter_ = 0;
        buf_len_ = 0;
        blocks_compressed_ = 0;
        stack_len_ = 0;
    }

    void update(const unsigned char* p, size_t n) noexcept
    {
        while (n) {
            if (chunk_bytes() == chunk_len) {
                // the chunk is complete and more input follows: its chaining value into the tree
                uint_least32_t cv[8];
                chunk_output().chaining_value(cv);
                add_chunk_cv(cv, chunk_counter_ + 1);
                ++chunk_counter_;
                std::memcpy(cv_, key_, sizeof cv_);
                buf_len_ = 0;
                blocks_compressed_ = 0;
            }
            // compress a full block only when more input follows: the last one is the chunk end
            if (buf_len_ == block_len) {
                uint_least32_t w[16], words[16];
                load_block(words);
                compress(cv_, words, chunk_counter_, block_len, flags_ | start_flag(), w);
                std::memcpy(cv_, w, sizeof cv_);
                ++blocks_compressed_;
                buf_len_ = 0;
            }
            const size_t k = (std::min)(n, block_len - buf_len_);
            std::memcpy(buf_ + buf_len_, p, k);
            buf_len_ += k;
            p += k;
            n -= k;
        }
    }

    void finalize(unsigned char* out, size_t n) const noexcept
    {
        output o = chunk_output();
        for (size_t i = stack_len_; i > 0; --i) {
            uint_least32_t right[8];
            o.chaining_value(right);
            o = parent_output(stack_[i - 1], right);
        }
        o.root_bytes(out, n);
    }

private:
    size_t chunk_bytes() const noexcept { return blocks_compressed_ * block_len + buf_len_; }
    uint_least32_t start_flag() const noexcept { return blocks_compressed_ ? 0u : static_cast<uint_least32_t>(chunk_start); }

    void load_block(uint_least32_t* words) const noexcept
    {
        unsigned char b[block_len] = {};
        std::memcpy(b, buf_, buf_len_);
        for (int i = 0; i < 16; ++i) words[i] = load32(b + 4 * i);
    }

    output chunk_output() const noexcept
    {
        output o;
        std::memcpy(o.cv, cv_, sizeof o.cv);
        load_block(o.block);
        o.counter = chunk_counter_;
        o.len = static_cast<uint_least32_t>(buf_len_);
        o.flags = flags_ | start_flag() | chunk_end;
        return o;
    }

    output parent_output(const uint_least32_t* left, const uint_least32_t* right) const noexcept
    {
        output o;
        std::memcpy(o.cv, key_, sizeof o.cv);
        std::memcpy(o.block, left, 32);
        std::memcpy(o.block + 8, right, 32);
        o.counter = 0;
        o.len = block_len;
        o.flags = flags_ | parent;
        return o;
    }

    // a completed subtree of 2^k chunks merges with the one on the stack: as many merges as
    // trailing zero bits in the total number of chunks
    void add_chunk_cv(const uint_least32_t* cv, uint_least64_t total) noexcept
    {
        uint_least32_t c[8];
        std::memcpy(c, cv, sizeof c);
        while (!(total & 1)) {
            parent_output(stack_[--stack_len_], c).chaining_value(c);
            total >>= 1;
        }
        std::memcpy(stack_[stack_len_++], c, sizeof c);
    }

    uint_least32_t key_[8] = {};
    uint_least32_t flags_ = 0;
    uint_least32_t cv_[8] = {};
    uint_least64_t chunk_counter_ = 0;
    unsigned char buf_[block_len] = {};
    size_t buf_len_ = 0;
    size_t blocks_compressed_ = 0;
    uint_least32_t stack_[54][8] = {}; // 2^54 chunks is the largest input
    size_t stack_len_ = 0;
};

// Has the interface of a hash implementation for the digest pusher; the key, or the context
// string of derive_key, is processed when it is made.
class blake3_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    template <typename QrkT>
    explicit blake3_impl(QrkT const& q)
        : size_{ q.size }
    {
        if (!size_) throw std::invalid_argument("blake3: the output size must be positive");
        uint_least32_t k[8];
        switch (q.mode) {
        case blake3_mode::hash:
            h_ = hasher{ iv, 0 };
            break;
        case blake3_mode::keyed_hash:
            if (q.key.size() != 32) throw std::invalid_argument("blake3: wrong key size, 32 bytes expected");
            for (int i = 0; i < 8; ++i) k[i] = load32(q.key.data() + 4 * i);
            h_ = hasher{ k, keyed_hash };
            break;
        case blake3_mode::derive_key: {
            hasher ctx{ iv, derive_key_context };
            ctx.update(q.key.data(), q.key.size());
            unsigned char ck[32];
            ctx.finalize(ck, 32);
            for (int i = 0; i < 8; ++i) k[i] = load32(ck + 4 * i);
            h_ = hasher{ k, derive_key_material };
            std::memset(ck, 0, sizeof ck);
            break;
        }
        }
        std::memset(k, 0, sizeof k);
        tag_.resize(size_);
    }

    size_t digest_length() const noexcept { return size_; }
    std::span<digest_word_type> digest_span() noexcept { return { tag_.data(), size_ }; }

    void input(const void* data, size_t len) noexcept { h_.update(static_cast<const unsigned char*>(data), len); }
    void finalize() noexcept { h_.finalize(tag_.data(), size_); }
    void reset() noexcept { h_.reset(); }

private:
    hasher h_;
    size_t size_;
    std::vector<unsigned char> tag_;
};

}}
