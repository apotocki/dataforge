/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// HC-128 and HC-256 (Hongjun Wu; eSTREAM software portfolio): two secret tables P and Q of 512
// (1024) 32-bit words updated one word per step; the keystream words little-endian. HC-128 reads the
// key and the IV as little-endian words, HC-256 as its reference code does (see init()).
//
// HC-128: key 16 bytes, IV 16 bytes. W_i = K_i, IV_{i-8}, f2(W_{i-2}) + W_{i-7} + f1(W_{i-15}) + W_{i-16} + i;
//   P = W_256.., Q = W_768..; 1024 steps with the output fed back into the tables.
//   step j (P half): P[j] += g1(P[j-3], P[j-10], P[j-511]); s = h1(P[j-12]) ^ P[j]
//   g1(x, y, z) = (x >>> 10 ^ z >>> 23) + y >>> 8, h1(x) = Q[x0] + Q[256 + x2] (Q the same with <<< and P)
// HC-256: key 32 bytes, IV 32 bytes. W up to 2560 words, P = W_512.., Q = W_1536.., 4096 steps.
//   step j (P half): P[j] += P[j-10] + (P[j-3] >>> 10 ^ P[j-1023] >>> 23) + Q[(P[j-3] ^ P[j-1023]) mod 1024];
//   s = h1(P[j-12]) ^ P[j], h1(x) = Q[x0] + Q[256 + x1] + Q[512 + x2] + Q[768 + x3]

#include <bit>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <stdexcept>
#include <vector>

namespace dataforge {

namespace hc_detail {

inline std::uint32_t f1(std::uint32_t x) noexcept { return std::rotr(x, 7) ^ std::rotr(x, 18) ^ (x >> 3); }
inline std::uint32_t f2(std::uint32_t x) noexcept { return std::rotr(x, 17) ^ std::rotr(x, 19) ^ (x >> 10); }

inline std::uint32_t load_le32(const unsigned char* p) noexcept
{
    return std::uint32_t(p[0]) | (std::uint32_t(p[1]) << 8) | (std::uint32_t(p[2]) << 16) | (std::uint32_t(p[3]) << 24);
}

inline void store_le32(unsigned char* p, std::uint32_t v) noexcept
{
    p[0] = static_cast<unsigned char>(v); p[1] = static_cast<unsigned char>(v >> 8);
    p[2] = static_cast<unsigned char>(v >> 16); p[3] = static_cast<unsigned char>(v >> 24);
}

// the tables and the step counter: copied whole to restart the keystream
template <size_t N>
struct state
{
    std::uint32_t p[N], q[N];
    unsigned int i;
};

}

class hc128_keystream
{
    using state_t = hc_detail::state<512>;

public:
    static constexpr size_t block_size = 64;
    static constexpr const char* reuse_error =
        "hc128: IV reuse, create a new quark with a fresh IV to encrypt another message";

    template <typename QrkT>
    void init(QrkT const& q)
    {
        using namespace hc_detail;
        if (q.key.size() != 16) throw std::invalid_argument("hc128: wrong key size, 16 bytes expected");
        if (q.iv.size() != 16) throw std::invalid_argument("hc128: wrong IV size, 16 bytes expected");
        std::vector<std::uint32_t> w(1280);
        for (unsigned int i = 0; i < 8; ++i) {
            w[i] = load_le32(q.key.data() + 4 * (i % 4));
            w[i + 8] = load_le32(q.iv.data() + 4 * (i % 4));
        }
        for (unsigned int i = 16; i < 1280; ++i) w[i] = f2(w[i - 2]) + w[i - 7] + f1(w[i - 15]) + w[i - 16] + i;
        state_t& s = *st_;
        for (unsigned int i = 0; i < 512; ++i) {
            s.p[i] = w[i + 256];
            s.q[i] = w[i + 768];
        }
        // 1024 steps, the output fed back
        for (unsigned int j = 0; j < 512; ++j) s.p[j] = (s.p[j] + g1(s.p, j)) ^ h1(s, s.p[(j - 12) & 511]);
        for (unsigned int j = 0; j < 512; ++j) s.q[j] = (s.q[j] + g2(s.q, j)) ^ h2(s, s.q[(j - 12) & 511]);
        s.i = 0;
        *init_ = s;
        std::memset(w.data(), 0, w.size() * sizeof(std::uint32_t));
    }

    void reset() noexcept { *st_ = *init_; }

    const char* next_block(unsigned char* out) noexcept
    {
        state_t& s = *st_;
        for (unsigned int k = 0; k < 16; ++k) {
            const unsigned int j = s.i & 511;
            std::uint32_t z;
            if ((s.i & 1023) < 512) {
                s.p[j] += g1(s.p, j);
                z = h1(s, s.p[(j - 12) & 511]) ^ s.p[j];
            } else {
                s.q[j] += g2(s.q, j);
                z = h2(s, s.q[(j - 12) & 511]) ^ s.q[j];
            }
            s.i = (s.i + 1) & 1023;
            hc_detail::store_le32(out + 4 * k, z);
        }
        return nullptr;
    }

private:
    static std::uint32_t g1(const std::uint32_t* t, unsigned int j) noexcept
    {
        return (std::rotr(t[(j - 3) & 511], 10) ^ std::rotr(t[(j - 511) & 511], 23)) + std::rotr(t[(j - 10) & 511], 8);
    }

    static std::uint32_t g2(const std::uint32_t* t, unsigned int j) noexcept
    {
        return (std::rotl(t[(j - 3) & 511], 10) ^ std::rotl(t[(j - 511) & 511], 23)) + std::rotl(t[(j - 10) & 511], 8);
    }

    static std::uint32_t h1(state_t const& s, std::uint32_t x) noexcept { return s.q[x & 0xff] + s.q[256 + ((x >> 16) & 0xff)]; }
    static std::uint32_t h2(state_t const& s, std::uint32_t x) noexcept { return s.p[x & 0xff] + s.p[256 + ((x >> 16) & 0xff)]; }

    std::unique_ptr<state_t> st_ = std::make_unique<state_t>();
    std::unique_ptr<state_t> init_ = std::make_unique<state_t>();
};

class hc256_keystream
{
    using state_t = hc_detail::state<1024>;

public:
    static constexpr size_t block_size = 64;
    static constexpr const char* reuse_error =
        "hc256: IV reuse, create a new quark with a fresh IV to encrypt another message";

    template <typename QrkT>
    void init(QrkT const& q)
    {
        using namespace hc_detail;
        if (q.key.size() != 32) throw std::invalid_argument("hc256: wrong key size, 32 bytes expected");
        if (q.iv.size() != 32) throw std::invalid_argument("hc256: wrong IV size, 32 bytes expected");
        std::vector<std::uint32_t> w(2560);
        // the words of the key and the IV as the eSTREAM reference code builds them: for each byte
        // w = (w | byte) <<< 8, which gives b0 | b3 << 8 | b2 << 16 | b1 << 24
        for (unsigned int i = 0; i < 32; ++i) {
            w[i / 4] = std::rotl(std::uint32_t(w[i / 4] | q.key[i]), 8);
            w[8 + i / 4] = std::rotl(std::uint32_t(w[8 + i / 4] | q.iv[i]), 8);
        }
        for (unsigned int i = 16; i < 2560; ++i) w[i] = f2(w[i - 2]) + w[i - 7] + f1(w[i - 15]) + w[i - 16] + i;
        state_t& s = *st_;
        for (unsigned int i = 0; i < 1024; ++i) {
            s.p[i] = w[i + 512];
            s.q[i] = w[i + 1536];
        }
        s.i = 0;
        for (unsigned int i = 0; i < 4096; ++i) (void)step(s);
        *init_ = s;
        std::memset(w.data(), 0, w.size() * sizeof(std::uint32_t));
    }

    void reset() noexcept { *st_ = *init_; }

    const char* next_block(unsigned char* out) noexcept
    {
        for (unsigned int k = 0; k < 16; ++k) hc_detail::store_le32(out + 4 * k, step(*st_));
        return nullptr;
    }

private:
    static std::uint32_t step(state_t& s) noexcept
    {
        const unsigned int j = s.i & 1023;
        const unsigned int j3 = (j - 3) & 1023, j10 = (j - 10) & 1023, j12 = (j - 12) & 1023, j1023 = (j - 1023) & 1023;
        std::uint32_t z;
        if (s.i < 1024) {
            s.p[j] += s.p[j10] + (std::rotr(s.p[j3], 10) ^ std::rotr(s.p[j1023], 23)) + s.q[(s.p[j3] ^ s.p[j1023]) & 1023];
            z = h(s.q, s.p[j12]) ^ s.p[j];
        } else {
            s.q[j] += s.q[j10] + (std::rotr(s.q[j3], 10) ^ std::rotr(s.q[j1023], 23)) + s.p[(s.q[j3] ^ s.q[j1023]) & 1023];
            z = h(s.p, s.q[j12]) ^ s.q[j];
        }
        s.i = (s.i + 1) & 2047;
        return z;
    }

    static std::uint32_t h(const std::uint32_t* t, std::uint32_t x) noexcept
    {
        return t[x & 0xff] + t[256 + ((x >> 8) & 0xff)] + t[512 + ((x >> 16) & 0xff)] + t[768 + (x >> 24)];
    }

    std::unique_ptr<state_t> st_ = std::make_unique<state_t>();
    std::unique_ptr<state_t> init_ = std::make_unique<state_t>();
};

}
