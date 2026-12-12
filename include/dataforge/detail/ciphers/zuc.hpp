/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// ZUC (GM/T 0001-2012, 3GPP 128-EEA3 / 128-EIA3) and ZUC-256 (the ZUC design team, 2018): a
// stream cipher of a 16-cell LFSR over GF(2^31 - 1), a bit reorganization and a nonlinear
// function F with two 32-bit memory cells; the output is a sequence of 32-bit words, written
// big-endian.
//
//   ZUC-128: key 16 bytes, IV 16 bytes; s_i = k_i || d_i || iv_i.
//   ZUC-256: key 32 bytes, IV 25 bytes (IV0..IV16 bytes, IV17..IV24 6-bit values) or the 23-byte
//            packing of GmSSL (the eight 6-bit values in 6 bytes, big-endian bit order); the
//            constants d depend on the use (keystream, a 32, 64 or 128-bit tag).
//   EEA3:    ZUC-128 with the IV made from COUNT, BEARER and DIRECTION.
//   EIA3:    the 32-bit MAC of 3GPP; ZUC-256 MAC: a 32, 64 or 128-bit tag.

#include <bit>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string>

namespace dataforge {

namespace zuc_detail {

inline constexpr std::uint8_t s0[256] = {
    0x3e, 0x72, 0x5b, 0x47, 0xca, 0xe0, 0x00, 0x33, 0x04, 0xd1, 0x54, 0x98, 0x09, 0xb9, 0x6d, 0xcb,
    0x7b, 0x1b, 0xf9, 0x32, 0xaf, 0x9d, 0x6a, 0xa5, 0xb8, 0x2d, 0xfc, 0x1d, 0x08, 0x53, 0x03, 0x90,
    0x4d, 0x4e, 0x84, 0x99, 0xe4, 0xce, 0xd9, 0x91, 0xdd, 0xb6, 0x85, 0x48, 0x8b, 0x29, 0x6e, 0xac,
    0xcd, 0xc1, 0xf8, 0x1e, 0x73, 0x43, 0x69, 0xc6, 0xb5, 0xbd, 0xfd, 0x39, 0x63, 0x20, 0xd4, 0x38,
    0x76, 0x7d, 0xb2, 0xa7, 0xcf, 0xed, 0x57, 0xc5, 0xf3, 0x2c, 0xbb, 0x14, 0x21, 0x06, 0x55, 0x9b,
    0xe3, 0xef, 0x5e, 0x31, 0x4f, 0x7f, 0x5a, 0xa4, 0x0d, 0x82, 0x51, 0x49, 0x5f, 0xba, 0x58, 0x1c,
    0x4a, 0x16, 0xd5, 0x17, 0xa8, 0x92, 0x24, 0x1f, 0x8c, 0xff, 0xd8, 0xae, 0x2e, 0x01, 0xd3, 0xad,
    0x3b, 0x4b, 0xda, 0x46, 0xeb, 0xc9, 0xde, 0x9a, 0x8f, 0x87, 0xd7, 0x3a, 0x80, 0x6f, 0x2f, 0xc8,
    0xb1, 0xb4, 0x37, 0xf7, 0x0a, 0x22, 0x13, 0x28, 0x7c, 0xcc, 0x3c, 0x89, 0xc7, 0xc3, 0x96, 0x56,
    0x07, 0xbf, 0x7e, 0xf0, 0x0b, 0x2b, 0x97, 0x52, 0x35, 0x41, 0x79, 0x61, 0xa6, 0x4c, 0x10, 0xfe,
    0xbc, 0x26, 0x95, 0x88, 0x8a, 0xb0, 0xa3, 0xfb, 0xc0, 0x18, 0x94, 0xf2, 0xe1, 0xe5, 0xe9, 0x5d,
    0xd0, 0xdc, 0x11, 0x66, 0x64, 0x5c, 0xec, 0x59, 0x42, 0x75, 0x12, 0xf5, 0x74, 0x9c, 0xaa, 0x23,
    0x0e, 0x86, 0xab, 0xbe, 0x2a, 0x02, 0xe7, 0x67, 0xe6, 0x44, 0xa2, 0x6c, 0xc2, 0x93, 0x9f, 0xf1,
    0xf6, 0xfa, 0x36, 0xd2, 0x50, 0x68, 0x9e, 0x62, 0x71, 0x15, 0x3d, 0xd6, 0x40, 0xc4, 0xe2, 0x0f,
    0x8e, 0x83, 0x77, 0x6b, 0x25, 0x05, 0x3f, 0x0c, 0x30, 0xea, 0x70, 0xb7, 0xa1, 0xe8, 0xa9, 0x65,
    0x8d, 0x27, 0x1a, 0xdb, 0x81, 0xb3, 0xa0, 0xf4, 0x45, 0x7a, 0x19, 0xdf, 0xee, 0x78, 0x34, 0x60,
};

inline constexpr std::uint8_t s1[256] = {
    0x55, 0xc2, 0x63, 0x71, 0x3b, 0xc8, 0x47, 0x86, 0x9f, 0x3c, 0xda, 0x5b, 0x29, 0xaa, 0xfd, 0x77,
    0x8c, 0xc5, 0x94, 0x0c, 0xa6, 0x1a, 0x13, 0x00, 0xe3, 0xa8, 0x16, 0x72, 0x40, 0xf9, 0xf8, 0x42,
    0x44, 0x26, 0x68, 0x96, 0x81, 0xd9, 0x45, 0x3e, 0x10, 0x76, 0xc6, 0xa7, 0x8b, 0x39, 0x43, 0xe1,
    0x3a, 0xb5, 0x56, 0x2a, 0xc0, 0x6d, 0xb3, 0x05, 0x22, 0x66, 0xbf, 0xdc, 0x0b, 0xfa, 0x62, 0x48,
    0xdd, 0x20, 0x11, 0x06, 0x36, 0xc9, 0xc1, 0xcf, 0xf6, 0x27, 0x52, 0xbb, 0x69, 0xf5, 0xd4, 0x87,
    0x7f, 0x84, 0x4c, 0xd2, 0x9c, 0x57, 0xa4, 0xbc, 0x4f, 0x9a, 0xdf, 0xfe, 0xd6, 0x8d, 0x7a, 0xeb,
    0x2b, 0x53, 0xd8, 0x5c, 0xa1, 0x14, 0x17, 0xfb, 0x23, 0xd5, 0x7d, 0x30, 0x67, 0x73, 0x08, 0x09,
    0xee, 0xb7, 0x70, 0x3f, 0x61, 0xb2, 0x19, 0x8e, 0x4e, 0xe5, 0x4b, 0x93, 0x8f, 0x5d, 0xdb, 0xa9,
    0xad, 0xf1, 0xae, 0x2e, 0xcb, 0x0d, 0xfc, 0xf4, 0x2d, 0x46, 0x6e, 0x1d, 0x97, 0xe8, 0xd1, 0xe9,
    0x4d, 0x37, 0xa5, 0x75, 0x5e, 0x83, 0x9e, 0xab, 0x82, 0x9d, 0xb9, 0x1c, 0xe0, 0xcd, 0x49, 0x89,
    0x01, 0xb6, 0xbd, 0x58, 0x24, 0xa2, 0x5f, 0x38, 0x78, 0x99, 0x15, 0x90, 0x50, 0xb8, 0x95, 0xe4,
    0xd0, 0x91, 0xc7, 0xce, 0xed, 0x0f, 0xb4, 0x6f, 0xa0, 0xcc, 0xf0, 0x02, 0x4a, 0x79, 0xc3, 0xde,
    0xa3, 0xef, 0xea, 0x51, 0xe6, 0x6b, 0x18, 0xec, 0x1b, 0x2c, 0x80, 0xf7, 0x74, 0xe7, 0xff, 0x21,
    0x5a, 0x6a, 0x54, 0x1e, 0x41, 0x31, 0x92, 0x35, 0xc4, 0x33, 0x07, 0x0a, 0xba, 0x7e, 0x0e, 0x34,
    0x88, 0xb1, 0x98, 0x7c, 0xf3, 0x3d, 0x60, 0x6c, 0x7b, 0xca, 0xd3, 0x1f, 0x32, 0x65, 0x04, 0x28,
    0x64, 0xbe, 0x85, 0x9b, 0x2f, 0x59, 0x8a, 0xd7, 0xb0, 0x25, 0xac, 0xaf, 0x12, 0x03, 0xe2, 0xf2,
};
// the 15-bit constants d_i of ZUC-128
inline constexpr std::uint16_t kd[16] = {
    0x44d7, 0x26bc, 0x626b, 0x135e, 0x5789, 0x35e2, 0x7135, 0x09af,
    0x4d78, 0x2f13, 0x6bc4, 0x1af1, 0x5e26, 0x3c4d, 0x789a, 0x47ac
};

// the 7-bit constants d_i of ZUC-256: the keystream, the 32-bit, 64-bit and 128-bit tags
inline constexpr std::uint8_t d256[4][16] = {
    { 0x22, 0x2f, 0x24, 0x2a, 0x6d, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30 },
    { 0x22, 0x2f, 0x25, 0x2a, 0x6d, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30 },
    { 0x23, 0x2f, 0x24, 0x2a, 0x6d, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30 },
    { 0x23, 0x2f, 0x25, 0x2a, 0x6d, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30 }
};

inline constexpr std::uint32_t rotl32(std::uint32_t x, int n) noexcept { return (x << n) | (x >> (32 - n)); }
inline constexpr std::uint32_t rotl31(std::uint32_t x, int n) noexcept { return ((x << n) | (x >> (31 - n))) & 0x7fffffffu; }

inline constexpr std::uint32_t l1(std::uint32_t x) noexcept { return x ^ rotl32(x, 2) ^ rotl32(x, 10) ^ rotl32(x, 18) ^ rotl32(x, 24); }
inline constexpr std::uint32_t l2(std::uint32_t x) noexcept { return x ^ rotl32(x, 8) ^ rotl32(x, 14) ^ rotl32(x, 22) ^ rotl32(x, 30); }

inline constexpr std::uint32_t sbox(std::uint32_t x) noexcept
{
    return (std::uint32_t(s0[x >> 24]) << 24) | (std::uint32_t(s1[(x >> 16) & 0xff]) << 16)
        | (std::uint32_t(s0[(x >> 8) & 0xff]) << 8) | s1[x & 0xff];
}

// the LFSR, R1 and R2
struct core
{
    std::uint32_t s[16];
    std::uint32_t r1, r2;

    // ZUC-128: key and IV of 16 bytes
    void load128(const unsigned char* k, const unsigned char* iv) noexcept
    {
        for (int i = 0; i < 16; ++i) {
            s[i] = (std::uint32_t(k[i]) << 23) | (std::uint32_t(kd[i]) << 8) | iv[i];
        }
        run_init();
    }

    // ZUC-256: key 32 bytes, iv 25 values (the last 8 of 6 bits), d one of d256
    void load256(const unsigned char* k, const unsigned char* iv, const std::uint8_t* d) noexcept
    {
        auto m = [](std::uint32_t a, std::uint32_t b, std::uint32_t c, std::uint32_t e) {
            return (a << 23) | (b << 16) | (c << 8) | e;
        };
        s[0]  = m(k[0],  d[0],            k[21], k[16]);
        s[1]  = m(k[1],  d[1],            k[22], k[17]);
        s[2]  = m(k[2],  d[2],            k[23], k[18]);
        s[3]  = m(k[3],  d[3],            k[24], k[19]);
        s[4]  = m(k[4],  d[4],            k[25], k[20]);
        s[5]  = m(iv[0], d[5] | iv[17],   k[5],  k[26]);
        s[6]  = m(iv[1], d[6] | iv[18],   k[6],  k[27]);
        s[7]  = m(iv[10], d[7] | iv[19],  k[7],  iv[2]);
        s[8]  = m(k[8],  d[8] | iv[20],   iv[3], iv[11]);
        s[9]  = m(k[9],  d[9] | iv[21],   iv[12], iv[4]);
        s[10] = m(iv[5], d[10] | iv[22],  k[10], k[28]);
        s[11] = m(k[11], d[11] | iv[23],  iv[6], iv[13]);
        s[12] = m(k[12], d[12] | iv[24],  iv[7], iv[14]);
        s[13] = m(k[13], d[13],           iv[15], iv[8]);
        s[14] = m(k[14], d[14] | (k[31] >> 4), iv[16], iv[9]);
        s[15] = m(k[15], d[15] | (k[31] & 0x0f), k[30], k[29]);
        run_init();
    }

    // the next keystream word
    std::uint32_t next() noexcept
    {
        const std::uint32_t x3 = ((s[2] & 0xffff) << 16) | (s[0] >> 15);
        const std::uint32_t z = x3 ^ f();
        shift(0);
        return z;
    }

private:
    // F(X0, X1, X2) of the bit reorganization; updates R1, R2
    std::uint32_t f() noexcept
    {
        const std::uint32_t x0 = ((s[15] & 0x7fff8000) << 1) | (s[14] & 0xffff);
        const std::uint32_t x1 = ((s[11] & 0xffff) << 16) | (s[9] >> 15);
        const std::uint32_t x2 = ((s[7] & 0xffff) << 16) | (s[5] >> 15);
        const std::uint32_t w = (x0 ^ r1) + r2;
        const std::uint32_t w1 = r1 + x1;
        const std::uint32_t w2 = r2 ^ x2;
        r1 = sbox(l1((w1 << 16) | (w2 >> 16)));
        r2 = sbox(l2((w2 << 16) | (w1 >> 16)));
        return w;
    }

    // the LFSR step with the input u (u = W >> 1 in the initialization, 0 in the work mode)
    void shift(std::uint32_t u) noexcept
    {
        std::uint64_t v = std::uint64_t(s[0]) + (std::uint64_t(s[0]) << 8) + (std::uint64_t(s[4]) << 20)
            + (std::uint64_t(s[10]) << 21) + (std::uint64_t(s[13]) << 17) + (std::uint64_t(s[15]) << 15) + u;
        v = (v & 0x7fffffff) + (v >> 31);
        v = (v & 0x7fffffff) + (v >> 31);
        std::uint32_t r = static_cast<std::uint32_t>(v);
        if (r == 0) r = 0x7fffffff; // 0 is represented as 2^31 - 1
        std::memmove(s, s + 1, 15 * sizeof(s[0]));
        s[15] = r;
    }

    void run_init() noexcept
    {
        r1 = r2 = 0;
        for (int i = 0; i < 32; ++i) shift(f() >> 1);
        (void)f();
        shift(0);
    }
};

// the 25 IV values of ZUC-256 from 25 bytes (the last 8 below 64) or the 23-byte packing
inline void unpack_iv256(std::span<const unsigned char> iv, unsigned char (&out)[25], const char* name)
{
    if (iv.size() == 25) {
        for (int i = 0; i < 25; ++i) {
            if (i >= 17 && iv[i] > 0x3f) {
                throw std::invalid_argument(std::string(name) + ": wrong IV, the bytes 17..24 of a 25-byte ZUC-256 IV are 6-bit values");
            }
            out[i] = iv[i];
        }
    } else if (iv.size() == 23) {
        std::memcpy(out, iv.data(), 17);
        const unsigned char* p = iv.data() + 17;
        for (int j = 0; j < 2; ++j, p += 3) {
            const std::uint32_t v = (std::uint32_t(p[0]) << 16) | (std::uint32_t(p[1]) << 8) | p[2];
            for (int i = 0; i < 4; ++i) out[17 + 4 * j + i] = static_cast<unsigned char>((v >> (18 - 6 * i)) & 0x3f);
        }
    } else {
        throw std::invalid_argument(std::string(name) + ": wrong IV size, 16 bytes (ZUC-128) or 25 or 23 bytes (ZUC-256) expected");
    }
}

// the IV of 128-EEA3
inline void eea3_iv(std::uint32_t count, unsigned bearer, unsigned direction, unsigned char (&iv)[16]) noexcept
{
    std::memset(iv, 0, 16);
    for (int i = 0; i < 4; ++i) iv[i] = iv[8 + i] = static_cast<unsigned char>(count >> (24 - 8 * i));
    iv[4] = iv[12] = static_cast<unsigned char>(((bearer << 1) | (direction & 1)) << 2);
}

// the IV of 128-EIA3
inline void eia3_iv(std::uint32_t count, unsigned bearer, unsigned direction, unsigned char (&iv)[16]) noexcept
{
    std::memset(iv, 0, 16);
    for (int i = 0; i < 4; ++i) iv[i] = iv[8 + i] = static_cast<unsigned char>(count >> (24 - 8 * i));
    iv[4] = iv[12] = static_cast<unsigned char>(bearer << 3);
    iv[8] ^= static_cast<unsigned char>((direction & 1) << 7);
    iv[14] = static_cast<unsigned char>((direction & 1) << 7);
}

inline void check_eea3_params(unsigned bearer, unsigned direction, const char* name)
{
    if (bearer > 31) throw std::invalid_argument(std::string(name) + ": wrong bearer, 5 bits expected");
    if (direction > 1) throw std::invalid_argument(std::string(name) + ": wrong direction, 0 or 1 expected");
}

// the initialized core of a quark: q.key, q.iv (empty for EEA3 / EIA3: then q.count, q.bearer,
// q.direction); d_index: 0 for the keystream, 1, 2, 3 for the 32, 64, 128-bit ZUC-256 tags
template <typename QrkT>
core make_core(QrkT const& q, bool mac, int d_index, const char* name)
{
    core c;
    if (q.derived) {
        if (q.key.size() != 16) throw std::invalid_argument(std::string(name) + ": wrong key size, 16 bytes expected");
        check_eea3_params(q.bearer, q.direction, name);
        unsigned char iv[16];
        if (mac) eia3_iv(q.count, q.bearer, q.direction, iv);
        else eea3_iv(q.count, q.bearer, q.direction, iv);
        c.load128(q.key.data(), iv);
    } else if (q.key.size() == 16) {
        if (q.iv.size() != 16) throw std::invalid_argument(std::string(name) + ": wrong IV size, 16 bytes expected for a 16-byte key");
        c.load128(q.key.data(), q.iv.data());
    } else if (q.key.size() == 32) {
        unsigned char iv[25];
        unpack_iv256(q.iv, iv, name);
        c.load256(q.key.data(), iv, d256[d_index]);
    } else {
        throw std::invalid_argument(std::string(name) + ": wrong key size, 16 (ZUC-128) or 32 bytes (ZUC-256) expected");
    }
    return c;
}

}

// the keystream of ZUC-128, ZUC-256 and EEA3 for stream_cipher_converter
class zuc_keystream
{
public:
    static constexpr size_t block_size = 16;
    static constexpr const char* reuse_error =
        "zuc: key or IV reuse, create a new quark with a fresh IV to encrypt another message";

    template <typename QrkT>
    void init(QrkT const& q)
    {
        init_ = zuc_detail::make_core(q, false, 0, "zuc");
        s_ = init_;
    }

    void reset() noexcept { s_ = init_; }

    const char* next_block(unsigned char* out) noexcept
    {
        for (int i = 0; i < 4; ++i) {
            const std::uint32_t z = s_.next();
            out[4 * i] = static_cast<unsigned char>(z >> 24);
            out[4 * i + 1] = static_cast<unsigned char>(z >> 16);
            out[4 * i + 2] = static_cast<unsigned char>(z >> 8);
            out[4 * i + 3] = static_cast<unsigned char>(z);
        }
        return nullptr;
    }

private:
    zuc_detail::core init_{}, s_{};
};

// the MAC of 128-EIA3 (a 32-bit tag) and of ZUC-256 (32, 64 or 128 bits); the message bits are
// read most significant first
class zuc_mac_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::big; }
    using digest_word_type = std::uint32_t;
    static constexpr size_t digest_word_bit_count = 32;

    template <typename QrkT>
    explicit zuc_mac_impl(QrkT const& q)
    {
        zuc256_ = !q.derived && q.key.size() == 32;
        if (zuc256_) {
            if (q.tag_size != 4 && q.tag_size != 8 && q.tag_size != 16) {
                throw std::invalid_argument("zuc_mac: wrong tag size, 4, 8 or 16 bytes expected for ZUC-256");
            }
        } else if (q.tag_size != 4) {
            throw std::invalid_argument("zuc_mac: wrong tag size, 4 bytes expected for ZUC-128 (EIA3)");
        }
        n_ = static_cast<int>(q.tag_size / 4);
        const int d_index = n_ == 1 ? 1 : (n_ == 2 ? 2 : 3);
        init_.c = zuc_detail::make_core(q, true, d_index, "zuc_mac");
        if (zuc256_) {
            for (int j = 0; j < n_; ++j) init_.t[j] = init_.c.next();
            for (int j = 0; j < n_; ++j) init_.w[j] = init_.c.next();
        } else {
            init_.w[0] = init_.c.next();
        }
        s_ = init_;
    }

    size_t digest_length() const noexcept { return 4 * static_cast<size_t>(n_); }

    std::span<digest_word_type> digest_span() noexcept { return { s_.t, static_cast<size_t>(n_) }; }

    void reset() noexcept { s_ = init_; }

    void input(const void* vdata, size_t len) noexcept
    {
        const auto* p = static_cast<const unsigned char*>(vdata);
        while (len) {
            s_.buf[s_.buflen++] = *p++;
            --len;
            if (s_.buflen == 4) {
                const std::uint32_t m = (std::uint32_t(s_.buf[0]) << 24) | (std::uint32_t(s_.buf[1]) << 16)
                    | (std::uint32_t(s_.buf[2]) << 8) | s_.buf[3];
                absorb(m, 32);
                s_.buflen = 0;
            }
        }
    }

    void finalize() noexcept { finalize_bits(0, 0); }

    // the end of a message whose length is not a multiple of 8: the nbits (< 8) high bits of last
    void finalize_bits(unsigned char last, unsigned nbits) noexcept
    {
        unsigned bits = 8 * s_.buflen + nbits;
        if (bits) {
            std::uint32_t m = 0;
            for (unsigned i = 0; i < s_.buflen; ++i) m |= std::uint32_t(s_.buf[i]) << (24 - 8 * i);
            if (nbits) m |= std::uint32_t(last & static_cast<unsigned char>(0xff00u >> nbits)) << (24 - 8 * s_.buflen);
            absorb(m, bits);
        }
        for (int j = 0; j < n_; ++j) s_.t[j] ^= s_.w[j];
        if (!zuc256_) s_.t[0] ^= s_.c.next();
        s_.buflen = 0;
    }

private:
    // the bits of m from the most significant; fetches the next keystream word first
    void absorb(std::uint32_t m, unsigned bits) noexcept
    {
        s_.w[n_] = s_.c.next();
        for (unsigned i = 0; i < bits; ++i, m <<= 1) {
            if (m & 0x80000000u) {
                for (int j = 0; j < n_; ++j) s_.t[j] ^= s_.w[j];
            }
            for (int j = 0; j < n_; ++j) s_.w[j] = (s_.w[j] << 1) | (s_.w[j + 1] >> 31);
            s_.w[n_] <<= 1;
        }
    }

    struct state
    {
        zuc_detail::core c{};
        std::uint32_t t[4] = {};  // the tag
        std::uint32_t w[5] = {};  // the keystream window of n words and the next word
        unsigned char buf[4] = {};
        unsigned buflen = 0;
    };

    state init_, s_;
    int n_ = 1;
    bool zuc256_ = false;
};

}
