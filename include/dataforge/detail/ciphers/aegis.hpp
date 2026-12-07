/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// AEGIS-128L and AEGIS-256 (draft-irtf-cfrg-aegis-aead): the policy for aead_stream_cipher.
// The state is 8 (128L) or 6 (256) AES blocks updated with the AES round function; the input
// block is 32 (128L) or 16 (256) bytes. The last partial block is zero-padded; the tag is 16 or
// 32 bytes.
//
// The AES round here uses lookup tables indexed by the state (as the AES implementation of the
// library): it is not protected against cache-timing attacks.

#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>

#include "../utility/aead_block_cipher.hpp" // aead_detail::equal_tags, aead_stream_cipher
#include "aes.hpp"                          // aes_detail::sbox

namespace dataforge {

namespace aegis_detail {

// an AES block: 16 bytes in little-endian words (its own type, so that the operators below are
// found by argument-dependent lookup)
struct block
{
    uint_least32_t w[4];

    uint_least32_t& operator[](int i) noexcept { return w[i]; }
    uint_least32_t operator[](int i) const noexcept { return w[i]; }
};

struct tables
{
    uint_least32_t te[4][256];

    tables() noexcept
    {
        for (unsigned int x = 0; x < 256; ++x) {
            const uint_least32_t s = aes_detail::sbox[x / 16][x % 16];
            const uint_least32_t s2 = ((s << 1) ^ ((s & 0x80) ? 0x1b : 0)) & 0xff;
            const uint_least32_t s3 = s2 ^ s;
            // the column (2s, s, s, 3s), byte 0 first; the others are its rotations
            const uint_least32_t t = s2 | (s << 8) | (s << 16) | (s3 << 24);
            te[0][x] = t;
            te[1][x] = ((t << 8) | (t >> 24)) & 0xffffffff;
            te[2][x] = ((t << 16) | (t >> 16)) & 0xffffffff;
            te[3][x] = ((t << 24) | (t >> 8)) & 0xffffffff;
        }
    }
};

inline tables const& get_tables() noexcept
{
    static const tables t;
    return t;
}

// AESRound(in, rk) = MixColumns(ShiftRows(SubBytes(in))) ^ rk
inline block aes_round(block const& in, block const& rk) noexcept
{
    auto const& t = get_tables().te;
    block out;
    for (int c = 0; c < 4; ++c) {
        out[c] = t[0][in[c] & 0xff]
            ^ t[1][(in[(c + 1) & 3] >> 8) & 0xff]
            ^ t[2][(in[(c + 2) & 3] >> 16) & 0xff]
            ^ t[3][(in[(c + 3) & 3] >> 24) & 0xff]
            ^ rk[c];
    }
    return out;
}

inline block load(const unsigned char* p) noexcept
{
    block b;
    for (int i = 0; i < 4; ++i) {
        b[i] = uint_least32_t(p[4 * i]) | (uint_least32_t(p[4 * i + 1]) << 8) | (uint_least32_t(p[4 * i + 2]) << 16) | (uint_least32_t(p[4 * i + 3]) << 24);
    }
    return b;
}

inline void store(unsigned char* p, block const& b) noexcept
{
    for (int i = 0; i < 4; ++i) {
        for (int k = 0; k < 4; ++k) p[4 * i + k] = static_cast<unsigned char>(b[i] >> (8 * k));
    }
}

inline block operator^(block const& a, block const& b) noexcept
{
    return { a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3] };
}

inline block operator&(block const& a, block const& b) noexcept
{
    return { a[0] & b[0], a[1] & b[1], a[2] & b[2], a[3] & b[3] };
}

inline constexpr unsigned char c0_bytes[16] = { 0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62 };
inline constexpr unsigned char c1_bytes[16] = { 0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd };

}

// L128: AEGIS-128L (a 16-byte key and nonce, 8 blocks, a 32-byte rate); else AEGIS-256 (a 32-byte
// key and nonce, 6 blocks, a 16-byte rate)
template <bool L128>
class aegis_policy
{
    using block = aegis_detail::block;
    static constexpr size_t nblocks = L128 ? 8 : 6;
    static constexpr size_t key_size = L128 ? 16 : 32;

public:
    static constexpr size_t block_size = L128 ? 32 : 16;
    static constexpr size_t max_tag_size = 32;
    static constexpr const char* name = L128 ? "AEGIS-128L" : "AEGIS-256";
    static constexpr const char* iv_reuse_error = L128
        ? "aegis-128l: nonce reuse, create a new quark with a fresh nonce to encrypt another message"
        : "aegis-256: nonce reuse, create a new quark with a fresh nonce to encrypt another message";

    ~aegis_policy()
    {
        volatile unsigned char* p = reinterpret_cast<volatile unsigned char*>(this);
        for (size_t i = 0; i < sizeof *this; ++i) p[i] = 0;
    }

    // q.key, q.nonce (16 bytes for 128L, 32 for 256), q.aad, q.tag_size (16 or 32): read here
    template <typename QrkT>
    void init(QrkT const& q)
    {
        using namespace aegis_detail;
        if (q.key.size() != key_size) {
            throw std::invalid_argument(L128 ? "aegis-128l: wrong key size, 16 bytes expected" : "aegis-256: wrong key size, 32 bytes expected");
        }
        if (q.nonce.size() != key_size) {
            throw std::invalid_argument(L128 ? "aegis-128l: wrong nonce size, 16 bytes expected" : "aegis-256: wrong nonce size, 32 bytes expected");
        }
        if (q.tag_size != 16 && q.tag_size != 32) {
            throw std::invalid_argument(L128 ? "aegis-128l: wrong tag size, 16 or 32 bytes expected" : "aegis-256: wrong tag size, 16 or 32 bytes expected");
        }
        tag_size_ = q.tag_size;
        const block c0 = load(c0_bytes), c1 = load(c1_bytes);
        block* s = s_;
        if constexpr (L128) {
            const block k = load(q.key.data()), n = load(q.nonce.data());
            s[0] = k ^ n; s[1] = c1; s[2] = c0; s[3] = c1;
            s[4] = k ^ n; s[5] = k ^ c0; s[6] = k ^ c1; s[7] = k ^ c0;
            for (int i = 0; i < 10; ++i) update(n, k);
        } else {
            const block k0 = load(q.key.data()), k1 = load(q.key.data() + 16);
            const block n0 = load(q.nonce.data()), n1 = load(q.nonce.data() + 16);
            s[0] = k0 ^ n0; s[1] = k1 ^ n1; s[2] = c1; s[3] = c0; s[4] = k0 ^ c0; s[5] = k1 ^ c1;
            for (int i = 0; i < 4; ++i) {
                update(k0); update(k1); update(k0 ^ n0); update(k1 ^ n1);
            }
        }

        // the associated data, zero-padded to the rate
        const unsigned char* a = q.aad.data();
        size_t n = q.aad.size();
        for (; n >= block_size; a += block_size, n -= block_size) absorb(a);
        if (n) {
            unsigned char b[block_size] = {};
            std::memcpy(b, a, n);
            absorb(b);
        }
        aad_bytes_ = q.aad.size();
        std::memcpy(s0_, s_, sizeof s_);
        reset();
    }

    size_t tag_size() const noexcept { return tag_size_; }

    void reset() noexcept
    {
        std::memcpy(s_, s0_, sizeof s_);
        msg_bytes_ = 0;
    }

    template <typename CipherT>
    const char* encrypt_block(CipherT&, const unsigned char* in, unsigned char* out) noexcept
    {
        enc(in, out);
        msg_bytes_ += block_size;
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt_block(CipherT&, const unsigned char* in, unsigned char* out) noexcept
    {
        dec(in, out);
        msg_bytes_ += block_size;
        return nullptr;
    }

    // n < block_size bytes, then the tag
    template <typename CipherT>
    const char* finalize_encryption(CipherT&, const unsigned char* in, size_t n, unsigned char* out) noexcept
    {
        if (n) {
            unsigned char b[block_size] = {}, c[block_size];
            std::memcpy(b, in, n);
            enc(b, c);
            std::memcpy(out, c, n);
            msg_bytes_ += n;
        }
        finalize(out + n);
        return nullptr;
    }

    template <typename CipherT>
    const char* finalize_decryption(CipherT&, const unsigned char* in, size_t n, const unsigned char* tag, unsigned char* out) noexcept
    {
        unsigned char p[block_size] = {};
        if (n) {
            dec_partial(in, n, p);
            msg_bytes_ += n;
        }
        unsigned char expected[32];
        finalize(expected);
        const bool ok = aead_detail::equal_tags(expected, tag, tag_size_);
        if (ok) std::memcpy(out, p, n);
        std::memset(p, 0, sizeof p);
        return ok ? nullptr : "authentication failed";
    }

private:
    // L128: Update(M0, M1)
    void update(block const& m0, block const& m1) noexcept
    {
        using aegis_detail::aes_round;
        block* s = s_;
        const block t7 = s[7];
        s[7] = aes_round(s[6], s[7]);
        s[6] = aes_round(s[5], s[6]);
        s[5] = aes_round(s[4], s[5]);
        s[4] = aes_round(s[3], s[4] ^ m1);
        s[3] = aes_round(s[2], s[3]);
        s[2] = aes_round(s[1], s[2]);
        s[1] = aes_round(s[0], s[1]);
        s[0] = aes_round(t7, s[0] ^ m0);
    }

    // 256: Update(M)
    void update(block const& m) noexcept
    {
        using aegis_detail::aes_round;
        block* s = s_;
        const block t5 = s[5];
        s[5] = aes_round(s[4], s[5]);
        s[4] = aes_round(s[3], s[4]);
        s[3] = aes_round(s[2], s[3]);
        s[2] = aes_round(s[1], s[2]);
        s[1] = aes_round(s[0], s[1]);
        s[0] = aes_round(t5, s[0] ^ m);
    }

    void absorb(const unsigned char* a) noexcept
    {
        using aegis_detail::load;
        if constexpr (L128) update(load(a), load(a + 16));
        else update(load(a));
    }

    // the keystream z of the current state (z0, z1 for 128L)
    void keystream(block* z) const noexcept
    {
        const block* s = s_;
        if constexpr (L128) {
            z[0] = s[1] ^ s[6] ^ (s[2] & s[3]);
            z[1] = s[2] ^ s[5] ^ (s[6] & s[7]);
        } else {
            z[0] = s[1] ^ s[4] ^ s[5] ^ (s[2] & s[3]);
        }
    }

    void enc(const unsigned char* in, unsigned char* out) noexcept
    {
        using namespace aegis_detail;
        block z[2];
        keystream(z);
        if constexpr (L128) {
            const block t0 = load(in), t1 = load(in + 16);
            store(out, t0 ^ z[0]);
            store(out + 16, t1 ^ z[1]);
            update(t0, t1);
        } else {
            const block t = load(in);
            store(out, t ^ z[0]);
            update(t);
        }
    }

    void dec(const unsigned char* in, unsigned char* out) noexcept
    {
        using namespace aegis_detail;
        block z[2];
        keystream(z);
        if constexpr (L128) {
            const block x0 = load(in) ^ z[0], x1 = load(in + 16) ^ z[1];
            store(out, x0);
            store(out + 16, x1);
            update(x0, x1);
        } else {
            const block x = load(in) ^ z[0];
            store(out, x);
            update(x);
        }
    }

    // the last n < block_size bytes: the plaintext into out (block_size bytes, zeros after n)
    void dec_partial(const unsigned char* in, size_t n, unsigned char* out) noexcept
    {
        using namespace aegis_detail;
        block z[2];
        keystream(z);
        unsigned char c[block_size] = {};
        std::memcpy(c, in, n);
        if constexpr (L128) {
            store(out, load(c) ^ z[0]);
            store(out + 16, load(c + 16) ^ z[1]);
        } else {
            store(out, load(c) ^ z[0]);
        }
        std::memset(out + n, 0, block_size - n);
        absorb(out);
    }

    void finalize(unsigned char* tag) noexcept
    {
        using namespace aegis_detail;
        unsigned char lens[16];
        const uint_least64_t abits = aad_bytes_ * 8, mbits = msg_bytes_ * 8;
        for (int i = 0; i < 8; ++i) {
            lens[i] = static_cast<unsigned char>(abits >> (8 * i));
            lens[8 + i] = static_cast<unsigned char>(mbits >> (8 * i));
        }
        block* s = s_;
        if constexpr (L128) {
            const block t = s[2] ^ load(lens);
            for (int i = 0; i < 7; ++i) update(t, t);
            if (tag_size_ == 16) {
                store(tag, s[0] ^ s[1] ^ s[2] ^ s[3] ^ s[4] ^ s[5] ^ s[6]);
            } else {
                store(tag, s[0] ^ s[1] ^ s[2] ^ s[3]);
                store(tag + 16, s[4] ^ s[5] ^ s[6] ^ s[7]);
            }
        } else {
            const block t = s[3] ^ load(lens);
            for (int i = 0; i < 7; ++i) update(t);
            if (tag_size_ == 16) {
                store(tag, s[0] ^ s[1] ^ s[2] ^ s[3] ^ s[4] ^ s[5]);
            } else {
                store(tag, s[0] ^ s[1] ^ s[2]);
                store(tag + 16, s[3] ^ s[4] ^ s[5]);
            }
        }
    }

    block s0_[nblocks]; // after the associated data
    block s_[nblocks];
    uint_least64_t aad_bytes_ = 0;
    uint_least64_t msg_bytes_ = 0;
    size_t tag_size_ = 16;
};

template <typename AllocatorT = std::allocator<char>>
using aegis128l_cipher = aead_stream_cipher<aegis_policy<true>, AllocatorT>;

template <typename AllocatorT = std::allocator<char>>
using aegis256_cipher = aead_stream_cipher<aegis_policy<false>, AllocatorT>;

}
