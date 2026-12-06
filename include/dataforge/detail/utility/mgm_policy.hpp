/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Multilinear Galois Mode, RFC 9058 (Р 1323565.1.026-2019): the block math for aead_block_cipher.
// NB is the block size in bytes: 8 (Magma) or 16 (Kuznyechik).
//
//   Y_1 = E(0 || ICN), Y_{i+1} = incr_r(Y_i)     (counter in the right half)
//   Z_1 = E(1 || ICN), Z_{i+1} = incr_l(Z_i)     (counter in the left half), H_i = E(Z_i)
//   C_i = P_i ^ E(Y_i)
//   T = MSB_S(E(H_1*A_1 ^ ... ^ H_h*A_h ^ H_{h+1}*C_1 ^ ... ^ H_{h+q}*C_q ^ H_{h+q+1}*(len(A) || len(C))))
//
// Blocks are big-endian numbers (the first byte is the most significant); multiplication is
// in GF(2^n) modulo w^64 + w^4 + w^3 + w + 1 (n = 64) or w^128 + w^7 + w^2 + w + 1 (n = 128).

#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <type_traits>

#include "aead_block_cipher.hpp"

namespace dataforge {

template <size_t NB>
class mgm_policy
{
    static_assert(NB == 8 || NB == 16, "MGM is defined for 64 and 128-bit block ciphers");
    static constexpr size_t bsz = NB;
    static constexpr size_t half = NB / 2;

    // a field element as a big-endian number: w[0] is the most significant 64 bits
    struct element
    {
        uint64_t w[NB / 8] = {};

        static element load(const unsigned char* p) noexcept
        {
            element e;
            for (size_t i = 0; i < NB / 8; ++i) e.w[i] = aead_detail::load_be64(p + 8 * i);
            return e;
        }

        void store(unsigned char* p) const noexcept
        {
            for (size_t i = 0; i < NB / 8; ++i) aead_detail::store_be64(p + 8 * i, w[i]);
        }

        element& operator^=(element const& r) noexcept
        {
            for (size_t i = 0; i < NB / 8; ++i) w[i] ^= r.w[i];
            return *this;
        }
    };

    // a * b, shift-and-add without data dependent branches
    static element multiply(element a, element b) noexcept
    {
        element r;
        if constexpr (NB == 8) {
            uint64_t x = a.w[0], y = b.w[0], z = 0;
            for (size_t i = 0; i < 64; ++i) {
                z ^= x & (uint64_t(0) - (y & 1));
                y >>= 1;
                x = (x << 1) ^ (uint64_t(0x1b) & (uint64_t(0) - (x >> 63)));
            }
            r.w[0] = z;
        } else {
            uint64_t xh = a.w[0], xl = a.w[1], zh = 0, zl = 0;
            for (size_t k = 0; k < 2; ++k) {
                uint64_t y = b.w[1 - k]; // from the least significant bits
                for (size_t i = 0; i < 64; ++i) {
                    uint64_t mask = uint64_t(0) - (y & 1);
                    zh ^= xh & mask;
                    zl ^= xl & mask;
                    y >>= 1;
                    uint64_t carry = uint64_t(0) - (xh >> 63);
                    xh = (xh << 1) | (xl >> 63);
                    xl = (xl << 1) ^ (uint64_t(0x87) & carry);
                }
            }
            r.w[0] = zh;
            r.w[1] = zl;
        }
        return r;
    }

    // increments the big-endian number in p[first, first + half) modulo 2^(n/2)
    static void incr(unsigned char* p, size_t first) noexcept
    {
        for (size_t i = first + half; i > first; --i) {
            if (++p[i - 1]) break;
        }
    }

public:
    static constexpr size_t block_size = bsz;
    static constexpr const char* name = "MGM";
    static constexpr const char* iv_reuse_error = "MGM: nonce reuse, create a new quark with a fresh nonce to encrypt another message";

    template <typename CipherT>
    void init(CipherT& c, mgm_mode const& mode)
    {
        tag_size_ = mode.tag_size ? mode.tag_size : bsz;
        if (tag_size_ < 4 || tag_size_ > bsz) {
            throw std::invalid_argument("MGM: wrong tag size");
        }
        if (mode.nonce.size() != bsz) {
            throw std::invalid_argument("MGM: wrong nonce size");
        }
        if (mode.nonce[0] & 0x80) {
            throw std::invalid_argument("MGM: the most significant bit of the nonce must be zero");
        }
        if (!length_fits(mode.aad.size(), 0)) {
            throw std::invalid_argument("MGM: associated data too long");
        }

        unsigned char block[bsz];
        std::memcpy(block, mode.nonce.data(), bsz);
        c.encrypt_bytes(block, y1_); // Y_1 = E(0 || ICN)
        block[0] |= 0x80;
        c.encrypt_bytes(block, z_);  // Z_1 = E(1 || ICN)

        sum_ = element{};
        auto aad = mode.aad;
        for (; aad.size() >= bsz; aad = aad.subspan(bsz)) {
            absorb(c, aad.data());
        }
        if (!aad.empty()) {
            std::memset(block, 0, bsz);
            std::memcpy(block, aad.data(), aad.size());
            absorb(c, block);
        }
        std::memcpy(z0_, z_, bsz);
        sum0_ = sum_;
        aad_bytes_ = mode.aad.size();
    }

    size_t tag_size() const noexcept { return tag_size_; }

    void reset() noexcept
    {
        std::memcpy(y_, y1_, bsz);
        std::memcpy(z_, z0_, bsz);
        sum_ = sum0_;
        c_bytes_ = 0;
    }

    template <typename CipherT>
    const char* encrypt_block(CipherT& c, const unsigned char* in, unsigned char* out)
    {
        if (const char* err = count(bsz); err) return err;
        ctr_crypt(c, in, out, bsz);
        absorb(c, out);
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt_block(CipherT& c, const unsigned char* in, unsigned char* out)
    {
        if (const char* err = count(bsz); err) return err;
        absorb(c, in);
        ctr_crypt(c, in, out, bsz);
        return nullptr;
    }

    template <typename CipherT>
    const char* finalize_encryption(CipherT& c, const unsigned char* in, size_t n, unsigned char* out)
    {
        if (const char* err = count(n); err) return err;
        if (!aad_bytes_ && !c_bytes_) return "MGM: empty message and empty associated data";
        if (n) {
            ctr_crypt(c, in, out, n);
            absorb_tail(c, out, n);
        }
        compute_tag(c, out + n);
        return nullptr;
    }

    template <typename CipherT>
    const char* finalize_decryption(CipherT& c, const unsigned char* in, size_t n, const unsigned char* tag, unsigned char* out)
    {
        if (const char* err = count(n); err) return err;
        if (!aad_bytes_ && !c_bytes_) return "MGM: empty message and empty associated data";
        if (n) absorb_tail(c, in, n);
        unsigned char expected[bsz];
        compute_tag(c, expected);
        if (!aead_detail::equal_tags(expected, tag, tag_size_)) {
            return "authentication failed";
        }
        if (n) ctr_crypt(c, in, out, n);
        return nullptr;
    }

private:
    // RFC 9058: |A| + |P| < 2^(n/2) bits (a limit only for n = 64: 2^32 bits, 512 MiB)
    static bool length_fits(uint64_t aad_bytes, uint64_t c_bytes) noexcept
    {
        if constexpr (NB == 8) {
            static constexpr uint64_t max_bytes = (uint64_t(1) << 32) / 8;
            return aad_bytes < max_bytes && c_bytes < max_bytes - aad_bytes;
        } else {
            return aad_bytes < (uint64_t(1) << 60) && c_bytes < (uint64_t(1) << 60) - aad_bytes;
        }
    }

    const char* count(size_t n) noexcept
    {
        if (!length_fits(aad_bytes_, c_bytes_ + n)) return "MGM: message too long";
        c_bytes_ += n;
        return nullptr;
    }

    // sum ^= H_i * block, H_i = E(Z_i), Z_{i+1} = incr_l(Z_i)
    template <typename CipherT>
    void absorb(CipherT& c, const unsigned char* block)
    {
        unsigned char h[bsz];
        c.encrypt_bytes(z_, h);
        incr(z_, 0);
        sum_ ^= multiply(element::load(h), element::load(block));
    }

    template <typename CipherT>
    void absorb_tail(CipherT& c, const unsigned char* data, size_t n)
    {
        unsigned char block[bsz] = {};
        std::memcpy(block, data, n);
        absorb(c, block);
    }

    template <typename CipherT>
    void compute_tag(CipherT& c, unsigned char* out)
    {
        // len(A) || len(C): bit lengths, n/2 bits each
        unsigned char lenblock[bsz];
        uint64_t a_bits = uint64_t(aad_bytes_) * 8, c_bits = uint64_t(c_bytes_) * 8;
        for (size_t i = half; i > 0; --i, a_bits >>= 8, c_bits >>= 8) {
            lenblock[i - 1] = static_cast<unsigned char>(a_bits);
            lenblock[half + i - 1] = static_cast<unsigned char>(c_bits);
        }
        absorb(c, lenblock);
        unsigned char s[bsz], t[bsz];
        sum_.store(s);
        c.encrypt_bytes(s, t);
        std::memcpy(out, t, tag_size_); // MSB_S
    }

    // out[0..n) = in[0..n) ^ MSB(E(Y_i)); Y_{i+1} = incr_r(Y_i)
    template <typename CipherT>
    void ctr_crypt(CipherT& c, const unsigned char* in, unsigned char* out, size_t n)
    {
        unsigned char ks[bsz];
        c.encrypt_bytes(y_, ks);
        incr(y_, half);
        for (size_t i = 0; i < n; ++i) {
            out[i] = static_cast<unsigned char>(in[i] ^ ks[i]);
        }
    }

    unsigned char y1_[bsz]; // Y_1
    unsigned char y_[bsz];  // current Y_i
    unsigned char z0_[bsz]; // Z after the associated data
    unsigned char z_[bsz];  // current Z_i
    element sum0_;          // the sum after the associated data
    element sum_;
    uint64_t aad_bytes_ = 0;
    uint64_t c_bytes_ = 0;
    size_t tag_size_ = bsz;
};

template <class AlgoFactoryT, size_t NB, typename AllocatorT = std::allocator<char>>
using mgm_block_cipher = aead_block_cipher<AlgoFactoryT, mgm_policy<NB>, AllocatorT>;

}
