/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// belt-dwp and belt-che, STB 34.101.31: authenticated encryption, the block math for aead_block_cipher.
//
//   belt-dwp: s = E(S), r = E(s),  s_i = s_{i-1} + 1   (belt-ctr: a 128-bit little-endian number)
//   belt-che: s = E(S), r = s,     s_i = (x * s_{i-1}) ^ 1   (in the field below)
//   S is the 128-bit IV (synchro); then for both:
//   Y_i = X_i ^ E(s_i)
//   t = H[0..15]                            the first 16 bytes of the S-box table
//   t = (t ^ I_j) * r                       associated data blocks, zero padded
//   t = (t ^ Y_i) * r                       ciphertext blocks, zero padded
//   t = (t ^ (<|I|>_64 || <|Y|>_64)) * r    bit lengths, little-endian
//   T = first 64 bits of E(t)
//
// Blocks are little-endian numbers (the first byte is the least significant); multiplication is
// in GF(2^128) modulo x^128 + x^7 + x^2 + x + 1.

#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <type_traits>

#include "../utility/data_ops.hpp"
#include "../utility/aead_block_cipher.hpp"
#include "belt_encrypt.hpp"

namespace dataforge {

template <bool CheV>
class belt_aead_policy
{
    static constexpr size_t bsz = 16;

    struct element
    {
        uint64_t hi = 0, lo = 0;

        static element load(const unsigned char* p) noexcept
        {
            return { aead_detail::load_le64(p + 8), aead_detail::load_le64(p) };
        }

        element& operator^=(element const& r) noexcept
        {
            hi ^= r.hi;
            lo ^= r.lo;
            return *this;
        }

        void store(unsigned char* p) const noexcept
        {
            aead_detail::store_le64(p, lo);
            aead_detail::store_le64(p + 8, hi);
        }
    };

public:
    static constexpr size_t block_size = bsz;
    static constexpr const char* name = CheV ? "belt-che" : "belt-dwp";
    static constexpr const char* iv_reuse_error = CheV
        ? "belt-che: IV reuse, create a new quark with a fresh IV to encrypt another message"
        : "belt-dwp: IV reuse, create a new quark with a fresh IV to encrypt another message";

    using mode_type = std::conditional_t<CheV, che_mode, dwp_mode>;

    template <typename CipherT>
    void init(CipherT& c, mode_type const& mode)
    {
        if (mode.iv.size() != bsz) {
            throw std::invalid_argument(CheV ? "belt-che: wrong IV size" : "belt-dwp: wrong IV size");
        }
        c.encrypt_bytes(mode.iv.data(), s0_); // s = E(S)
        if constexpr (CheV) {
            r_ = element::load(s0_);          // r = s
        } else {
            unsigned char rb[bsz];
            c.encrypt_bytes(s0_, rb);         // r = E(s)
            r_ = element::load(rb);
        }

        t_ = element::load(belt_detail::H);   // t = H[0..15]
        auto aad = mode.aad;
        for (; aad.size() >= bsz; aad = aad.subspan(bsz)) {
            absorb(aad.data());
        }
        if (!aad.empty()) {
            unsigned char block[bsz] = {};
            std::memcpy(block, aad.data(), aad.size());
            absorb(block);
        }
        t0_ = t_;
        aad_bytes_ = mode.aad.size();
    }

    size_t tag_size() const noexcept { return 8; }

    void reset() noexcept
    {
        std::memcpy(s_, s0_, bsz);
        t_ = t0_;
        c_bytes_ = 0;
    }

    template <typename CipherT>
    const char* encrypt_block(CipherT& c, const unsigned char* in, unsigned char* out)
    {
        ctr_crypt(c, in, out, bsz);
        absorb(out);
        c_bytes_ += bsz;
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt_block(CipherT& c, const unsigned char* in, unsigned char* out)
    {
        absorb(in);
        ctr_crypt(c, in, out, bsz);
        c_bytes_ += bsz;
        return nullptr;
    }

    template <typename CipherT>
    const char* finalize_encryption(CipherT& c, const unsigned char* in, size_t n, unsigned char* out)
    {
        if (n) {
            ctr_crypt(c, in, out, n);
            absorb_tail(out, n);
            c_bytes_ += n;
        }
        compute_tag(c, out + n);
        return nullptr;
    }

    template <typename CipherT>
    const char* finalize_decryption(CipherT& c, const unsigned char* in, size_t n, const unsigned char* tag, unsigned char* out)
    {
        if (n) {
            absorb_tail(in, n);
            c_bytes_ += n;
        }
        unsigned char expected[8];
        compute_tag(c, expected);
        if (!aead_detail::equal_tags(expected, tag, 8)) {
            return "authentication failed";
        }
        if (n) ctr_crypt(c, in, out, n);
        return nullptr;
    }

private:
    // t = (t ^ block) * r
    void absorb(const unsigned char* block) noexcept
    {
        t_ ^= element::load(block);
        aead_detail::gf128_mul(t_.hi, t_.lo, r_.hi, r_.lo, t_.hi, t_.lo);
    }

    void absorb_tail(const unsigned char* data, size_t n) noexcept
    {
        unsigned char block[bsz] = {};
        std::memcpy(block, data, n);
        absorb(block);
    }

    template <typename CipherT>
    void compute_tag(CipherT& c, unsigned char* out)
    {
        unsigned char lenblock[bsz];
        aead_detail::store_le64(lenblock, aad_bytes_ * 8);
        aead_detail::store_le64(lenblock + 8, c_bytes_ * 8);
        absorb(lenblock);
        unsigned char tb[bsz], e[bsz];
        t_.store(tb);
        c.encrypt_bytes(tb, e);
        std::memcpy(out, e, 8);
    }

    // the next s (see above); out[0..n) = in[0..n) ^ E(s)
    template <typename CipherT>
    void ctr_crypt(CipherT& c, const unsigned char* in, unsigned char* out, size_t n)
    {
        if constexpr (CheV) {
            // s = x * s ^ 1: shift the 128-bit little-endian number left, reduce by x^7 + x^2 + x + 1
            unsigned char carry = static_cast<unsigned char>(s_[bsz - 1] >> 7);
            for (size_t i = bsz - 1; i > 0; --i) {
                s_[i] = static_cast<unsigned char>((s_[i] << 1) | (s_[i - 1] >> 7));
            }
            s_[0] = static_cast<unsigned char>((s_[0] << 1) ^ (0x87 & (0 - carry)) ^ 1);
        } else {
            for (size_t i = 0; i < bsz; ++i) {
                if (++s_[i]) break;
            }
        }
        unsigned char ks[bsz];
        c.encrypt_bytes(s_, ks);
        for (size_t i = 0; i < n; ++i) {
            out[i] = static_cast<unsigned char>(in[i] ^ ks[i]);
        }
    }

    unsigned char s0_[bsz]; // E(S)
    unsigned char s_[bsz];  // current counter
    element r_;
    element t0_;            // t after the associated data
    element t_;
    uint64_t aad_bytes_ = 0;
    uint64_t c_bytes_ = 0;
};

using belt_dwp_policy = belt_aead_policy<false>;
using belt_che_policy = belt_aead_policy<true>;

template <class AlgoFactoryT, typename AllocatorT = std::allocator<char>>
using belt_dwp_block_cipher = aead_block_cipher<AlgoFactoryT, belt_dwp_policy, AllocatorT>;

template <class AlgoFactoryT, typename AllocatorT = std::allocator<char>>
using belt_che_block_cipher = aead_block_cipher<AlgoFactoryT, belt_che_policy, AllocatorT>;

}
