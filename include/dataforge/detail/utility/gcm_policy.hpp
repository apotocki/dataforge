/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Galois/Counter Mode, NIST SP 800-38D: the block math for aead_block_cipher.

#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>

#include "aead_block_cipher.hpp"

namespace dataforge {

class gcm_policy
{
    static constexpr size_t bsz = 16;

public:
    static constexpr size_t block_size = bsz;
    static constexpr const char* name = "GCM";
    static constexpr const char* iv_reuse_error = "GCM: IV reuse, create a new quark with a fresh IV to encrypt another message";

    template <typename CipherT>
    void init(CipherT& c, gcm_mode const& mode)
    {
        tag_size_ = mode.tag_size;
        switch (tag_size_) {
        case 16: case 15: case 14: case 13: case 12: case 8: case 4: break;
        default: throw std::invalid_argument("GCM: wrong tag size");
        }
        if (mode.iv.empty()) {
            throw std::invalid_argument("GCM: empty IV");
        }

        unsigned char block[bsz] = {};
        c.encrypt_bytes(block, block); // H = E(K, 0^128)
        init_tables(block);

        unsigned char j0[bsz] = {};
        if (mode.iv.size() == 12) {
            std::memcpy(j0, mode.iv.data(), 12);
            j0[15] = 1;
        } else {
            ghash_bytes(j0, mode.iv);
            std::memset(block, 0, bsz);
            aead_detail::store_be64(block + 8, uint64_t(mode.iv.size()) * 8);
            ghash_block(j0, block);
        }
        c.encrypt_bytes(j0, ekj0_);
        std::memcpy(ctr0_, j0, bsz);
        inc32(ctr0_);

        std::memset(x0_, 0, bsz);
        ghash_bytes(x0_, mode.aad);
        aad_bits_ = uint64_t(mode.aad.size()) * 8;
    }

    size_t tag_size() const noexcept { return tag_size_; }

    void reset() noexcept
    {
        std::memcpy(ctr_, ctr0_, bsz);
        std::memcpy(x_, x0_, bsz);
        c_bits_ = 0;
    }

    template <typename CipherT>
    const char* encrypt_block(CipherT& c, const unsigned char* in, unsigned char* out)
    {
        if (const char* err = count(bsz); err) return err;
        ctr_crypt(c, in, out, bsz);
        ghash_block(x_, out);
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt_block(CipherT& c, const unsigned char* in, unsigned char* out)
    {
        if (const char* err = count(bsz); err) return err;
        ghash_block(x_, in);
        ctr_crypt(c, in, out, bsz);
        return nullptr;
    }

    template <typename CipherT>
    const char* finalize_encryption(CipherT& c, const unsigned char* in, size_t n, unsigned char* out)
    {
        if (n) {
            if (const char* err = count(n); err) return err;
            ctr_crypt(c, in, out, n);
            ghash_bytes(x_, std::span<const unsigned char>{ out, n });
        }
        compute_tag(out + n);
        return nullptr;
    }

    template <typename CipherT>
    const char* finalize_decryption(CipherT& c, const unsigned char* in, size_t n, const unsigned char* tag, unsigned char* out)
    {
        if (const char* err = count(n); err) return err;
        ghash_bytes(x_, std::span<const unsigned char>{ in, n });
        unsigned char expected[bsz];
        compute_tag(expected);
        if (!aead_detail::equal_tags(expected, tag, tag_size_)) {
            return "authentication failed";
        }
        ctr_crypt(c, in, out, n);
        return nullptr;
    }

private:
    // the plaintext is limited to 2^32 - 2 blocks (the 32-bit counter must not wrap)
    const char* count(size_t n) noexcept
    {
        static constexpr uint64_t max_bits = ((uint64_t(1) << 32) - 2) * bsz * 8;
        if (max_bits - c_bits_ < n * 8) return "GCM: message too long";
        c_bits_ += n * 8;
        return nullptr;
    }

    void compute_tag(unsigned char* out) noexcept
    {
        unsigned char lenblock[bsz];
        aead_detail::store_be64(lenblock, aad_bits_);
        aead_detail::store_be64(lenblock + 8, c_bits_);
        ghash_block(x_, lenblock);
        for (size_t i = 0; i < tag_size_; ++i) {
            out[i] = static_cast<unsigned char>(x_[i] ^ ekj0_[i]);
        }
    }

    // out[0..n) = in[0..n) ^ E(K, ctr); ctr = inc32(ctr)
    template <typename CipherT>
    void ctr_crypt(CipherT& c, const unsigned char* in, unsigned char* out, size_t n)
    {
        unsigned char ks[bsz];
        c.encrypt_bytes(ctr_, ks);
        inc32(ctr_);
        for (size_t i = 0; i < n; ++i) {
            out[i] = static_cast<unsigned char>(in[i] ^ ks[i]);
        }
    }

    static void inc32(unsigned char* cb) noexcept
    {
        for (size_t i = bsz; i > bsz - 4; --i) {
            if (++cb[i - 1]) break;
        }
    }

    // ---- GHASH: 4-bit tables (Shoup's method)

    void init_tables(const unsigned char* h) noexcept
    {
        uint64_t vh = aead_detail::load_be64(h), vl = aead_detail::load_be64(h + 8);
        hh_[0] = hl_[0] = 0;
        hh_[8] = vh; hl_[8] = vl;
        for (size_t i = 4; i > 0; i >>= 1) {
            uint64_t t = (vl & 1) * 0xe1000000u;
            vl = (vh << 63) | (vl >> 1);
            vh = (vh >> 1) ^ (t << 32);
            hh_[i] = vh; hl_[i] = vl;
        }
        for (size_t i = 2; i <= 8; i *= 2) {
            vh = hh_[i]; vl = hl_[i];
            for (size_t j = 1; j < i; ++j) {
                hh_[i + j] = vh ^ hh_[j];
                hl_[i + j] = vl ^ hl_[j];
            }
        }
    }

    // x = x * H
    void gf_mult(unsigned char* x) const noexcept
    {
        static constexpr uint64_t last4[16] = {
            0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
            0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0
        };
        unsigned lo = x[15] & 0xf;
        uint64_t zh = hh_[lo], zl = hl_[lo];
        for (size_t i = 16; i > 0; --i) {
            lo = x[i - 1] & 0xf;
            unsigned hi = (x[i - 1] >> 4) & 0xf;
            unsigned rem;
            if (i != 16) {
                rem = zl & 0xf;
                zl = (zh << 60) | (zl >> 4);
                zh = (zh >> 4) ^ (last4[rem] << 48);
                zh ^= hh_[lo];
                zl ^= hl_[lo];
            }
            rem = zl & 0xf;
            zl = (zh << 60) | (zl >> 4);
            zh = (zh >> 4) ^ (last4[rem] << 48);
            zh ^= hh_[hi];
            zl ^= hl_[hi];
        }
        aead_detail::store_be64(x, zh);
        aead_detail::store_be64(x + 8, zl);
    }

    void ghash_block(unsigned char* x, const unsigned char* block) const noexcept
    {
        for (size_t i = 0; i < bsz; ++i) x[i] ^= block[i];
        gf_mult(x);
    }

    // processes data padded with zeros to a multiple of the block size
    void ghash_bytes(unsigned char* x, std::span<const unsigned char> data) const noexcept
    {
        for (; data.size() >= bsz; data = data.subspan(bsz)) {
            ghash_block(x, data.data());
        }
        if (!data.empty()) {
            unsigned char block[bsz] = {};
            std::memcpy(block, data.data(), data.size());
            ghash_block(x, block);
        }
    }

    uint64_t hh_[16], hl_[16];  // GHASH tables for H
    unsigned char ekj0_[bsz];   // E(K, J0)
    unsigned char ctr0_[bsz];   // inc32(J0): the first counter block
    unsigned char ctr_[bsz];    // current counter block
    unsigned char x0_[bsz];     // GHASH state after AAD
    unsigned char x_[bsz];      // current GHASH state
    uint64_t aad_bits_ = 0;
    uint64_t c_bits_ = 0;
    size_t tag_size_ = 16;
};

template <class AlgoFactoryT, typename AllocatorT = std::allocator<char>>
using gcm_block_cipher = aead_block_cipher<AlgoFactoryT, gcm_policy, AllocatorT>;

}
