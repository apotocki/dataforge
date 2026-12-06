/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// AEAD_CHACHA20_POLY1305 (RFC 8439 section 2.8) and AEAD_XCHACHA20_POLY1305
// (draft-irtf-cfrg-xchacha-03): the policy for aead_stream_cipher.
//
//   otk = the first 32 bytes of the ChaCha20 block 0 (the Poly1305 one-time key)
//   C = P ^ the ChaCha20 keystream from block 1
//   tag = Poly1305(otk, AAD || pad16 || C || pad16 || le64(|AAD|) || le64(|C|))
//
// The policy works in 16-byte blocks (the Poly1305 block); the keystream comes 64 bytes at a time.

#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>

#include "../utility/aead_block_cipher.hpp"
#include "poly1305.hpp"
#include "chacha.hpp"

namespace dataforge {

class chacha20_poly1305_policy
{
public:
    static constexpr size_t block_size = 16;
    static constexpr const char* name = "ChaCha20-Poly1305";
    static constexpr const char* iv_reuse_error =
        "chacha20-poly1305: nonce reuse, create a new quark with a fresh nonce to encrypt another message";

    // q.key (32 bytes), q.nonce (12 bytes, or 24 if q.extended), q.aad
    template <typename QrkT>
    void init(QrkT const& q)
    {
        if (!q.extended && q.nonce.size() != 12) {
            throw std::invalid_argument("chacha20-poly1305: wrong nonce size, 12 bytes expected");
        }
        ks0_.init(q.key, q.nonce, 0, q.extended);
        unsigned char block0[chacha20_keystream::block_size];
        ks0_.next_block(block0); // the counter is now 1
        poly0_.init(block0);
        std::memset(block0, 0, sizeof block0);
        poly0_.update(q.aad.data(), q.aad.size());
        poly0_.pad16();
        aad_bytes_ = q.aad.size();
        reset();
    }

    size_t tag_size() const noexcept { return poly1305_state::tag_size; }

    void reset() noexcept
    {
        ks_ = ks0_;
        poly_ = poly0_;
        pos_ = chacha20_keystream::block_size;
        c_bytes_ = 0;
    }

    template <typename CipherT>
    const char* encrypt_block(CipherT&, const unsigned char* in, unsigned char* out)
    {
        if (const char* err = crypt(in, out, block_size); err) return err;
        poly_.update(out, block_size);
        c_bytes_ += block_size;
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt_block(CipherT&, const unsigned char* in, unsigned char* out)
    {
        poly_.update(in, block_size);
        c_bytes_ += block_size;
        return crypt(in, out, block_size);
    }

    template <typename CipherT>
    const char* finalize_encryption(CipherT&, const unsigned char* in, size_t n, unsigned char* out)
    {
        if (n) {
            if (const char* err = crypt(in, out, n); err) return err;
            poly_.update(out, n);
            c_bytes_ += n;
        }
        compute_tag(out + n);
        return nullptr;
    }

    template <typename CipherT>
    const char* finalize_decryption(CipherT&, const unsigned char* in, size_t n, const unsigned char* tag, unsigned char* out)
    {
        poly_.update(in, n);
        c_bytes_ += n;
        unsigned char expected[poly1305_state::tag_size];
        compute_tag(expected);
        if (!aead_detail::equal_tags(expected, tag, poly1305_state::tag_size)) {
            return "authentication failed";
        }
        return n ? crypt(in, out, n) : nullptr;
    }

private:
    void compute_tag(unsigned char* out) noexcept
    {
        poly_.pad16();
        unsigned char lenblock[16];
        aead_detail::store_le64(lenblock, aad_bytes_);
        aead_detail::store_le64(lenblock + 8, c_bytes_);
        poly_.update(lenblock, 16);
        poly_.finish(out);
    }

    const char* crypt(const unsigned char* in, unsigned char* out, size_t n) noexcept
    {
        while (n) {
            if (pos_ == chacha20_keystream::block_size) {
                if (const char* err = ks_.next_block(block_); err) return err;
                pos_ = 0;
            }
            size_t k = (std::min)(n, chacha20_keystream::block_size - pos_);
            for (size_t i = 0; i < k; ++i) out[i] = static_cast<unsigned char>(in[i] ^ block_[pos_ + i]);
            pos_ += k;
            in += k;
            out += k;
            n -= k;
        }
        return nullptr;
    }

    chacha20_keystream ks0_, ks_; // ks0_: positioned at block 1
    poly1305_state poly0_, poly_;       // poly0_: after the associated data
    unsigned char block_[chacha20_keystream::block_size];
    size_t pos_ = chacha20_keystream::block_size;
    uint64_t aad_bytes_ = 0;
    uint64_t c_bytes_ = 0;
};

template <typename AllocatorT = std::allocator<char>>
using chacha20_poly1305_cipher = aead_stream_cipher<chacha20_poly1305_policy, AllocatorT>;

}
