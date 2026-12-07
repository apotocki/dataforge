/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Ascon (NIST SP 800-232, 2025): the permutation Ascon-p, Ascon-AEAD128 (the policy for
// aead_stream_cipher) and Ascon-Hash256 / Ascon-XOF128 / Ascon-CXOF128 (a hash implementation for
// the digest pusher).
//
// The state is five 64-bit words; the bytes of the data are little-endian in the words, and the
// padding appends the byte 0x01 (SP 800-232; Ascon v1.2 of the competition was big-endian).

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <vector>

#include "../utility/aead_block_cipher.hpp" // aead_detail::equal_tags

namespace dataforge {

namespace ascon_detail {

inline uint_least64_t ror(uint_least64_t v, int n) noexcept { return (v >> n) | (v << (64 - n)); }

// Ascon-p[rounds]: the last `rounds` of the 12 rounds
inline void permute(uint_least64_t* x, unsigned int rounds) noexcept
{
    for (unsigned int r = 12 - rounds; r < 12; ++r) {
        x[2] ^= 0xf0 - r * 0x0f; // the round constant
        // the substitution layer (the 5-bit S-box, bitsliced)
        x[0] ^= x[4]; x[4] ^= x[3]; x[2] ^= x[1];
        const uint_least64_t t0 = ~x[0] & x[1], t1 = ~x[1] & x[2], t2 = ~x[2] & x[3], t3 = ~x[3] & x[4], t4 = ~x[4] & x[0];
        x[0] ^= t1; x[1] ^= t2; x[2] ^= t3; x[3] ^= t4; x[4] ^= t0;
        x[1] ^= x[0]; x[0] ^= x[4]; x[3] ^= x[2]; x[2] = ~x[2];
        // the linear diffusion layer
        x[0] ^= ror(x[0], 19) ^ ror(x[0], 28);
        x[1] ^= ror(x[1], 61) ^ ror(x[1], 39);
        x[2] ^= ror(x[2], 1) ^ ror(x[2], 6);
        x[3] ^= ror(x[3], 10) ^ ror(x[3], 17);
        x[4] ^= ror(x[4], 7) ^ ror(x[4], 41);
    }
}

// n <= 8 bytes, little-endian
inline uint_least64_t load(const unsigned char* p, size_t n = 8) noexcept
{
    uint_least64_t v = 0;
    for (size_t i = n; i > 0; --i) v = (v << 8) | p[i - 1];
    return v;
}

inline void store(unsigned char* p, uint_least64_t v, size_t n = 8) noexcept
{
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<unsigned char>(v >> (8 * i));
}

// the padding byte 0x01 after n < 8 bytes of a word
inline uint_least64_t pad(size_t n) noexcept { return uint_least64_t{ 1 } << (8 * n); }

inline void wipe(void* p, size_t n) noexcept
{
    volatile unsigned char* v = static_cast<volatile unsigned char*>(p);
    while (n--) *v++ = 0;
}

inline constexpr uint_least64_t aead128_iv = 0x00001000808c0001ull;
inline constexpr uint_least64_t hash256_iv = 0x0000080100cc0002ull;
inline constexpr uint_least64_t xof128_iv = 0x0000080000cc0003ull;
inline constexpr uint_least64_t cxof128_iv = 0x0000080000cc0004ull;

}

// ---- Ascon-AEAD128: a 16-byte key, a 16-byte nonce, a 16-byte tag; the rate is 16 bytes

class ascon_aead128_policy
{
public:
    static constexpr size_t block_size = 16;
    static constexpr const char* name = "Ascon-AEAD128";
    static constexpr const char* iv_reuse_error =
        "ascon-aead128: nonce reuse, create a new quark with a fresh nonce to encrypt another message";

    ~ascon_aead128_policy() { ascon_detail::wipe(this, sizeof *this); }

    // q.key (16 bytes), q.nonce (16 bytes), q.aad: read here
    template <typename QrkT>
    void init(QrkT const& q)
    {
        using namespace ascon_detail;
        if (q.key.size() != 16) throw std::invalid_argument("ascon-aead128: wrong key size, 16 bytes expected");
        if (q.nonce.size() != 16) throw std::invalid_argument("ascon-aead128: wrong nonce size, 16 bytes expected");
        k0_ = load(q.key.data());
        k1_ = load(q.key.data() + 8);
        uint_least64_t* s = s0_;
        s[0] = aead128_iv; s[1] = k0_; s[2] = k1_; s[3] = load(q.nonce.data()); s[4] = load(q.nonce.data() + 8);
        permute(s, 12);
        s[3] ^= k0_; s[4] ^= k1_;

        // the associated data, padded, if there is any
        if (!q.aad.empty()) {
            const unsigned char* a = q.aad.data();
            size_t n = q.aad.size();
            for (; n >= 16; a += 16, n -= 16) {
                s[0] ^= load(a); s[1] ^= load(a + 8);
                permute(s, 8);
            }
            absorb_last(s, a, n);
            permute(s, 8);
        }
        s[4] ^= uint_least64_t{ 1 } << 63; // the domain separation
        reset();
    }

    size_t tag_size() const noexcept { return 16; }

    void reset() noexcept { std::memcpy(s_, s0_, sizeof s_); }

    template <typename CipherT>
    const char* encrypt_block(CipherT&, const unsigned char* in, unsigned char* out) noexcept
    {
        using namespace ascon_detail;
        s_[0] ^= load(in); s_[1] ^= load(in + 8);
        store(out, s_[0]); store(out + 8, s_[1]);
        permute(s_, 8);
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt_block(CipherT&, const unsigned char* in, unsigned char* out) noexcept
    {
        using namespace ascon_detail;
        const uint_least64_t c0 = load(in), c1 = load(in + 8);
        store(out, s_[0] ^ c0); store(out + 8, s_[1] ^ c1);
        s_[0] = c0; s_[1] = c1;
        permute(s_, 8);
        return nullptr;
    }

    // n < 16 bytes, then the tag
    template <typename CipherT>
    const char* finalize_encryption(CipherT&, const unsigned char* in, size_t n, unsigned char* out) noexcept
    {
        unsigned char b[16];
        state_bytes(b);
        for (size_t i = 0; i < n; ++i) out[i] = b[i] ^= in[i];
        b[n] ^= 0x01;
        set_state_bytes(b);
        compute_tag(out + n);
        ascon_detail::wipe(b, sizeof b);
        return nullptr;
    }

    template <typename CipherT>
    const char* finalize_decryption(CipherT&, const unsigned char* in, size_t n, const unsigned char* tag, unsigned char* out) noexcept
    {
        unsigned char b[16], p[16];
        state_bytes(b);
        for (size_t i = 0; i < n; ++i) { p[i] = static_cast<unsigned char>(b[i] ^ in[i]); b[i] = in[i]; }
        b[n] ^= 0x01;
        set_state_bytes(b);
        unsigned char expected[16];
        compute_tag(expected);
        const bool ok = aead_detail::equal_tags(expected, tag, 16);
        if (ok) std::memcpy(out, p, n);
        ascon_detail::wipe(b, sizeof b);
        ascon_detail::wipe(p, sizeof p);
        return ok ? nullptr : "authentication failed";
    }

private:
    // the last block (n < 16 bytes) padded into the rate
    static void absorb_last(uint_least64_t* s, const unsigned char* a, size_t n) noexcept
    {
        using namespace ascon_detail;
        if (n >= 8) {
            s[0] ^= load(a);
            s[1] ^= load(a + 8, n - 8) ^ pad(n - 8);
        } else {
            s[0] ^= load(a, n) ^ pad(n);
        }
    }

    void state_bytes(unsigned char* b) const noexcept { ascon_detail::store(b, s_[0]); ascon_detail::store(b + 8, s_[1]); }
    void set_state_bytes(const unsigned char* b) noexcept { s_[0] = ascon_detail::load(b); s_[1] = ascon_detail::load(b + 8); }

    void compute_tag(unsigned char* tag) noexcept
    {
        using namespace ascon_detail;
        s_[2] ^= k0_; s_[3] ^= k1_;
        permute(s_, 12);
        store(tag, s_[3] ^ k0_);
        store(tag + 8, s_[4] ^ k1_);
    }

    uint_least64_t k0_ = 0, k1_ = 0;
    uint_least64_t s0_[5] = {}; // after the associated data
    uint_least64_t s_[5] = {};
};

template <typename AllocatorT = std::allocator<char>>
using ascon_aead128_cipher = aead_stream_cipher<ascon_aead128_policy, AllocatorT>;

// ---- Ascon-Hash256, Ascon-XOF128, Ascon-CXOF128: the rate is 8 bytes, 12 rounds everywhere

enum class ascon_hash_type { hash256, xof128, cxof128 };

namespace ascon_detail {

// Has the interface of a hash implementation for the digest pusher. The customization string of
// CXOF is absorbed when it is made.
class hash_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    template <typename QrkT>
    explicit hash_impl(QrkT const& q)
        : size_{ q.size }
    {
        if (q.type == ascon_hash_type::hash256) size_ = 32;
        if (!size_) throw std::invalid_argument("ascon: the output size must be positive");
        uint_least64_t* s = s0_;
        s[0] = q.type == ascon_hash_type::hash256 ? hash256_iv : q.type == ascon_hash_type::xof128 ? xof128_iv : cxof128_iv;
        s[1] = s[2] = s[3] = s[4] = 0;
        permute(s, 12);
        if (q.type == ascon_hash_type::cxof128) {
            if (q.custom.size() > 256) throw std::invalid_argument("ascon-cxof128: the customization string must be at most 256 bytes");
            // the bit length of Z, then Z padded
            s[0] ^= static_cast<uint_least64_t>(q.custom.size()) * 8;
            permute(s, 12);
            const unsigned char* z = q.custom.data();
            size_t n = q.custom.size();
            for (; n >= 8; z += 8, n -= 8) {
                s[0] ^= load(z);
                permute(s, 12);
            }
            s[0] ^= load(z, n) ^ pad(n);
            permute(s, 12);
        } else if (!q.custom.empty()) {
            throw std::invalid_argument("ascon: a customization string is for Ascon-CXOF128 only");
        }
        tag_.resize(size_);
        reset();
    }

    size_t digest_length() const noexcept { return size_; }
    std::span<digest_word_type> digest_span() noexcept { return { tag_.data(), size_ }; }

    void reset() noexcept
    {
        std::memcpy(s_, s0_, sizeof s_);
        n_ = 0;
    }

    void input(const void* vdata, size_t len) noexcept
    {
        const unsigned char* p = static_cast<const unsigned char*>(vdata);
        while (len) {
            const size_t k = (std::min)(len, 8 - n_);
            std::memcpy(buf_ + n_, p, k);
            n_ += k; p += k; len -= k;
            if (n_ == 8) {
                s_[0] ^= load(buf_);
                permute(s_, 12);
                n_ = 0;
            }
        }
    }

    void finalize() noexcept
    {
        s_[0] ^= load(buf_, n_) ^ pad(n_);
        permute(s_, 12);
        for (size_t pos = 0;;) {
            const size_t k = (std::min)(size_t{ 8 }, size_ - pos);
            store(tag_.data() + pos, s_[0], k);
            pos += k;
            if (pos == size_) break;
            permute(s_, 12);
        }
    }

private:
    size_t size_;
    uint_least64_t s0_[5]; // after the IV (and the customization string)
    uint_least64_t s_[5];
    unsigned char buf_[8];
    size_t n_ = 0;
    std::vector<unsigned char> tag_;
};

}

}
