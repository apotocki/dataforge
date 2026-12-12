/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// NOEKEON (Daemen, Peeters, Van Assche, Rijmen; NESSIE, 2000): 128-bit block, 128-bit key, 16
// rounds on four big-endian 32-bit words. The indirect-key mode of NESSIE and Botan: the working
// key is the user key encrypted under the zero key.
//
//   round: a0 ^= RC; Theta(K, a); Pi1; Gamma; Pi2. After 16 rounds: a0 ^= RC16; Theta(K, a)
//   Theta: t = a0 ^ a2, t ^= t >>> 8 ^ t <<< 8, a1 ^= t, a3 ^= t; a ^= K;
//          t = a1 ^ a3, t ^= t >>> 8 ^ t <<< 8, a0 ^= t, a2 ^= t
//   Pi1: a1 <<<= 1, a2 <<<= 5, a3 <<<= 2; Pi2 the inverse
//   decryption: the rounds in reverse with the key Theta(0, K) and the constant after Theta

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace dataforge {

namespace noekeon_detail {

inline constexpr unsigned char rc[17] = {
    0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4
};

inline std::uint32_t rol(std::uint32_t v, int n) noexcept { return (v << n) | (v >> (32 - n)); }
inline std::uint32_t ror(std::uint32_t v, int n) noexcept { return (v >> n) | (v << (32 - n)); }

inline void theta(const std::uint32_t* k, std::uint32_t* a) noexcept
{
    std::uint32_t t = a[0] ^ a[2];
    t ^= ror(t, 8) ^ rol(t, 8);
    a[1] ^= t; a[3] ^= t;
    a[0] ^= k[0]; a[1] ^= k[1]; a[2] ^= k[2]; a[3] ^= k[3];
    t = a[1] ^ a[3];
    t ^= ror(t, 8) ^ rol(t, 8);
    a[0] ^= t; a[2] ^= t;
}

inline void pi1(std::uint32_t* a) noexcept { a[1] = rol(a[1], 1); a[2] = rol(a[2], 5); a[3] = rol(a[3], 2); }
inline void pi2(std::uint32_t* a) noexcept { a[1] = ror(a[1], 1); a[2] = ror(a[2], 5); a[3] = ror(a[3], 2); }

inline void gamma(std::uint32_t* a) noexcept
{
    a[1] ^= ~a[3] & ~a[2];
    a[0] ^= a[2] & a[1];
    const std::uint32_t t = a[3]; a[3] = a[0]; a[0] = t;
    a[2] ^= a[0] ^ a[1] ^ a[3];
    a[1] ^= ~a[3] & ~a[2];
    a[0] ^= a[2] & a[1];
}

inline void encrypt(const std::uint32_t* k, std::uint32_t* a) noexcept
{
    for (int r = 0; r < 16; ++r) {
        a[0] ^= rc[r];
        theta(k, a);
        pi1(a); gamma(a); pi2(a);
    }
    a[0] ^= rc[16];
    theta(k, a);
}

inline void decrypt(const std::uint32_t* dk, std::uint32_t* a) noexcept
{
    for (int r = 16; r > 0; --r) {
        theta(dk, a);
        a[0] ^= rc[r];
        pi1(a); gamma(a); pi2(a);
    }
    theta(dk, a);
    a[0] ^= rc[0];
}

}

template <typename DerivedT>
class noekeon_cipher
{
public:
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::big; };
    inline static constexpr size_t block_wsize() noexcept { return 4; } // in words
    inline static constexpr size_t word_size = 32; // in bits
    using word_type = uint_least32_t;

    template <typename QrkT>
    explicit noekeon_cipher(QrkT const&) {}

    void expand_key(std::span<const unsigned char> key)
    {
        using namespace noekeon_detail;
        if (key.size() != 16) throw std::invalid_argument("noekeon: wrong key size, 16 bytes expected");
        for (int i = 0; i < 4; ++i) {
            ek_[i] = (std::uint32_t(key[4 * i]) << 24) | (std::uint32_t(key[4 * i + 1]) << 16) | (std::uint32_t(key[4 * i + 2]) << 8) | key[4 * i + 3];
        }
        static constexpr std::uint32_t zero[4] = {};
        encrypt(zero, ek_); // the indirect key
        for (int i = 0; i < 4; ++i) dk_[i] = ek_[i];
        theta(zero, dk_);
    }

    void encrypt_block(const word_type* in, word_type* out) const noexcept
    {
        std::uint32_t a[4] = { std::uint32_t(in[0]), std::uint32_t(in[1]), std::uint32_t(in[2]), std::uint32_t(in[3]) };
        noekeon_detail::encrypt(ek_, a);
        for (int i = 0; i < 4; ++i) out[i] = a[i];
    }

    void decrypt_block(const word_type* in, word_type* out) const noexcept
    {
        std::uint32_t a[4] = { std::uint32_t(in[0]), std::uint32_t(in[1]), std::uint32_t(in[2]), std::uint32_t(in[3]) };
        noekeon_detail::decrypt(dk_, a);
        for (int i = 0; i < 4; ++i) out[i] = a[i];
    }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    std::uint32_t ek_[4], dk_[4];
};

struct noekeon_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = noekeon_cipher<DerivedT>; };
};

}
