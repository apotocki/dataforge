/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// HIGHT (TTAS.KO-12.0040/R1, ISO/IEC 18033-3; Korea): 64-bit block, 128-bit key, 32 rounds on
// bytes. Byte i of the block is P_i, byte i of the key MK_i (the order of the KISA reference code).
//
//   whitening: WK_0..3 = MK_12..15, WK_4..7 = MK_0..3
//   subkeys: SK_{16i+j} = MK_{(j-i) mod 8} + delta_{16i+j}, SK_{16i+j+8} = MK_{(j-i) mod 8 + 8} + delta_{16i+j+8}
//            (j = 0..7); delta from the LFSR x^7 + x^3 + 1, delta_0 = 0x5a
//   F0(x) = x<<<1 ^ x<<<2 ^ x<<<7, F1(x) = x<<<3 ^ x<<<4 ^ x<<<6
//   round: X1' = X0, X3' = X2, X5' = X4, X7' = X6,
//          X0' = X7 ^ (F0(X6) + SK3), X2' = X1 + (F1(X0) ^ SK0),
//          X4' = X3 ^ (F0(X2) + SK1), X6' = X5 + (F1(X4) ^ SK2); the last round without the rotation

#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace dataforge {

namespace hight_detail {

inline unsigned char rol8(unsigned int v, int n) noexcept
{
    return static_cast<unsigned char>(((v << n) | (v >> (8 - n))) & 0xff);
}

inline unsigned char f0(unsigned char x) noexcept { return static_cast<unsigned char>(rol8(x, 1) ^ rol8(x, 2) ^ rol8(x, 7)); }
inline unsigned char f1(unsigned char x) noexcept { return static_cast<unsigned char>(rol8(x, 3) ^ rol8(x, 4) ^ rol8(x, 6)); }

inline unsigned char add(unsigned int a, unsigned int b) noexcept { return static_cast<unsigned char>((a + b) & 0xff); }
inline unsigned char sub(unsigned int a, unsigned int b) noexcept { return static_cast<unsigned char>((a - b) & 0xff); }

}

template <typename DerivedT>
class hight_cipher
{
public:
    // the block as two little-endian 32-bit words: byte i is P_i
    inline static constexpr std::endian cipher_endianness() noexcept { return std::endian::little; };
    inline static constexpr size_t block_wsize() noexcept { return 2; } // in words
    inline static constexpr size_t word_size = 32; // in bits
    using word_type = uint_least32_t;

    template <typename QrkT>
    explicit hight_cipher(QrkT const&) {}

    void expand_key(std::span<const unsigned char> key)
    {
        using namespace hight_detail;
        if (key.size() != 16) throw std::invalid_argument("hight: wrong key size, 16 bytes expected");
        for (int i = 0; i < 4; ++i) {
            wk_[i] = key[i + 12];
            wk_[i + 4] = key[i];
        }
        // delta: the LFSR s_{i+7} = s_{i+3} ^ s_i, delta_i = s_{i+6} .. s_i
        unsigned char delta[128];
        unsigned int s = 0x5a; // s_6 .. s_0 = 1011010
        for (int i = 0; i < 128; ++i) {
            delta[i] = static_cast<unsigned char>(s);
            const unsigned int next = ((s >> 3) ^ s) & 1;
            s = (s >> 1) | (next << 6);
        }
        for (int i = 0; i < 8; ++i) {
            for (int j = 0; j < 8; ++j) {
                sk_[16 * i + j] = add(key[(j - i + 8) % 8], delta[16 * i + j]);
                sk_[16 * i + j + 8] = add(key[(j - i + 8) % 8 + 8], delta[16 * i + j + 8]);
            }
        }
    }

    void encrypt_block(const word_type* in, word_type* out) const noexcept
    {
        using namespace hight_detail;
        unsigned char x[8];
        unpack(in, x);
        x[0] = add(x[0], wk_[0]); x[2] ^= wk_[1]; x[4] = add(x[4], wk_[2]); x[6] ^= wk_[3];
        for (int i = 0; i < 32; ++i) {
            const unsigned char* k = sk_ + 4 * i;
            const unsigned char n0 = static_cast<unsigned char>(x[7] ^ add(f0(x[6]), k[3]));
            const unsigned char n2 = add(x[1], f1(x[0]) ^ k[0]);
            const unsigned char n4 = static_cast<unsigned char>(x[3] ^ add(f0(x[2]), k[1]));
            const unsigned char n6 = add(x[5], f1(x[4]) ^ k[2]);
            if (i < 31) {
                x[7] = x[6]; x[6] = n6; x[5] = x[4]; x[4] = n4; x[3] = x[2]; x[2] = n2; x[1] = x[0]; x[0] = n0;
            } else {
                x[1] = n2; x[3] = n4; x[5] = n6; x[7] = n0;
            }
        }
        x[0] = add(x[0], wk_[4]); x[2] ^= wk_[5]; x[4] = add(x[4], wk_[6]); x[6] ^= wk_[7];
        pack(x, out);
    }

    void decrypt_block(const word_type* in, word_type* out) const noexcept
    {
        using namespace hight_detail;
        unsigned char x[8];
        unpack(in, x);
        x[0] = sub(x[0], wk_[4]); x[2] ^= wk_[5]; x[4] = sub(x[4], wk_[6]); x[6] ^= wk_[7];
        for (int i = 31; i >= 0; --i) {
            const unsigned char* k = sk_ + 4 * i;
            if (i < 31) {
                // undo the rotation: y holds the state before the round, with the new values at 0, 2, 4, 6
                const unsigned char n0 = x[0], n2 = x[2], n4 = x[4], n6 = x[6];
                x[0] = x[1]; x[2] = x[3]; x[4] = x[5]; x[6] = x[7];
                x[1] = n2; x[3] = n4; x[5] = n6; x[7] = n0;
            }
            x[1] = sub(x[1], f1(x[0]) ^ k[0]);
            x[3] = static_cast<unsigned char>(x[3] ^ add(f0(x[2]), k[1]));
            x[5] = sub(x[5], f1(x[4]) ^ k[2]);
            x[7] = static_cast<unsigned char>(x[7] ^ add(f0(x[6]), k[3]));
        }
        x[0] = sub(x[0], wk_[0]); x[2] ^= wk_[1]; x[4] = sub(x[4], wk_[2]); x[6] ^= wk_[3];
        pack(x, out);
    }

    inline size_t calculate_size() const
    {
        return (sizeof(DerivedT) + sizeof(word_type) - 1) & ~(sizeof(word_type) - 1);
    }

private:
    static void unpack(const word_type* in, unsigned char* x) noexcept
    {
        for (int i = 0; i < 8; ++i) x[i] = static_cast<unsigned char>(in[i / 4] >> (8 * (i % 4)));
    }

    static void pack(const unsigned char* x, word_type* out) noexcept
    {
        for (int w = 0; w < 2; ++w) {
            out[w] = uint_least32_t(x[4 * w]) | (uint_least32_t(x[4 * w + 1]) << 8) | (uint_least32_t(x[4 * w + 2]) << 16) | (uint_least32_t(x[4 * w + 3]) << 24);
        }
    }

    unsigned char wk_[8];
    unsigned char sk_[128];
};

struct hight_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = hight_cipher<DerivedT>; };
};

}
