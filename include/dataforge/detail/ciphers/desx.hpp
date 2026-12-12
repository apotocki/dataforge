/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// DESX (Rivest, 1984): C = K2 ^ DES_K(P ^ K1). The 24-byte key is K || K1 || K2, the order of
// OpenSSL (desx-cbc) and RSA BSAFE; Crypto++ DES_XEX3 takes K1 || K || K2.

#include <span>
#include <stdexcept>

#include "des.hpp"

namespace dataforge {

template <typename DerivedT>
class desx_cipher : public des_cipher<DerivedT>
{
    using base_t = des_cipher<DerivedT>;

public:
    using typename base_t::word_type;

    template <typename QrkT>
    explicit desx_cipher(QrkT const& q) : base_t{ q } {}

    void expand_key(std::span<const unsigned char> key)
    {
        if (key.size() != 24) throw std::invalid_argument("desx: wrong key size, 24 bytes expected");
        base_t::expand_key(key.first(8));
        // the block words are little-endian: so are the whitening words, and the xor is bytewise
        pre_ = load(key.data() + 8);
        post_ = load(key.data() + 16);
    }

    void encrypt_block(const word_type* in, word_type* out) noexcept
    {
        word_type w = *in ^ pre_;
        base_t::encrypt_block(&w, out);
        *out ^= post_;
    }

    void decrypt_block(const word_type* in, word_type* out) noexcept
    {
        word_type w = *in ^ post_;
        base_t::decrypt_block(&w, out);
        *out ^= pre_;
    }

private:
    static word_type load(const unsigned char* p) noexcept
    {
        word_type v = 0;
        for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
        return v;
    }

    word_type pre_ = 0, post_ = 0;
};

struct desx_cipher_type_factory
{
    template <typename DerivedT>
    struct apply { using type = desx_cipher<DerivedT>; };
};

}
