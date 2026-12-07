/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// XSalsa20-Poly1305, the secretbox of NaCl / libsodium (crypto_secretbox_xsalsa20poly1305):
//   the XSalsa20 keystream from block 0: its first 32 bytes are the Poly1305 one-time key, the
//   rest encrypts the message: C = P ^ keystream[32 ..]
//   tag = Poly1305(otk, C) (no associated data, no lengths)
//   output: tag || C (crypto_secretbox_easy; crypto_secretbox puts 16 zero bytes before it)
// The policy for message_converter: the tag comes first, so the message is collected.

#include <cstring>
#include <stdexcept>
#include <vector>

#include "salsa20.hpp"
#include "poly1305.hpp"
#include "../utility/aead_block_cipher.hpp" // aead_detail::equal_tags
#include "../utility/message_cipher.hpp" // message_cipher_detail::wipe

namespace dataforge {

class xsalsa20_poly1305_policy
{
public:
    static constexpr size_t tag_size = 16;
    static constexpr const char* iv_reuse_error =
        "xsalsa20-poly1305: nonce reuse, create a new quark with a fresh nonce to encrypt another message";

    // q.key (32 bytes), q.nonce (24 bytes): the keystream state is made from them here
    template <typename QrkT>
    void init(QrkT const& q)
    {
        ks0_.init(q.key, q.nonce, 0, 20, true);
    }

    const char* encrypt(std::vector<unsigned char>& data)
    {
        salsa20_keystream ks = ks0_;
        poly1305_state poly;
        if (const char* err = start(ks, poly); err) return err;
        if (const char* err = crypt(ks, data.data(), data.size()); err) return err;
        poly.update(data.data(), data.size());
        unsigned char tag[tag_size];
        poly.finish(tag);
        data.insert(data.begin(), tag, tag + tag_size);
        return nullptr;
    }

    const char* decrypt(std::vector<unsigned char>& data)
    {
        if (data.size() < tag_size) return "insufficient input data";
        salsa20_keystream ks = ks0_;
        poly1305_state poly;
        if (const char* err = start(ks, poly); err) return err;
        poly.update(data.data() + tag_size, data.size() - tag_size);
        unsigned char expected[tag_size];
        poly.finish(expected);
        if (!aead_detail::equal_tags(expected, data.data(), tag_size)) {
            message_cipher_detail::wipe(data);
            data.clear();
            return "authentication failed";
        }
        data.erase(data.begin(), data.begin() + tag_size);
        return crypt(ks, data.data(), data.size());
    }

private:
    // block 0: the one-time key and the first 32 bytes of the keystream for the message
    const char* start(salsa20_keystream& ks, poly1305_state& poly)
    {
        if (const char* err = ks.next_block(block_); err) return err;
        poly.init(block_);
        std::memset(block_, 0, 32);
        pos_ = 32;
        return nullptr;
    }

    const char* crypt(salsa20_keystream& ks, unsigned char* p, size_t n)
    {
        while (n) {
            if (pos_ == salsa20_keystream::block_size) {
                if (const char* err = ks.next_block(block_); err) return err;
                pos_ = 0;
            }
            const size_t k = (std::min)(n, salsa20_keystream::block_size - pos_);
            for (size_t i = 0; i < k; ++i) p[i] ^= block_[pos_ + i];
            pos_ += k; p += k; n -= k;
        }
        std::memset(block_, 0, sizeof block_);
        return nullptr;
    }

    salsa20_keystream ks0_; // at block 0
    unsigned char block_[salsa20_keystream::block_size];
    size_t pos_ = 0;
};

}
