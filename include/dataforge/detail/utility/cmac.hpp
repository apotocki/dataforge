/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// CMAC (NIST SP 800-38B, RFC 4493; OMAC1), the same as the MAC of GOST R 34.13-2015:
//   L = E_K(0), K1 = dbl(L), K2 = dbl(K1); dbl: shift left by one bit, xor Rb into the last byte if
//   a bit falls out (Rb = 0x87 for 128-bit blocks, 0x1b for 64-bit ones)
//   the message in blocks M_1 .. M_n; the last one xor K1 if it is complete, else padded with
//   10..0 and xor K2; CBC-MAC with a zero IV; the tag is the first tag_size bytes

#include <cstring>
#include <memory>
#include <span>
#include <stdexcept>
#include <type_traits>

#include "../quarks.hpp"
#include "block_cipher_instance.hpp"
#include "basic_block_cipher.hpp"

namespace dataforge {

template <typename CipherQrkT> struct cmac_qrk;

namespace cmac_detail {

// the algorithm factory of a block cipher quark, from its encrypter (the quark without a mode)
template <typename T> struct encrypter_factory { static constexpr bool ok = false; };

template <class AlgoFactoryT, size_t MV, typename AllocatorT, typename ErrorHandlerT>
struct encrypter_factory<generic_block_encrypter<shared_algorithm<basic_block_cipher<AlgoFactoryT, MV, AllocatorT>>, ErrorHandlerT>>
{
    static constexpr bool ok = true;
    using type = AlgoFactoryT;
};

template <typename CipherQrkT>
struct cipher_traits
{
    using encrypter_type = typename cvt_resolver<int_qrk<8, void>, CipherQrkT>::type;
    static_assert(encrypter_factory<encrypter_type>::ok, "cmac: a block cipher quark without a mode is expected, e.g. aes(128, key)");
    using factory_type = typename encrypter_factory<encrypter_type>::type;
};

inline void dbl(unsigned char* b, size_t bsz) noexcept
{
    const unsigned char rb = bsz == 16 ? 0x87 : 0x1b;
    const unsigned char msb = b[0] >> 7;
    for (size_t i = 0; i + 1 < bsz; ++i) b[i] = static_cast<unsigned char>((b[i] << 1) | (b[i + 1] >> 7));
    b[bsz - 1] = static_cast<unsigned char>((b[bsz - 1] << 1) ^ (rb & (0u - msb)));
}

// Has the interface of a hash implementation, so the digest pusher wraps it (push, pull, reset).
template <typename CipherQrkT>
class cmac_impl
{
    using factory_t = typename cipher_traits<CipherQrkT>::factory_type;
    using instance_t = block_cipher_instance<factory_t>;

public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit cmac_impl(cmac_qrk<CipherQrkT> const& q)
    {
        auto const& cq = q.cipher;
        if constexpr (requires { cq.mode.cmt; }) {
            if (cq.mode.cmt != cipher_mode_type::ECB) throw std::invalid_argument("CMAC: the cipher must be given without a mode");
        }
        cipher_ = make_block_cipher_instance<factory_t>(cq, cq.key, "CMAC", true);
        bsz_ = cipher_->block_size();
        tag_size_ = q.tag_size ? q.tag_size : bsz_;
        if (tag_size_ > bsz_) throw std::invalid_argument("CMAC: the tag size must not exceed the block size");
        std::memset(k1_, 0, sizeof k1_);
        cipher_->encrypt_bytes(k1_, k1_);
        dbl(k1_, bsz_);
        std::memcpy(k2_, k1_, bsz_);
        dbl(k2_, bsz_);
        reset();
    }

    size_t digest_length() const noexcept { return tag_size_; }
    std::span<digest_word_type> digest_span() noexcept { return { tag_, tag_size_ }; }

    void input(const void* vdata, size_t len)
    {
        auto data = static_cast<const unsigned char*>(vdata);
        while (len) {
            if (n_ == bsz_) { // a complete block that is not the last one
                for (size_t i = 0; i < bsz_; ++i) x_[i] ^= buf_[i];
                cipher_->encrypt_bytes(x_, x_);
                n_ = 0;
            }
            const size_t k = (std::min)(len, bsz_ - n_);
            std::memcpy(buf_ + n_, data, k);
            n_ += k; data += k; len -= k;
        }
    }

    void finalize()
    {
        if (n_ == bsz_) {
            for (size_t i = 0; i < bsz_; ++i) x_[i] ^= buf_[i] ^ k1_[i];
        } else {
            buf_[n_] = 0x80;
            std::memset(buf_ + n_ + 1, 0, bsz_ - n_ - 1);
            for (size_t i = 0; i < bsz_; ++i) x_[i] ^= buf_[i] ^ k2_[i];
        }
        cipher_->encrypt_bytes(x_, x_);
        std::memcpy(tag_, x_, tag_size_);
    }

    void reset() noexcept
    {
        std::memset(x_, 0, sizeof x_);
        n_ = 0;
    }

private:
    std::shared_ptr<instance_t> cipher_;
    size_t bsz_;
    size_t tag_size_;
    size_t n_;
    unsigned char k1_[16], k2_[16], x_[16], buf_[16], tag_[16];
};

}}
