/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// GMAC (NIST SP 800-38D): GCM with an empty plaintext; the message is the additional data.
//   H = E(K, 0^128); J0 = IV || 0^31 || 1 for a 12-byte IV, else GHASH(IV || pad || 0^64 || [len(IV)]_64)
//   tag = MSB_t(GHASH(M || pad || [len(M)]_64 || 0^64) ^ E(K, J0))
// The tag depends on the IV like a GCM tag: an IV must not authenticate two messages (the
// converter refuses a second one).

#include <cstring>
#include <memory>
#include <span>
#include <stdexcept>

#include "../quarks.hpp"
#include "cmac.hpp" // cmac_detail::cipher_traits
#include "gcm_policy.hpp"

namespace dataforge {

template <typename CipherQrkT, typename ErrorHandlerT>
class gmac_converter : public generic_pusher<ErrorHandlerT>
{
    using factory_t = typename cmac_detail::cipher_traits<CipherQrkT>::factory_type;
    static constexpr size_t bsz = 16;

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename SrcQrkT, typename QrkT>
    gmac_converter(SrcQrkT const&, QrkT const& q)
        : generic_pusher<ErrorHandlerT>{ q }
    {
        auto const& cq = q.cipher;
        if constexpr (requires { cq.mode.cmt; }) {
            if (cq.mode.cmt != cipher_mode_type::ECB) throw std::invalid_argument("GMAC: the cipher must be given without a mode");
        }
        switch (q.tag_size) {
        case 16: case 15: case 14: case 13: case 12: case 8: case 4: break;
        default: throw std::invalid_argument("GMAC: wrong tag size");
        }
        if (q.iv.empty()) throw std::invalid_argument("GMAC: empty IV");
        tag_size_ = q.tag_size;

        auto cipher = make_block_cipher_instance<factory_t>(cq, cq.key, "GMAC"); // 128-bit blocks only
        unsigned char b[bsz] = {};
        cipher->encrypt_bytes(b, b); // H
        gh_.init(b);
        unsigned char j0[bsz] = {};
        if (q.iv.size() == 12) {
            std::memcpy(j0, q.iv.data(), 12);
            j0[15] = 1;
        } else {
            gh_.bytes(j0, q.iv);
            std::memset(b, 0, bsz);
            aead_detail::store_be64(b + 8, uint64_t(q.iv.size()) * 8);
            gh_.block(j0, b);
        }
        cipher->encrypt_bytes(j0, ekj0_);
        std::memset(x_, 0, bsz);
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT&&)
    {
        if (check_lock()) return;
        auto sp = span_cast<const unsigned char>(ivals);
        update(sp.data(), sp.size());
    }

    template <Integral<8> LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT&& cons)
    {
        push(std::span{ &ival, 1 }, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    void finish(ConsumerT&& cons)
    {
        if (check_lock()) return;
        compute_tag();
        cons(std::span<const unsigned char>{ tag_, tag_size_ });
    }

    template <typename ProviderT>
    std::span<const output_element_type> pull(std::span<const input_element_type>& input, ProviderT p)
    {
        if (done_) return {};
        if (check_lock()) return {};
        for (;;) {
            if (input.empty()) {
                input = span_cast<const input_element_type>(p());
                if (input.empty()) break;
            }
            update(input.data(), input.size());
            input = {};
        }
        compute_tag();
        done_ = true;
        return { tag_, tag_size_ };
    }

    void reset() noexcept {}

private:
    bool check_lock() const
    {
        if (locked_) {
            this->on_error("GMAC: IV reuse, create a new quark with a fresh IV for another message", *this);
            return true;
        }
        return false;
    }

    void update(const unsigned char* data, size_t len) noexcept
    {
        bits_ += uint64_t(len) * 8;
        while (len) {
            const size_t k = (std::min)(len, bsz - n_);
            std::memcpy(buf_ + n_, data, k);
            n_ += k; data += k; len -= k;
            if (n_ == bsz) {
                gh_.block(x_, buf_);
                n_ = 0;
            }
        }
    }

    void compute_tag() noexcept
    {
        if (n_) {
            std::memset(buf_ + n_, 0, bsz - n_);
            gh_.block(x_, buf_);
            n_ = 0;
        }
        unsigned char lenblock[bsz];
        aead_detail::store_be64(lenblock, bits_);
        aead_detail::store_be64(lenblock + 8, 0);
        gh_.block(x_, lenblock);
        for (size_t i = 0; i < tag_size_; ++i) tag_[i] = static_cast<unsigned char>(x_[i] ^ ekj0_[i]);
        locked_ = true;
    }

    gcm_detail::ghash gh_;
    unsigned char ekj0_[bsz];
    unsigned char x_[bsz];
    unsigned char buf_[bsz];
    unsigned char tag_[bsz];
    size_t n_ = 0;
    uint64_t bits_ = 0;
    size_t tag_size_ = 16;
    bool locked_ = false;
    bool done_ = false;
};

}
