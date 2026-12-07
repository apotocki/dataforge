/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The block cipher modes that generic_block_encrypter / generic_block_decrypter run byte by byte
// with the cipher alone (basic_block_cipher::encrypt_bytes / decrypt_bytes), outside the block
// pipeline of basic_block_cipher:
//   CBC with ciphertext stealing, NIST SP 800-38A addendum: padding_type cs1, cs2, cs3;
//   CFB-8 and CFB-1, NIST SP 800-38A: cipher_mode_type CFB8, CFB1.

#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <vector>

#include "dataforge/ciphers/modes.hpp"

namespace dataforge {

class bytewise_block_mode
{
public:
    // true if the mode is run here; throws std::invalid_argument for a combination that is not defined
    static bool applies(block_cipher_mode const& m)
    {
        if (m.cmt == cipher_mode_type::CFB8 || m.cmt == cipher_mode_type::CFB1) {
            if (m.pt != padding_type::none) {
                throw std::invalid_argument("CFB-8 and CFB-1 take no padding");
            }
            return true;
        }
        if (m.pt == padding_type::cs1 || m.pt == padding_type::cs2 || m.pt == padding_type::cs3) {
            if (m.cmt != cipher_mode_type::CBC) {
                throw std::invalid_argument("ciphertext stealing (padding_type::cs1, cs2, cs3) is defined for CBC only");
            }
            return true;
        }
        return false;
    }

    // bsz: the block size of the cipher in bytes
    bytewise_block_mode(block_cipher_mode const& m, size_t bsz)
        : mem_(6 * bsz), bsz_{ bsz }, cmt_{ m.cmt }, pt_{ m.pt }
    {
        std::memcpy(iv0(), m.iv.data(), (std::min)(m.iv.size(), bsz)); // a shorter IV is padded with zeros
        reset();
    }

    bytewise_block_mode(bytewise_block_mode const&) = default;
    bytewise_block_mode& operator=(bytewise_block_mode const&) = default;

    ~bytewise_block_mode()
    {
        wipe(mem_);
        wipe(out_);
    }

    void reset() noexcept
    {
        std::memcpy(iv(), iv0(), bsz_);
        n_ = 0;
        done_ = false;
    }

    // the output of the last process() / finish()
    std::vector<unsigned char>& out() noexcept { return out_; }

    // the pull model: the stream is finished
    bool done() const noexcept { return done_; }
    void set_done() noexcept { done_ = true; }

    // appends the output for the input to out()
    template <bool DecryptV, typename AlgT>
    void process(AlgT& alg, std::span<const unsigned char> in)
    {
        switch (cmt_) {
        case cipher_mode_type::CFB8:
            for (unsigned char x : in) {
                alg.encrypt_bytes(iv(), t1());
                const unsigned char y = x ^ t1()[0];
                std::memmove(iv(), iv() + 1, bsz_ - 1);
                iv()[bsz_ - 1] = DecryptV ? x : y;
                out_.push_back(y);
            }
            break;
        case cipher_mode_type::CFB1:
            for (unsigned char x : in) {
                unsigned char y = 0;
                for (int bit = 7; bit >= 0; --bit) {
                    alg.encrypt_bytes(iv(), t1());
                    const unsigned pb = (x >> bit) & 1;
                    const unsigned ob = pb ^ (t1()[0] >> 7);
                    y |= static_cast<unsigned char>(ob << bit);
                    shift_iv_bit(static_cast<unsigned char>(DecryptV ? pb : ob));
                }
                out_.push_back(y);
            }
            break;
        default: // CBC with ciphertext stealing: the last two blocks (up to) are kept for finish()
            while (!in.empty()) {
                if (n_ == 2 * bsz_) {
                    cbc_block<DecryptV>(alg, buf());
                    std::memmove(buf(), buf() + bsz_, bsz_);
                    n_ = bsz_;
                }
                const size_t cnt = (std::min)(2 * bsz_ - n_, in.size());
                std::memcpy(buf() + n_, in.data(), cnt);
                n_ += cnt;
                in = in.subspan(cnt);
            }
        }
    }

    // appends the end of the output to out() and resets the state
    template <bool DecryptV, typename AlgT, typename ErrorH>
    void finish(AlgT& alg, ErrorH const& errh)
    {
        const size_t b = bsz_, len = n_;
        if (cmt_ == cipher_mode_type::CBC && len) {
            if (len < b) {
                reset();
                errh.on_error("insufficient input data", errh);
                return;
            }
            if (len == b || (len == 2 * b && pt_ != padding_type::cs3)) {
                // no partial block, and no swap of the last two blocks: plain CBC
                for (size_t off = 0; off < len; off += b) cbc_block<DecryptV>(alg, buf() + off);
            } else {
                const size_t d = len - b; // the size of the last (partial) block
                if constexpr (!DecryptV) {
                    unsigned char* c1 = t2(); // C(n-1)
                    for (size_t i = 0; i < b; ++i) c1[i] = buf()[i] ^ iv()[i];
                    alg.encrypt_bytes(c1, c1);
                    unsigned char* cn = t1(); // Cn = E(C(n-1) ^ (Pn || 0))
                    for (size_t i = 0; i < b; ++i) cn[i] = c1[i] ^ (i < d ? buf()[b + i] : 0);
                    alg.encrypt_bytes(cn, cn);
                    if (pt_ == padding_type::cs1) {
                        append(c1, d); append(cn, b);
                    } else {
                        append(cn, b); append(c1, d);
                    }
                } else {
                    const unsigned char* x = pt_ == padding_type::cs1 ? buf() : buf() + b;  // C(n-1)*, d bytes
                    const unsigned char* cn = pt_ == padding_type::cs1 ? buf() + d : buf(); // Cn
                    unsigned char* z = t1();
                    alg.decrypt_bytes(cn, z); // Z = C(n-1) ^ (Pn || 0)
                    unsigned char* pn = t2();
                    for (size_t i = 0; i < d; ++i) pn[i] = z[i] ^ x[i];
                    std::memcpy(z, x, d); // C(n-1) = C(n-1)* || the rest of Z
                    alg.decrypt_bytes(z, z);
                    for (size_t i = 0; i < b; ++i) z[i] ^= iv()[i];
                    append(z, b); append(pn, d);
                }
            }
        }
        reset();
    }

private:
    unsigned char* iv0() noexcept { return mem_.data(); }
    unsigned char* iv() noexcept { return mem_.data() + bsz_; }
    unsigned char* buf() noexcept { return mem_.data() + 2 * bsz_; } // two blocks
    unsigned char* t1() noexcept { return mem_.data() + 4 * bsz_; }
    unsigned char* t2() noexcept { return mem_.data() + 5 * bsz_; }

    void append(const unsigned char* p, size_t n) { out_.insert(out_.end(), p, p + n); }

    template <bool DecryptV, typename AlgT>
    void cbc_block(AlgT& alg, const unsigned char* in)
    {
        unsigned char* t = t1();
        if constexpr (!DecryptV) {
            for (size_t i = 0; i < bsz_; ++i) t[i] = in[i] ^ iv()[i];
            alg.encrypt_bytes(t, iv());
            append(iv(), bsz_);
        } else {
            alg.decrypt_bytes(in, t);
            for (size_t i = 0; i < bsz_; ++i) t[i] ^= iv()[i];
            std::memcpy(iv(), in, bsz_);
            append(t, bsz_);
        }
    }

    // the register shifted left by one bit, the bit in at the end
    void shift_iv_bit(unsigned char bit) noexcept
    {
        unsigned char* r = iv();
        for (size_t i = 0; i + 1 < bsz_; ++i) {
            r[i] = static_cast<unsigned char>((r[i] << 1) | (r[i + 1] >> 7));
        }
        r[bsz_ - 1] = static_cast<unsigned char>((r[bsz_ - 1] << 1) | bit);
    }

    static void wipe(std::vector<unsigned char>& v) noexcept
    {
        volatile unsigned char* p = v.data();
        for (size_t i = 0; i < v.size(); ++i) p[i] = 0;
    }

    std::vector<unsigned char> mem_; // iv0 | iv | buf (two blocks) | t1 | t2
    std::vector<unsigned char> out_;
    size_t bsz_;
    size_t n_ = 0; // bytes in buf
    cipher_mode_type cmt_;
    padding_type pt_;
    bool done_ = false;
};

}
