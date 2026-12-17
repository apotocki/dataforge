/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The modes of DSTU 7624:2014 for Kalyna (128, 256 and 512-bit blocks), whole-message policies of
// message_cipher_converter. They follow Bouncy Castle (KGCMBlockCipher, KGMac, KCCMBlockCipher,
// KXTSBlockCipher, DSTU7624WrapEngine, DSTU7624Mac); the CMAC of a message that is not a multiple of
// the block size follows Cryptonite (Bouncy Castle refuses it).
//
//   GCM:  H = E(0); GHASH in GF(2^n) with the little-endian polynomial basis (x^128 + x^7 + x^2 + x + 1,
//         x^256 + x^10 + x^5 + x^2 + 1, x^512 + x^8 + x^5 + x^2 + 1) over the zero-padded A and C, then
//         the bit lengths of A and C added at the bytes 0 and n/16 (no multiplication); T = E(that).
//         The counter of the encryption: s = E(IV), the IV padded with zeros on the left to a block;
//         s = s + 1 (little-endian) before each block.
//   GMAC: the GCM tag over the message as A, an empty C (the IV is not used).
//   CCM:  G1 = N (zero-padded) with the 32-bit little-endian length of P and a flag byte; the MAC
//         is the CBC-MAC of G1, the length of A with A, P (zero-padded); the counter s = E(N),
//         s = s + 1 before each block of P and before the block that masks the MAC.
//   XTS:  T = E(IV) with the same key; for each block T = T * x, C = E(P ^ T) ^ T.
//   KW:   P || 0^n in half blocks, 6 (h - 1) rounds (h half blocks), the round number in the first
//         4 bytes of the second half, little-endian; unwrapping checks the zero block.
//   CMAC: the CBC-MAC with the last block XORed with E(0); a short last block is padded with 0x80
//         and zeros and XORed with E(1, 0, ..., 0).
//
// The functionality, not the constant time, is the goal (see the README).

#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include "message_cipher.hpp"

namespace dataforge {

namespace dstu7624_detail {

// at most 512 bits
inline constexpr size_t max_words = 8;

inline void load_le(const unsigned char* p, size_t bsz, uint_least64_t* w) noexcept
{
    for (size_t i = 0; i < bsz / 8; ++i) {
        uint_least64_t v = 0;
        for (size_t b = 8; b > 0; --b) v = (v << 8) | p[8 * i + b - 1];
        w[i] = v;
    }
}

inline void store_le(const uint_least64_t* w, size_t bsz, unsigned char* p) noexcept
{
    for (size_t i = 0; i < bsz / 8; ++i) {
        uint_least64_t v = w[i];
        for (size_t b = 0; b < 8; ++b, v >>= 8) p[8 * i + b] = static_cast<unsigned char>(v);
    }
}

// Kalyna's blocks: 16, 32 or 64 bytes (max_words words), what the buffers of the modes hold
inline void check_block_size(size_t bsz)
{
    if (bsz % 16 || bsz > 8 * max_words) throw std::logic_error("DSTU 7624: wrong block size " + std::to_string(bsz));
}

// the low terms of the reduction polynomial for a block of bsz bytes
inline uint_least64_t poly(size_t bsz) noexcept
{
    return bsz == 16 ? 0x87 : bsz == 32 ? 0x425 : 0x125;
}

// z = z * x
inline void dbl(uint_least64_t* z, size_t bsz) noexcept
{
    const size_t n = bsz / 8;
    uint_least64_t c = 0;
    for (size_t i = 0; i < n; ++i) {
        const uint_least64_t bit = z[i] >> 63;
        z[i] = (z[i] << 1) ^ c;
        c = bit;
    }
    z[0] ^= poly(bsz) & (0 - c);
}

// z = x * y
inline void mul(const uint_least64_t* x, const uint_least64_t* y, uint_least64_t* z, size_t bsz) noexcept
{
    const size_t n = bsz / 8;
    uint_least64_t r[max_words] = {}, v[max_words];
    std::memcpy(v, y, n * 8);
    for (size_t i = 0; i < n; ++i) {
        uint_least64_t xi = x[i];
        for (int b = 0; b < 64; ++b, xi >>= 1) {
            const uint_least64_t m = 0 - (xi & 1);
            for (size_t k = 0; k < n; ++k) r[k] ^= v[k] & m;
            dbl(v, bsz);
        }
    }
    std::memcpy(z, r, n * 8);
}

// s = s + 1, the block a little-endian number
inline void increment(unsigned char* s, size_t bsz) noexcept
{
    for (size_t i = 0; i < bsz && ++s[i] == 0; ++i);
}

// the counter mode of DSTU 7624: s = E(iv); s = s + 1, p ^= E(s) for each block
template <typename CipherT>
void kctr(CipherT& c, const unsigned char* iv, unsigned char* p, size_t len)
{
    const size_t bsz = c.block_size();
    unsigned char s[64], g[64];
    c.encrypt_bytes(iv, s);
    for (size_t pos = 0; pos < len; pos += bsz) {
        increment(s, bsz);
        c.encrypt_bytes(s, g);
        const size_t k = (std::min)(bsz, len - pos);
        for (size_t i = 0; i < k; ++i) p[pos + i] ^= g[i];
    }
}

// the GCM tag: GHASH over a and d (zero-padded), the bit lengths, E
template <typename CipherT>
void kgcm_tag(CipherT& c, const unsigned char* a, size_t alen, const unsigned char* d, size_t dlen, unsigned char* tag)
{
    const size_t bsz = c.block_size();
    check_block_size(bsz);
    unsigned char blk[64] = {};
    uint_least64_t h[max_words], b[max_words] = {}, t[max_words];
    c.encrypt_bytes(blk, blk);
    load_le(blk, bsz, h);
    auto absorb = [&](const unsigned char* p, size_t len) {
        for (size_t pos = 0; pos < len; pos += bsz) {
            const size_t k = (std::min)(bsz, len - pos);
            std::memset(blk, 0, bsz);
            std::memcpy(blk, p + pos, k);
            load_le(blk, bsz, t);
            for (size_t i = 0; i < bsz / 8; ++i) b[i] ^= t[i];
            mul(b, h, b, bsz);
        }
    };
    absorb(a, alen);
    absorb(d, dlen);
    b[0] ^= static_cast<uint_least64_t>(alen) << 3;
    b[bsz / 16] ^= static_cast<uint_least64_t>(dlen) << 3;
    store_le(b, bsz, blk);
    c.encrypt_bytes(blk, tag);
}

inline void check_tag(const char* name, size_t tag_size, size_t bsz, size_t min_size)
{
    if (tag_size < min_size || tag_size > bsz) {
        throw std::invalid_argument(std::string{ name } + ": wrong tag size, " + std::to_string(min_size) + " to " + std::to_string(bsz) + " bytes expected");
    }
}

inline const char* fail(std::vector<unsigned char>& data, const char* err) noexcept
{
    message_cipher_detail::wipe(data);
    data.clear();
    return err;
}

}

// ---- GCM

class dstu_gcm_policy
{
public:
    static constexpr const char* name = "DSTU 7624 GCM";
    static constexpr const char* iv_reuse_error = "DSTU 7624 GCM: IV reuse, create a new quark with a fresh IV to encrypt another message";
    static constexpr bool any_block = true;

    template <typename ModeT>
    void init(ModeT const& m)
    {
        iv_.assign(m.iv.begin(), m.iv.end());
        aad_.assign(m.aad.begin(), m.aad.end());
        tag_size_ = m.tag_size;
    }

    void set_block_size(size_t bsz)
    {
        if (iv_.empty() || iv_.size() > bsz) throw std::invalid_argument("DSTU 7624 GCM: wrong IV size, 1 to " + std::to_string(bsz) + " bytes expected");
        if (!tag_size_) tag_size_ = bsz;
        dstu7624_detail::check_tag(name, tag_size_, bsz, 8);
        // the IV padded with zeros on the left
        iv_.insert(iv_.begin(), bsz - iv_.size(), 0);
    }

    template <typename CipherT>
    const char* encrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        if (data.empty() && aad_.empty()) return "DSTU 7624 GCM: the message and the associated data are both empty";
        dstu7624_detail::kctr(c, iv_.data(), data.data(), data.size());
        unsigned char tag[64];
        dstu7624_detail::kgcm_tag(c, aad_.data(), aad_.size(), data.data(), data.size(), tag);
        data.insert(data.end(), tag, tag + tag_size_);
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        if (data.size() < tag_size_) return "insufficient input data";
        const size_t clen = data.size() - tag_size_;
        if (!clen && aad_.empty()) return "DSTU 7624 GCM: the message and the associated data are both empty";
        unsigned char tag[64];
        dstu7624_detail::kgcm_tag(c, aad_.data(), aad_.size(), data.data(), clen, tag);
        if (!message_cipher_detail::equal_ct(tag, data.data() + clen, tag_size_)) return dstu7624_detail::fail(data, "authentication failed");
        data.resize(clen);
        dstu7624_detail::kctr(c, iv_.data(), data.data(), clen);
        return nullptr;
    }

private:
    std::vector<unsigned char> iv_, aad_;
    size_t tag_size_ = 0;
};

// ---- GMAC: the tag only

class dstu_gmac_policy
{
public:
    static constexpr const char* name = "DSTU 7624 GMAC";
    static constexpr bool any_block = true;

    template <typename ModeT>
    void init(ModeT const& m) { tag_size_ = m.tag_size; }

    void set_block_size(size_t bsz)
    {
        if (!tag_size_) tag_size_ = bsz;
        dstu7624_detail::check_tag(name, tag_size_, bsz, 8);
    }

    template <typename CipherT>
    const char* encrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        if (data.empty()) return "DSTU 7624 GMAC: the message is empty";
        unsigned char tag[64];
        dstu7624_detail::kgcm_tag(c, data.data(), data.size(), nullptr, 0, tag);
        message_cipher_detail::wipe(data);
        data.assign(tag, tag + tag_size_);
        return nullptr;
    }

private:
    size_t tag_size_ = 0;
};

// ---- CCM

class dstu_ccm_policy
{
public:
    static constexpr const char* name = "DSTU 7624 CCM";
    static constexpr const char* iv_reuse_error = "DSTU 7624 CCM: nonce reuse, create a new quark with a fresh nonce to encrypt another message";
    static constexpr bool any_block = true;

    template <typename ModeT>
    void init(ModeT const& m)
    {
        if (m.nb != 4 && m.nb != 6 && m.nb != 8) throw std::invalid_argument("DSTU 7624 CCM: wrong Nb, 4, 6 or 8 expected");
        nonce_.assign(m.nonce.begin(), m.nonce.end());
        aad_.assign(m.aad.begin(), m.aad.end());
        tag_size_ = m.tag_size;
        nb_ = m.nb;
    }

    void set_block_size(size_t bsz)
    {
        if (nonce_.empty() || nonce_.size() > bsz) throw std::invalid_argument("DSTU 7624 CCM: wrong nonce size, 1 to " + std::to_string(bsz) + " bytes expected");
        if (!tag_size_) tag_size_ = bsz;
        if ((tag_size_ != 8 && tag_size_ != 16 && tag_size_ != 32 && tag_size_ != 48 && tag_size_ != 64) || tag_size_ > bsz) {
            throw std::invalid_argument("DSTU 7624 CCM: wrong tag size, 8, 16, 32, 48 or 64 bytes (at most the block) expected");
        }
        // the nonce padded with zeros on the right
        nonce_.resize(bsz, 0);
    }

    template <typename CipherT>
    const char* encrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        if (static_cast<uint_least64_t>(data.size()) >> 32) return "DSTU 7624 CCM: the message is too long";
        const size_t bsz = c.block_size();
        unsigned char mac[64], s[64], g[64];
        calculate_mac(c, data.data(), data.size(), mac);
        c.encrypt_bytes(nonce_.data(), s);
        gamma(c, s, data.data(), data.size());
        dstu7624_detail::increment(s, bsz);
        c.encrypt_bytes(s, g);
        for (size_t i = 0; i < tag_size_; ++i) mac[i] ^= g[i];
        data.insert(data.end(), mac, mac + tag_size_);
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        if (data.size() < tag_size_) return "insufficient input data";
        const size_t plen = data.size() - tag_size_;
        if (static_cast<uint_least64_t>(plen) >> 32) return "DSTU 7624 CCM: the message is too long";
        const size_t bsz = c.block_size();
        unsigned char received[64], mac[64], s[64], g[64];
        std::memcpy(received, data.data() + plen, tag_size_);
        data.resize(plen);
        c.encrypt_bytes(nonce_.data(), s);
        gamma(c, s, data.data(), plen);
        dstu7624_detail::increment(s, bsz);
        c.encrypt_bytes(s, g);
        for (size_t i = 0; i < tag_size_; ++i) received[i] ^= g[i];
        calculate_mac(c, data.data(), plen, mac);
        if (!message_cipher_detail::equal_ct(mac, received, tag_size_)) return dstu7624_detail::fail(data, "authentication failed");
        return nullptr;
    }

private:
    template <typename CipherT>
    static void gamma(CipherT& c, unsigned char* s, unsigned char* p, size_t len)
    {
        const size_t bsz = c.block_size();
        unsigned char g[64];
        for (size_t pos = 0; pos < len; pos += bsz) {
            dstu7624_detail::increment(s, bsz);
            c.encrypt_bytes(s, g);
            const size_t k = (std::min)(bsz, len - pos);
            for (size_t i = 0; i < k; ++i) p[pos + i] ^= g[i];
        }
    }

    unsigned char flag() const noexcept
    {
        const unsigned int code = tag_size_ == 8 ? 2 : tag_size_ == 16 ? 3 : tag_size_ == 32 ? 4 : tag_size_ == 48 ? 5 : 6;
        return static_cast<unsigned char>((aad_.empty() ? 0 : 0x80) | (code << 4) | (nb_ - 1));
    }

    static void put_le32(unsigned char* p, size_t v) noexcept
    {
        for (int i = 0; i < 4; ++i, v >>= 8) p[i] = static_cast<unsigned char>(v);
    }

    template <typename CipherT>
    void calculate_mac(CipherT& c, const unsigned char* p, size_t plen, unsigned char* mac) const
    {
        const size_t bsz = c.block_size();
        unsigned char blk[64] = {};
        // G1: the nonce, the length of P, the flag
        std::memcpy(blk, nonce_.data(), bsz - nb_ - 1);
        put_le32(blk + bsz - nb_ - 1, plen);
        blk[bsz - 1] = flag();
        c.encrypt_bytes(blk, mac);
        auto absorb = [&](const unsigned char* d, size_t len) {
            for (size_t pos = 0; pos < len; pos += bsz) {
                const size_t k = (std::min)(bsz, len - pos);
                for (size_t i = 0; i < k; ++i) mac[i] ^= d[pos + i];
                c.encrypt_bytes(mac, mac);
            }
        };
        if (const size_t a = aad_.size(); a) {
            // G2: the length of A, with A itself if it fits
            std::memset(blk, 0, bsz);
            put_le32(blk, a);
            const bool fits = a <= bsz - nb_;
            if (fits) std::memcpy(blk + nb_, aad_.data(), a);
            for (size_t i = 0; i < bsz; ++i) mac[i] ^= blk[i];
            c.encrypt_bytes(mac, mac);
            if (!fits) absorb(aad_.data(), a);
        }
        absorb(p, plen);
    }

    std::vector<unsigned char> nonce_, aad_;
    size_t tag_size_ = 0;
    size_t nb_ = 4;
};

// ---- XTS

class dstu_xts_policy
{
public:
    static constexpr const char* name = "DSTU 7624 XTS";
    static constexpr bool any_block = true;

    template <typename ModeT>
    void init(ModeT const& m) { iv_.assign(m.iv.begin(), m.iv.end()); }

    void set_block_size(size_t bsz)
    {
        if (iv_.size() != bsz) throw std::invalid_argument("DSTU 7624 XTS: wrong IV size, " + std::to_string(bsz) + " bytes expected");
    }

    template <typename CipherT>
    const char* encrypt(CipherT& c, std::vector<unsigned char>& data) { return run<false>(c, data); }

    template <typename CipherT>
    const char* decrypt(CipherT& c, std::vector<unsigned char>& data) { return run<true>(c, data); }

private:
    template <bool DecryptV, typename CipherT>
    const char* run(CipherT& c, std::vector<unsigned char>& data) const
    {
        const size_t bsz = c.block_size();
        dstu7624_detail::check_block_size(bsz);
        if (data.size() % bsz) return "DSTU 7624 XTS: the data must be a multiple of the block size";
        unsigned char t[64], blk[64];
        uint_least64_t tw[dstu7624_detail::max_words];
        c.encrypt_bytes(iv_.data(), t);
        dstu7624_detail::load_le(t, bsz, tw);
        for (size_t pos = 0; pos < data.size(); pos += bsz) {
            dstu7624_detail::dbl(tw, bsz);
            dstu7624_detail::store_le(tw, bsz, t);
            for (size_t i = 0; i < bsz; ++i) blk[i] = data[pos + i] ^ t[i];
            if constexpr (DecryptV) c.decrypt_bytes(blk, blk); else c.encrypt_bytes(blk, blk);
            for (size_t i = 0; i < bsz; ++i) data[pos + i] = blk[i] ^ t[i];
        }
        return nullptr;
    }

    std::vector<unsigned char> iv_;
};

// ---- KW

class dstu_kw_policy
{
public:
    static constexpr const char* name = "DSTU 7624 KW";
    static constexpr bool any_block = true;

    template <typename ModeT>
    void init(ModeT const&) {}

    template <typename CipherT>
    const char* encrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        const size_t bsz = c.block_size(), hb = bsz / 2;
        if (data.empty() || data.size() % bsz) return "DSTU 7624 KW: the key data must be a non-empty multiple of the block size";
        data.resize(data.size() + bsz, 0); // the check block
        const size_t n = data.size() / hb; // half blocks
        const uint_least64_t v = 6 * static_cast<uint_least64_t>(n - 1);
        unsigned char blk[64];
        // B = data[0, hb), the others shift down by one half block each round
        for (uint_least64_t j = 1; j <= v; ++j) {
            std::memcpy(blk, data.data(), hb);
            std::memcpy(blk + hb, data.data() + hb, hb);
            c.encrypt_bytes(blk, blk);
            xor_counter(blk + hb, j);
            std::memcpy(data.data(), blk + hb, hb);
            std::memmove(data.data() + hb, data.data() + 2 * hb, (n - 2) * hb);
            std::memcpy(data.data() + (n - 1) * hb, blk, hb);
        }
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        const size_t bsz = c.block_size(), hb = bsz / 2;
        if (data.size() < 2 * bsz || data.size() % bsz) return "DSTU 7624 KW: wrong size of the wrapped key";
        const size_t n = data.size() / hb;
        const uint_least64_t v = 6 * static_cast<uint_least64_t>(n - 1);
        unsigned char blk[64];
        for (uint_least64_t j = v; j >= 1; --j) {
            std::memcpy(blk, data.data() + (n - 1) * hb, hb);
            std::memcpy(blk + hb, data.data(), hb);
            xor_counter(blk + hb, j);
            c.decrypt_bytes(blk, blk);
            std::memcpy(data.data(), blk, hb);
            std::memmove(data.data() + 2 * hb, data.data() + hb, (n - 2) * hb);
            std::memcpy(data.data() + hb, blk + hb, hb);
        }
        unsigned char nz = 0;
        for (size_t i = data.size() - bsz; i < data.size(); ++i) nz |= data[i];
        if (nz) return dstu7624_detail::fail(data, "DSTU 7624 KW: integrity check failed");
        data.resize(data.size() - bsz);
        return nullptr;
    }

private:
    static void xor_counter(unsigned char* p, uint_least64_t j) noexcept
    {
        for (int i = 0; i < 4; ++i, j >>= 8) p[i] ^= static_cast<unsigned char>(j);
    }
};

// ---- CMAC: the tag only

class dstu_cmac_policy
{
public:
    static constexpr const char* name = "DSTU 7624 CMAC";
    static constexpr bool any_block = true;

    template <typename ModeT>
    void init(ModeT const& m) { tag_size_ = m.tag_size; }

    void set_block_size(size_t bsz)
    {
        if (!tag_size_) tag_size_ = bsz;
        dstu7624_detail::check_tag(name, tag_size_, bsz, 1);
    }

    template <typename CipherT>
    const char* encrypt(CipherT& c, std::vector<unsigned char>& data)
    {
        if (data.empty()) return "DSTU 7624 CMAC: the message is empty";
        const size_t bsz = c.block_size();
        unsigned char y[64] = {}, last[64] = {}, k[64] = {};
        const size_t full = (data.size() - 1) / bsz; // the blocks before the last one
        for (size_t b = 0; b < full; ++b) {
            for (size_t i = 0; i < bsz; ++i) y[i] ^= data[b * bsz + i];
            c.encrypt_bytes(y, y);
        }
        const size_t rest = data.size() - full * bsz;
        std::memcpy(last, data.data() + full * bsz, rest);
        if (rest < bsz) {
            last[rest] = 0x80;
            k[0] = 1;
        }
        c.encrypt_bytes(k, k);
        for (size_t i = 0; i < bsz; ++i) y[i] ^= last[i] ^ k[i];
        c.encrypt_bytes(y, y);
        message_cipher_detail::wipe(data);
        data.assign(y, y + tag_size_);
        return nullptr;
    }

private:
    size_t tag_size_ = 0;
};

template <class AlgoFactoryT, typename ErrorHandlerT>
using dstu_gcm_encrypter = message_cipher_converter<AlgoFactoryT, dstu_gcm_policy, ErrorHandlerT, false>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using dstu_gcm_decrypter = message_cipher_converter<AlgoFactoryT, dstu_gcm_policy, ErrorHandlerT, true>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using dstu_gmac_encrypter = message_cipher_converter<AlgoFactoryT, dstu_gmac_policy, ErrorHandlerT, false>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using dstu_ccm_encrypter = message_cipher_converter<AlgoFactoryT, dstu_ccm_policy, ErrorHandlerT, false>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using dstu_ccm_decrypter = message_cipher_converter<AlgoFactoryT, dstu_ccm_policy, ErrorHandlerT, true>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using dstu_xts_encrypter = message_cipher_converter<AlgoFactoryT, dstu_xts_policy, ErrorHandlerT, false>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using dstu_xts_decrypter = message_cipher_converter<AlgoFactoryT, dstu_xts_policy, ErrorHandlerT, true>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using dstu_kw_encrypter = message_cipher_converter<AlgoFactoryT, dstu_kw_policy, ErrorHandlerT, false>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using dstu_kw_decrypter = message_cipher_converter<AlgoFactoryT, dstu_kw_policy, ErrorHandlerT, true>;
template <class AlgoFactoryT, typename ErrorHandlerT>
using dstu_cmac_encrypter = message_cipher_converter<AlgoFactoryT, dstu_cmac_policy, ErrorHandlerT, false>;

}
