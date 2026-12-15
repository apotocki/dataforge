/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// AEGIS-128L, AEGIS-256 and their parallel modes AEGIS-128X, AEGIS-256X (draft-irtf-cfrg-aegis-aead):
// the policy for aead_stream_cipher, and the MACs (AEGISMAC). The state is 8 (128L) or 6 (256) AES
// blocks updated with the AES round function, D of them for the parallel modes (D = 2 or 4; D = 1
// is 128L / 256 itself); the input block is 32 D (128L) or 16 D (256) bytes. The last partial block
// is zero-padded; the tag is 16 or 32 bytes.
//
// The AES round here uses lookup tables indexed by the state (as the AES implementation of the
// library): it is not protected against cache-timing attacks.

#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>

#include "../utility/aead_block_cipher.hpp" // aead_detail::equal_tags, aead_stream_cipher
#include "aes.hpp"                          // aes_detail::sbox

namespace dataforge {

namespace aegis_detail {

// an AES block: 16 bytes in little-endian words (its own type, so that the operators below are
// found by argument-dependent lookup)
struct block
{
    uint_least32_t w[4];

    uint_least32_t& operator[](int i) noexcept { return w[i]; }
    uint_least32_t operator[](int i) const noexcept { return w[i]; }
};

struct tables
{
    uint_least32_t te[4][256];

    tables() noexcept
    {
        for (unsigned int x = 0; x < 256; ++x) {
            const uint_least32_t s = aes_detail::sbox[x / 16][x % 16];
            const uint_least32_t s2 = ((s << 1) ^ ((s & 0x80) ? 0x1b : 0)) & 0xff;
            const uint_least32_t s3 = s2 ^ s;
            // the column (2s, s, s, 3s), byte 0 first; the others are its rotations
            const uint_least32_t t = s2 | (s << 8) | (s << 16) | (s3 << 24);
            te[0][x] = t;
            te[1][x] = ((t << 8) | (t >> 24)) & 0xffffffff;
            te[2][x] = ((t << 16) | (t >> 16)) & 0xffffffff;
            te[3][x] = ((t << 24) | (t >> 8)) & 0xffffffff;
        }
    }
};

inline tables const& get_tables() noexcept
{
    static const tables t;
    return t;
}

// AESRound(in, rk) = MixColumns(ShiftRows(SubBytes(in))) ^ rk
inline block aes_round(block const& in, block const& rk) noexcept
{
    auto const& t = get_tables().te;
    block out;
    for (int c = 0; c < 4; ++c) {
        out[c] = t[0][in[c] & 0xff]
            ^ t[1][(in[(c + 1) & 3] >> 8) & 0xff]
            ^ t[2][(in[(c + 2) & 3] >> 16) & 0xff]
            ^ t[3][(in[(c + 3) & 3] >> 24) & 0xff]
            ^ rk[c];
    }
    return out;
}

inline block load(const unsigned char* p) noexcept
{
    block b;
    for (int i = 0; i < 4; ++i) {
        b[i] = uint_least32_t(p[4 * i]) | (uint_least32_t(p[4 * i + 1]) << 8) | (uint_least32_t(p[4 * i + 2]) << 16) | (uint_least32_t(p[4 * i + 3]) << 24);
    }
    return b;
}

inline void store(unsigned char* p, block const& b) noexcept
{
    for (int i = 0; i < 4; ++i) {
        for (int k = 0; k < 4; ++k) p[4 * i + k] = static_cast<unsigned char>(b[i] >> (8 * k));
    }
}

inline block operator^(block const& a, block const& b) noexcept
{
    return { a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3] };
}

inline block operator&(block const& a, block const& b) noexcept
{
    return { a[0] & b[0], a[1] & b[1], a[2] & b[2], a[3] & b[3] };
}

inline constexpr unsigned char c0_bytes[16] = { 0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62 };
inline constexpr unsigned char c1_bytes[16] = { 0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd };

}

// The state of AEGIS-128L (L128) or AEGIS-256 with D lanes (128X / 256X for D > 1)
template <bool L128, size_t D>
class aegis_core
{
public:
    using block = aegis_detail::block;
    static constexpr size_t nblocks = L128 ? 8 : 6;
    static constexpr size_t key_size = L128 ? 16 : 32;
    static constexpr size_t rate = (L128 ? 32 : 16) * D;

    ~aegis_core() { wipe(); }

    void wipe() noexcept
    {
        volatile unsigned char* p = reinterpret_cast<volatile unsigned char*>(s_);
        for (size_t i = 0; i < sizeof s_; ++i) p[i] = 0;
    }

    // key and nonce: key_size bytes each (checked by the caller)
    void init(const unsigned char* key, const unsigned char* nonce) noexcept
    {
        using namespace aegis_detail;
        const block c0 = load(c0_bytes), c1 = load(c1_bytes);
        block ctx[D];
        for (size_t i = 0; i < D; ++i) ctx[i] = block{ { static_cast<uint_least32_t>(i | ((D - 1) << 8)), 0, 0, 0 } };
        if constexpr (L128) {
            const block k = load(key), n = load(nonce);
            for (size_t i = 0; i < D; ++i) {
                s_[0][i] = k ^ n; s_[1][i] = c1; s_[2][i] = c0; s_[3][i] = c1;
                s_[4][i] = k ^ n; s_[5][i] = k ^ c0; s_[6][i] = k ^ c1; s_[7][i] = k ^ c0;
            }
            block nv[D], kv[D];
            for (size_t i = 0; i < D; ++i) { nv[i] = n; kv[i] = k; }
            for (int r = 0; r < 10; ++r) {
                for (size_t i = 0; i < D; ++i) { s_[3][i] = s_[3][i] ^ ctx[i]; s_[7][i] = s_[7][i] ^ ctx[i]; }
                update(nv, kv);
            }
        } else {
            const block k0 = load(key), k1 = load(key + 16), n0 = load(nonce), n1 = load(nonce + 16);
            for (size_t i = 0; i < D; ++i) {
                s_[0][i] = k0 ^ n0; s_[1][i] = k1 ^ n1; s_[2][i] = c1; s_[3][i] = c0; s_[4][i] = k0 ^ c0; s_[5][i] = k1 ^ c1;
            }
            block m[4][D];
            for (size_t i = 0; i < D; ++i) { m[0][i] = k0; m[1][i] = k1; m[2][i] = k0 ^ n0; m[3][i] = k1 ^ n1; }
            for (int r = 0; r < 4; ++r) {
                for (int j = 0; j < 4; ++j) {
                    for (size_t i = 0; i < D; ++i) { s_[3][i] = s_[3][i] ^ ctx[i]; s_[5][i] = s_[5][i] ^ ctx[i]; }
                    update(m[j]);
                }
            }
        }
    }

    // a block of rate bytes
    void absorb(const unsigned char* a) noexcept
    {
        using aegis_detail::load;
        if constexpr (L128) {
            block m0[D], m1[D];
            for (size_t i = 0; i < D; ++i) { m0[i] = load(a + 16 * i); m1[i] = load(a + 16 * (D + i)); }
            update(m0, m1);
        } else {
            block m[D];
            for (size_t i = 0; i < D; ++i) m[i] = load(a + 16 * i);
            update(m);
        }
    }

    // the keystream of the current state, rate bytes
    void keystream(unsigned char* z) const noexcept
    {
        using aegis_detail::store;
        for (size_t i = 0; i < D; ++i) {
            if constexpr (L128) {
                store(z + 16 * i, s_[6][i] ^ s_[1][i] ^ (s_[2][i] & s_[3][i]));
                store(z + 16 * (D + i), s_[2][i] ^ s_[5][i] ^ (s_[6][i] & s_[7][i]));
            } else {
                store(z + 16 * i, s_[1][i] ^ s_[4][i] ^ s_[5][i] ^ (s_[2][i] & s_[3][i]));
            }
        }
    }

    void enc(const unsigned char* in, unsigned char* out) noexcept
    {
        unsigned char z[rate];
        keystream(z);
        absorb(in);
        for (size_t i = 0; i < rate; ++i) out[i] = in[i] ^ z[i];
    }

    void dec(const unsigned char* in, unsigned char* out) noexcept
    {
        unsigned char z[rate];
        keystream(z);
        for (size_t i = 0; i < rate; ++i) out[i] = in[i] ^ z[i];
        absorb(out);
    }

    // the last n < rate bytes: the plaintext into out (rate bytes, zeros after n)
    void dec_partial(const unsigned char* in, size_t n, unsigned char* out) noexcept
    {
        unsigned char z[rate];
        keystream(z);
        for (size_t i = 0; i < n; ++i) out[i] = in[i] ^ z[i];
        std::memset(out + n, 0, rate - n);
        absorb(out);
    }

    // Finalize(ad_len_bits, second_bits): the second length is the message length (AEAD) or the
    // tag length (the MACs of 128L and 256)
    void finalize(uint_least64_t ad_bits, uint_least64_t second_bits, size_t tag_size, unsigned char* tag) noexcept
    {
        finalize_lanes(ad_bits, second_bits);
        block t0{}, t1{};
        for (size_t i = 0; i < D; ++i) {
            block a, b;
            lane_tags(i, tag_size, a, b);
            t0 = t0 ^ a;
            t1 = t1 ^ b;
        }
        aegis_detail::store(tag, t0);
        if (tag_size == 32) aegis_detail::store(tag + 16, t1);
    }

    // FinalizeMac(data_len_bits) of AEGISMAC (for D = 1 the same as finalize)
    void finalize_mac(uint_least64_t data_bits, size_t tag_size, unsigned char* tag) noexcept
    {
        using namespace aegis_detail;
        finalize_lanes(data_bits, 8 * tag_size);
        if constexpr (D > 1) {
            // the tags of the lanes (128X with a 16-byte tag: lane 0 too; else from lane 1)
            unsigned char tags[32 * D] = {};
            size_t tl = 0;
            const size_t first = (L128 && tag_size == 16) ? 0 : 1;
            for (size_t i = first; i < D; ++i) {
                block a, b;
                lane_tags(i, tag_size, a, b);
                store(tags + tl, a);
                if (tag_size == 32) store(tags + tl + 16, b);
                tl += tag_size;
            }
            // absorbed into lane 0 (the others are not used any more)
            unsigned char blk[rate];
            const size_t step = L128 ? 32 : 16;
            for (size_t pos = 0; pos < tl; pos += step) {
                std::memset(blk, 0, rate);
                if constexpr (L128) {
                    std::memcpy(blk, tags + pos, 16);
                    std::memcpy(blk + rate / 2, tags + pos + 16, 16);
                } else {
                    std::memcpy(blk, tags + pos, 16);
                }
                absorb(blk);
            }
            unsigned char u[16];
            put_lens(u, D, 8 * tag_size);
            const block t = s_[L128 ? 2 : 3][0] ^ load(u);
            block m[D];
            for (size_t i = 0; i < D; ++i) m[i] = i ? block{} : t;
            for (int r = 0; r < 7; ++r) {
                if constexpr (L128) update(m, m); else update(m);
            }
        }
        block a, b;
        lane_tags(0, tag_size, a, b);
        store(tag, a);
        if (tag_size == 32) store(tag + 16, b);
    }

private:
    static void put_lens(unsigned char* u, uint_least64_t x, uint_least64_t y) noexcept
    {
        for (int i = 0; i < 8; ++i) {
            u[i] = static_cast<unsigned char>(x >> (8 * i));
            u[8 + i] = static_cast<unsigned char>(y >> (8 * i));
        }
    }

    void finalize_lanes(uint_least64_t x, uint_least64_t y) noexcept
    {
        unsigned char u[16];
        put_lens(u, x, y);
        const block ub = aegis_detail::load(u);
        block t[D];
        for (size_t i = 0; i < D; ++i) t[i] = s_[L128 ? 2 : 3][i] ^ ub;
        for (int r = 0; r < 7; ++r) {
            if constexpr (L128) update(t, t); else update(t);
        }
    }

    // the tag of lane i: a (16-byte tag), or a || b (32-byte tag)
    void lane_tags(size_t i, size_t tag_size, block& a, block& b) const noexcept
    {
        if constexpr (L128) {
            if (tag_size == 16) {
                a = s_[0][i] ^ s_[1][i] ^ s_[2][i] ^ s_[3][i] ^ s_[4][i] ^ s_[5][i] ^ s_[6][i];
                b = block{};
            } else {
                a = s_[0][i] ^ s_[1][i] ^ s_[2][i] ^ s_[3][i];
                b = s_[4][i] ^ s_[5][i] ^ s_[6][i] ^ s_[7][i];
            }
        } else {
            if (tag_size == 16) {
                a = s_[0][i] ^ s_[1][i] ^ s_[2][i] ^ s_[3][i] ^ s_[4][i] ^ s_[5][i];
                b = block{};
            } else {
                a = s_[0][i] ^ s_[1][i] ^ s_[2][i];
                b = s_[3][i] ^ s_[4][i] ^ s_[5][i];
            }
        }
    }

    // 128L: Update(M0, M1) on every lane
    void update(const block* m0, const block* m1) noexcept
    {
        using aegis_detail::aes_round;
        for (size_t i = 0; i < D; ++i) {
            const block t7 = s_[7][i];
            s_[7][i] = aes_round(s_[6][i], s_[7][i]);
            s_[6][i] = aes_round(s_[5][i], s_[6][i]);
            s_[5][i] = aes_round(s_[4][i], s_[5][i]);
            s_[4][i] = aes_round(s_[3][i], s_[4][i] ^ m1[i]);
            s_[3][i] = aes_round(s_[2][i], s_[3][i]);
            s_[2][i] = aes_round(s_[1][i], s_[2][i]);
            s_[1][i] = aes_round(s_[0][i], s_[1][i]);
            s_[0][i] = aes_round(t7, s_[0][i] ^ m0[i]);
        }
    }

    // 256: Update(M) on every lane
    void update(const block* m) noexcept
    {
        using aegis_detail::aes_round;
        for (size_t i = 0; i < D; ++i) {
            const block t5 = s_[5][i];
            s_[5][i] = aes_round(s_[4][i], s_[5][i]);
            s_[4][i] = aes_round(s_[3][i], s_[4][i]);
            s_[3][i] = aes_round(s_[2][i], s_[3][i]);
            s_[2][i] = aes_round(s_[1][i], s_[2][i]);
            s_[1][i] = aes_round(s_[0][i], s_[1][i]);
            s_[0][i] = aes_round(t5, s_[0][i] ^ m[i]);
        }
    }

    block s_[nblocks][D];
};

namespace aegis_detail {

// the names: aegis-128l, aegis-256, aegis-128x2, aegis-128x4, aegis-256x2, aegis-256x4
template <bool L128, size_t D>
struct names
{
    static constexpr const char* lower = L128 ? (D == 1 ? "aegis-128l" : D == 2 ? "aegis-128x2" : "aegis-128x4")
                                              : (D == 1 ? "aegis-256" : D == 2 ? "aegis-256x2" : "aegis-256x4");
    static constexpr const char* upper = L128 ? (D == 1 ? "AEGIS-128L" : D == 2 ? "AEGIS-128X2" : "AEGIS-128X4")
                                              : (D == 1 ? "AEGIS-256" : D == 2 ? "AEGIS-256X2" : "AEGIS-256X4");
};

template <bool L128, size_t D, typename QrkT>
void check_params(QrkT const& q, bool nonce_too = true)
{
    constexpr size_t ks = L128 ? 16 : 32;
    const std::string n = names<L128, D>::lower;
    if (q.key.size() != ks) throw std::invalid_argument(n + ": wrong key size, " + std::to_string(ks) + " bytes expected");
    if (nonce_too && q.nonce.size() != ks) throw std::invalid_argument(n + ": wrong nonce size, " + std::to_string(ks) + " bytes expected");
    if (q.tag_size != 16 && q.tag_size != 32) throw std::invalid_argument(n + ": wrong tag size, 16 or 32 bytes expected");
}

}

// L128: AEGIS-128L / 128X (a 16-byte key and nonce, 8 blocks per lane, a 32 D-byte rate); else
// AEGIS-256 / 256X (a 32-byte key and nonce, 6 blocks per lane, a 16 D-byte rate); D lanes
template <bool L128, size_t D = 1>
class aegis_policy
{
    static_assert(D == 1 || D == 2 || D == 4, "aegis: the degree of parallelism is 1, 2 or 4");
    using core_t = aegis_core<L128, D>;

public:
    static constexpr size_t block_size = core_t::rate;
    static constexpr size_t max_tag_size = 32;
    static constexpr const char* name = aegis_detail::names<L128, D>::upper;
    static constexpr const char* iv_reuse_error = L128
        ? (D == 1 ? "aegis-128l: nonce reuse, create a new quark with a fresh nonce to encrypt another message"
            : D == 2 ? "aegis-128x2: nonce reuse, create a new quark with a fresh nonce to encrypt another message"
            : "aegis-128x4: nonce reuse, create a new quark with a fresh nonce to encrypt another message")
        : (D == 1 ? "aegis-256: nonce reuse, create a new quark with a fresh nonce to encrypt another message"
            : D == 2 ? "aegis-256x2: nonce reuse, create a new quark with a fresh nonce to encrypt another message"
            : "aegis-256x4: nonce reuse, create a new quark with a fresh nonce to encrypt another message");

    // q.key, q.nonce (16 bytes for 128L / 128X, 32 for 256 / 256X), q.aad, q.tag_size (16 or 32): read here
    template <typename QrkT>
    void init(QrkT const& q)
    {
        aegis_detail::check_params<L128, D>(q);
        tag_size_ = q.tag_size;
        s0_.init(q.key.data(), q.nonce.data());
        // the associated data, zero-padded to the rate
        const unsigned char* a = q.aad.data();
        size_t n = q.aad.size();
        for (; n >= block_size; a += block_size, n -= block_size) s0_.absorb(a);
        if (n) {
            unsigned char b[block_size] = {};
            std::memcpy(b, a, n);
            s0_.absorb(b);
        }
        aad_bytes_ = q.aad.size();
        reset();
    }

    size_t tag_size() const noexcept { return tag_size_; }

    void reset() noexcept
    {
        s_ = s0_;
        msg_bytes_ = 0;
    }

    template <typename CipherT>
    const char* encrypt_block(CipherT&, const unsigned char* in, unsigned char* out) noexcept
    {
        s_.enc(in, out);
        msg_bytes_ += block_size;
        return nullptr;
    }

    template <typename CipherT>
    const char* decrypt_block(CipherT&, const unsigned char* in, unsigned char* out) noexcept
    {
        s_.dec(in, out);
        msg_bytes_ += block_size;
        return nullptr;
    }

    // n < block_size bytes, then the tag
    template <typename CipherT>
    const char* finalize_encryption(CipherT&, const unsigned char* in, size_t n, unsigned char* out) noexcept
    {
        if (n) {
            unsigned char b[block_size] = {}, c[block_size];
            std::memcpy(b, in, n);
            s_.enc(b, c);
            std::memcpy(out, c, n);
            msg_bytes_ += n;
        }
        s_.finalize(aad_bytes_ * 8, msg_bytes_ * 8, tag_size_, out + n);
        return nullptr;
    }

    template <typename CipherT>
    const char* finalize_decryption(CipherT&, const unsigned char* in, size_t n, const unsigned char* tag, unsigned char* out) noexcept
    {
        unsigned char p[block_size] = {};
        if (n) {
            s_.dec_partial(in, n, p);
            msg_bytes_ += n;
        }
        unsigned char expected[32];
        s_.finalize(aad_bytes_ * 8, msg_bytes_ * 8, tag_size_, expected);
        const bool ok = aead_detail::equal_tags(expected, tag, tag_size_);
        if (ok) std::memcpy(out, p, n);
        std::memset(p, 0, sizeof p);
        return ok ? nullptr : "authentication failed";
    }

private:
    core_t s0_; // after the associated data
    core_t s_;
    uint_least64_t aad_bytes_ = 0;
    uint_least64_t msg_bytes_ = 0;
    size_t tag_size_ = 16;
};

template <typename AllocatorT = std::allocator<char>>
using aegis128l_cipher = aead_stream_cipher<aegis_policy<true>, AllocatorT>;

template <typename AllocatorT = std::allocator<char>>
using aegis256_cipher = aead_stream_cipher<aegis_policy<false>, AllocatorT>;

// AEGISMAC: the tag of the input. The (key, nonce) pair may authenticate several messages; the
// converter starts again after each finish.
template <bool L128, size_t D, typename ErrorHandlerT>
class aegis_mac_converter : public generic_pusher<ErrorHandlerT>
{
    using core_t = aegis_core<L128, D>;
    static constexpr size_t rate = core_t::rate;

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename SrcQrkT, typename QrkT>
    aegis_mac_converter(SrcQrkT const&, QrkT const& q)
        : generic_pusher<ErrorHandlerT>{ q }
    {
        aegis_detail::check_params<L128, D>(q);
        tag_size_ = q.tag_size;
        s0_.init(q.key.data(), q.nonce.data());
        reset();
    }

    ~aegis_mac_converter() { wipe_buf(); }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT&&)
    {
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
        final();
        cons(std::span<const unsigned char>{ tag_, tag_size_ });
        reset();
    }

    template <typename ProviderT>
    std::span<const output_element_type> pull(std::span<const input_element_type>& input_span, ProviderT p)
    {
        if (done_) return {};
        for (;;) {
            if (input_span.empty()) {
                input_span = span_cast<const input_element_type>(p());
                if (input_span.empty()) break;
            }
            update(input_span.data(), input_span.size());
            input_span = {};
        }
        final();
        done_ = true;
        return { tag_, tag_size_ };
    }

    void reset() noexcept
    {
        s_ = s0_;
        wipe_buf();
        buffered_ = 0;
        total_ = 0;
        done_ = false;
    }

private:
    void wipe_buf() noexcept
    {
        volatile unsigned char* b = buf_;
        for (size_t i = 0; i < rate; ++i) b[i] = 0;
    }

    void update(const unsigned char* p, size_t n) noexcept
    {
        total_ += n;
        if (buffered_) {
            const size_t k = (std::min)(n, rate - buffered_);
            std::memcpy(buf_ + buffered_, p, k);
            buffered_ += k; p += k; n -= k;
            if (buffered_ < rate) return;
            s_.absorb(buf_);
            buffered_ = 0;
        }
        for (; n >= rate; p += rate, n -= rate) s_.absorb(p);
        std::memcpy(buf_, p, n);
        buffered_ = n;
    }

    void final() noexcept
    {
        if (buffered_) {
            std::memset(buf_ + buffered_, 0, rate - buffered_);
            s_.absorb(buf_);
        }
        s_.finalize_mac(total_ * 8, tag_size_, tag_);
    }

    core_t s0_, s_;
    unsigned char buf_[rate] = {};
    unsigned char tag_[32] = {};
    size_t buffered_ = 0;
    size_t tag_size_ = 16;
    uint_least64_t total_ = 0;
    bool done_ = false;
};

}
