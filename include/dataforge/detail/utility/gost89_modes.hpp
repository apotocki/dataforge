/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The modes of GOST 28147-89 as gost-engine has them (gost_crypt.c, gost89.c), with CryptoPro's key meshing
// (RFC 4357 section 2.3.2), for the little-endian Magma (gost89_mode, see modes.hpp):
//
//   cnt (gost89-cnt): S = E_K(IV) once; for each block S.w0 += C2 (mod 2^32), S.w1 += C1 (mod 2^32 - 1),
//       C2 = 0x01010101, C1 = 0x01010104, w0 / w1 the little-endian words of bytes 0..3 / 4..7;
//       gamma = E_K(S);
//   cfb (gost89): gamma = E_K(C_{i-1}), C_0 = IV;
//   the key meshing: before the block that follows each 1024 bytes, K' = D_K(CryptoProKeyMeshingKey)
//       (ECB, 4 blocks) and the register (S, or the last ciphertext block) becomes E_K'(register).
//
// and the MAC (имитовставка, gost-engine's gost-mac): 16 rounds over the blocks chained by xor, the last block
// padded with zeros, a message of one block followed by a zero block; the key meshing changes the key only.
//
// Constant memory, any chunking. The key and the IV are copied when the converter is made; the key schedule is
// replaced in place by the meshing and the intermediate keys are wiped. The functionality, not the constant
// time, is the goal (see the README).

#include <algorithm>
#include <cstring>
#include <memory>
#include <span>
#include <stdexcept>

#include "dataforge/ciphers/modes.hpp"
#include "concepts.hpp"
#include "data_ops.hpp"
#include "block_cipher_instance.hpp"

namespace dataforge {

namespace gost89_detail {

// RFC 4357 section 2.3.2
inline constexpr unsigned char cryptopro_key_meshing_key[32] = {
    0x69, 0x00, 0x72, 0x22, 0x64, 0xC9, 0x04, 0x23, 0x8D, 0x3A, 0xDB, 0x96, 0x46, 0xE9, 0x2A, 0xC4,
    0x18, 0xFE, 0xAC, 0x94, 0x00, 0xED, 0x07, 0x12, 0xC0, 0x86, 0xDC, 0xC2, 0xEF, 0x4C, 0xA9, 0x2B
};

inline constexpr size_t key_size = 32;
inline constexpr size_t block_size = 8;
inline constexpr size_t meshing_period = 1024;

inline void wipe(void* p, size_t n) noexcept
{
    volatile unsigned char* v = static_cast<volatile unsigned char*>(p);
    for (size_t i = 0; i < n; ++i) v[i] = 0;
}

// K' = D_K(CryptoProKeyMeshingKey); reg (if not null, 8 bytes) = E_K'(reg)
template <typename InstanceT>
void cryptopro_key_meshing(InstanceT& c, unsigned char* reg)
{
    unsigned char k[key_size];
    for (size_t j = 0; j < key_size; j += block_size) c.decrypt_bytes(cryptopro_key_meshing_key + j, k + j);
    c.expand_key(std::span<const unsigned char>{ k, key_size });
    wipe(k, sizeof k);
    if (reg) c.encrypt_bytes(reg, reg);
}

inline uint_least32_t load_le32(const unsigned char* p) noexcept
{
    return uint_least32_t(p[0]) | (uint_least32_t(p[1]) << 8) | (uint_least32_t(p[2]) << 16) | (uint_least32_t(p[3]) << 24);
}

inline void store_le32(uint_least32_t v, unsigned char* p) noexcept
{
    p[0] = static_cast<unsigned char>(v);
    p[1] = static_cast<unsigned char>(v >> 8);
    p[2] = static_cast<unsigned char>(v >> 16);
    p[3] = static_cast<unsigned char>(v >> 24);
}

// gost-engine's gost_cnt_next: w0 += C2 mod 2^32, w1 += C1 mod 2^32 - 1
inline void cnt_increment(unsigned char* s) noexcept
{
    store_le32(static_cast<uint_least32_t>(load_le32(s) + 0x01010101u), s);
    const uint_least32_t w1 = load_le32(s + 4);
    uint_least32_t g = static_cast<uint_least32_t>(w1 + 0x01010104u);
    if (g < w1) g = static_cast<uint_least32_t>(g + 1);
    store_le32(g, s + 4);
}

}

// DecryptV tells which of the two quarks is the cipher one, and the direction of CFB.
template <class AlgoFactoryT, typename ErrorHandlerT, bool DecryptV>
class gost89_converter : public generic_pusher<ErrorHandlerT>
{
    using instance_t = block_cipher_instance<AlgoFactoryT>;
    static constexpr size_t key_size = gost89_detail::key_size;
    static constexpr size_t bsz = gost89_detail::block_size;
    static constexpr size_t out_size = 512;

    struct destroyer
    {
        void operator()(instance_t* p) const noexcept { p->destroy(); }
    };

    template <typename SrcQrkT, typename DestQrkT>
    static auto const& cipher_quark(SrcQrkT const& src, DestQrkT const& dest)
    {
        if constexpr (DecryptV) return src; else return dest;
    }

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename SrcQrkT, typename DestQrkT>
    gost89_converter(SrcQrkT const& src, DestQrkT const& dest)
        : generic_pusher<ErrorHandlerT>{ cipher_quark(src, dest) }
    {
        auto const& q = cipher_quark(src, dest);
        gost89_mode const& m = q.mode;
        if (q.key.size() != key_size) throw std::invalid_argument("gost89: the key must be 32 bytes");
        if (m.iv.size() != bsz) throw std::invalid_argument("gost89: wrong IV size, 8 bytes expected");
        cipher_.reset(instance_t::create(q, q.key, "gost89", true), destroyer{});
        type_ = m.type;
        meshing_ = m.meshing == key_meshing::cryptopro;
        std::memcpy(key0_, q.key.data(), key_size);
        std::memcpy(iv_, m.iv.data(), bsz);
        reset();
    }

    gost89_converter(gost89_converter const&) = default;
    gost89_converter& operator=(gost89_converter const&) = default;

    ~gost89_converter()
    {
        gost89_detail::wipe(key0_, sizeof key0_);
        gost89_detail::wipe(reg_, sizeof reg_);
        gost89_detail::wipe(gamma_, sizeof gamma_);
        gost89_detail::wipe(out_, sizeof out_);
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT&& cons)
    {
        auto data = span_cast<const unsigned char>(ivals);
        while (!data.empty()) {
            const size_t k = (std::min)(data.size(), out_size);
            process(data.first(k));
            data = data.subspan(k);
            cons(std::span<const unsigned char>{ out_, k });
        }
    }

    template <Integral<8> LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT&& cons)
    {
        push(std::span{ &ival, 1 }, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    void finish(ConsumerT&&)
    {
        reset();
    }

    template <typename ProviderT>
    std::span<const output_element_type> pull(std::span<const input_element_type>& input, ProviderT p)
    {
        if (done_) return {};
        if (input.empty()) {
            input = span_cast<const input_element_type>(p());
            if (input.empty()) {
                done_ = true;
                return {};
            }
        }
        const size_t k = (std::min)(input.size(), out_size);
        process(input.first(k));
        input = input.subspan(k);
        return { out_, k };
    }

    void reset()
    {
        if (rekeyed_) {
            cipher_->expand_key(std::span<const unsigned char>{ key0_, key_size });
            rekeyed_ = false;
        }
        std::memcpy(reg_, iv_, bsz);
        gpos_ = bsz;
        count_ = 0;
        done_ = false;
    }

private:
    // at most out_size bytes into out_
    void process(std::span<const unsigned char> data)
    {
        const bool cfb = type_ == gost89_mode_type::cfb;
        for (size_t i = 0; i < data.size(); ++i) {
            if (gpos_ == bsz) next_gamma();
            const unsigned char c = data[i];
            const unsigned char o = static_cast<unsigned char>(c ^ gamma_[gpos_]);
            if (cfb) reg_[gpos_] = DecryptV ? c : o; // the next register is this ciphertext block
            out_[i] = o;
            ++gpos_;
        }
    }

    // gost-engine's gost_crypt_mesh (CFB) and gost_cnt_next (CNT)
    void next_gamma()
    {
        if (meshing_ && count_ == gost89_detail::meshing_period) {
            gost89_detail::cryptopro_key_meshing(*cipher_, reg_);
            rekeyed_ = true;
        }
        if (type_ == gost89_mode_type::cnt) {
            if (count_ == 0) cipher_->encrypt_bytes(reg_, reg_);
            gost89_detail::cnt_increment(reg_);
        }
        cipher_->encrypt_bytes(reg_, gamma_);
        count_ = count_ % gost89_detail::meshing_period + bsz;
        gpos_ = 0;
    }

    std::shared_ptr<instance_t> cipher_;
    unsigned char key0_[key_size];      // the first key (for reset)
    unsigned char iv_[bsz];
    unsigned char reg_[bsz];            // CNT: the counter S; CFB: the last ciphertext block
    unsigned char gamma_[bsz];
    unsigned char out_[out_size];
    gost89_mode_type type_ = gost89_mode_type::cnt;
    size_t gpos_ = bsz;                 // the used bytes of gamma_
    size_t count_ = 0;                  // the bytes with this key, as gost-engine counts them (8 to 1024)
    bool meshing_ = false;
    bool rekeyed_ = false;
    bool done_ = false;
};

template <typename CipherQrkT> struct gost89_mac_qrk;

namespace gost89_detail {

// Has the interface of a hash implementation, so the digest pusher wraps it (push, pull, reset).
template <class AlgoFactoryT, typename CipherQrkT>
class mac_impl
{
    using instance_t = block_cipher_instance<AlgoFactoryT>;

public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit mac_impl(gost89_mac_qrk<CipherQrkT> const& q)
    {
        auto const& cq = q.cipher;
        if (cq.mode.cmt != cipher_mode_type::ECB) throw std::invalid_argument("gost89_mac: the cipher must be given without a mode");
        if (cq.key.size() != key_size) throw std::invalid_argument("gost89_mac: the key must be 32 bytes");
        if (q.tag_size < 1 || q.tag_size > block_size) throw std::invalid_argument("gost89_mac: the tag size must be 1 to 8 bytes");
        if (!q.iv.empty() && q.iv.size() != block_size) throw std::invalid_argument("gost89_mac: wrong IV size, 8 bytes expected");
        cipher_ = make_block_cipher_instance<AlgoFactoryT>(cq, cq.key, "gost89_mac", true);
        std::memcpy(key0_, cq.key.data(), key_size);
        std::memset(iv_, 0, sizeof iv_);
        if (!q.iv.empty()) std::memcpy(iv_, q.iv.data(), block_size);
        tag_size_ = q.tag_size;
        meshing_ = q.meshing == key_meshing::cryptopro;
        reset();
    }

    mac_impl(mac_impl const&) = default;
    mac_impl& operator=(mac_impl const&) = default;

    ~mac_impl()
    {
        wipe(key0_, sizeof key0_);
        wipe(x_, sizeof x_);
        wipe(buf_, sizeof buf_);
    }

    size_t digest_length() const noexcept { return tag_size_; }
    std::span<digest_word_type> digest_span() noexcept { return { tag_, tag_size_ }; }

    void input(const void* vdata, size_t len)
    {
        auto data = static_cast<const unsigned char*>(vdata);
        while (len) {
            if (n_ == block_size) { // a complete block that is not the last one
                mac_block(buf_);
                n_ = 0;
            }
            const size_t k = (std::min)(len, block_size - n_);
            std::memcpy(buf_ + n_, data, k);
            n_ += k; data += k; len -= k;
        }
    }

    // gost-engine's gost_imit_final: a message of one block (or shorter) is followed by a zero block
    void finalize()
    {
        if (n_) {
            std::memset(buf_ + n_, 0, block_size - n_);
            const bool single = count_ == 0;
            mac_block(buf_);
            if (single) {
                std::memset(buf_, 0, block_size);
                mac_block(buf_);
            }
        }
        std::memcpy(tag_, x_, tag_size_);
    }

    void reset()
    {
        if (rekeyed_) {
            cipher_->expand_key(std::span<const unsigned char>{ key0_, key_size });
            rekeyed_ = false;
        }
        std::memcpy(x_, iv_, block_size);
        n_ = 0;
        count_ = 0;
    }

private:
    // gost-engine's mac_block_mesh: the meshing changes the key, not the state
    void mac_block(const unsigned char* block)
    {
        if (meshing_ && count_ == meshing_period) {
            cryptopro_key_meshing(*cipher_, nullptr);
            rekeyed_ = true;
        }
        for (size_t i = 0; i < block_size; ++i) x_[i] ^= block[i];
        uint_least32_t w[2] = { load_le32(x_), load_le32(x_ + 4) };
        cipher_->mac_rounds(w);
        store_le32(w[0], x_);
        store_le32(w[1], x_ + 4);
        count_ = count_ % meshing_period + block_size;
    }

    std::shared_ptr<instance_t> cipher_;
    unsigned char key0_[key_size];
    unsigned char iv_[block_size];
    unsigned char x_[block_size];
    unsigned char buf_[block_size];
    unsigned char tag_[block_size];
    size_t tag_size_ = 4;
    size_t n_ = 0;
    size_t count_ = 0;
    bool meshing_ = false;
    bool rekeyed_ = false;
};

}

}
