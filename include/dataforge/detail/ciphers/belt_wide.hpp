/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// belt, STB 34.101.31: the transforms that are not stream cipher modes.
//
//   belt-wbl  wide block encryption: every output byte depends on the whole input, so the
//             converter buffers the message and transforms it at the end (belt_wide_converter);
//   belt-kwp  key wrap: wbl(X || header), the header is checked on unwrapping;
//   belt-sde  sector encryption: s = E(S); Y = wbl(X ^ s) ^ s, s applied to the first block;
//   belt-bde  block disk encryption, streaming: s = E(S), s_i = x * s_{i-1}, Y_i = E(X_i ^ s_i) ^ s_i;
//   belt-krp  key re-preparation: a function, not a converter (belt_krp in ciphers/belt.hpp).

#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <vector>
#include <stdexcept>

#include "../quarks.hpp"
#include "../utility/data_ops.hpp"
#include "dataforge/ciphers/modes.hpp"
#include "belt.hpp" // belt_encrypt, belt_decrypt

namespace dataforge::belt_detail {

// the key expansion of STB 34.101.31 (as belt_cipher::expand_key)
inline void expand_key(cbyte_span_t key, uint_least32_t ks[8], const char* who)
{
    const size_t ksz = key.size();
    if (ksz != 16 && ksz != 24 && ksz != 32) {
        throw std::invalid_argument(std::string{ who } + ": wrong key size");
    }
    std::fill(ks, ks + 8, 0);
    le_copy<8, 32>(key.data(), ksz, ks);
    if (ksz == 16) {
        std::copy(ks, ks + 4, ks + 4);
    } else if (ksz == 24) {
        ks[6] = ks[0] ^ ks[1] ^ ks[2];
        ks[7] = ks[3] ^ ks[4] ^ ks[5];
    }
}

inline void encrypt_bytes(const uint_least32_t* ks, const unsigned char* in, unsigned char* out)
{
    uint_least32_t w[4], o[4];
    le_copy<8, 32>(in, 16, w);
    belt_encrypt(ks, w, o);
    le_copy<32, 8>(o, 4, out);
}

inline void decrypt_bytes(const uint_least32_t* ks, const unsigned char* in, unsigned char* out)
{
    uint_least32_t w[4], o[4];
    le_copy<8, 32>(in, 16, w);
    belt_decrypt(ks, w, o);
    le_copy<32, 8>(o, 4, out);
}

inline void xor16(unsigned char* dest, const unsigned char* src) noexcept
{
    for (size_t i = 0; i < 16; ++i) dest[i] ^= src[i];
}

// s = x * s in GF(2^128) mod x^128 + x^7 + x^2 + x + 1, s is a little-endian number
inline void mul_x(unsigned char* s) noexcept
{
    unsigned char carry = static_cast<unsigned char>(s[15] >> 7);
    for (size_t i = 15; i > 0; --i) {
        s[i] = static_cast<unsigned char>((s[i] << 1) | (s[i - 1] >> 7));
    }
    s[0] = static_cast<unsigned char>((s[0] << 1) ^ (0x87 & (0 - carry)));
}

inline bool equal_bytes(const unsigned char* a, const unsigned char* b, size_t n) noexcept
{
    unsigned char diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    return !diff;
}

// belt-wbl, len >= 32. 2n rounds, n = ceil(len / 16); the round number i is xored
// into the first 32 bits (little-endian) of E(s).
inline void wbl_encrypt(const uint_least32_t* ks, unsigned char* buf, size_t len)
{
    if (len < 32) throw std::logic_error("belt-wbl: less than 32 bytes");
    const uint_least32_t rounds = static_cast<uint_least32_t>(2 * ((len + 15) / 16));
    unsigned char s[16], g[16];
    for (uint_least32_t i = 1; i <= rounds; ++i) {
        std::memset(s, 0, 16);
        for (size_t k = 0; 16 * (k + 1) < len; ++k) xor16(s, buf + 16 * k); // s = r1 ^ ... ^ r(n-1)
        std::memmove(buf, buf + 16, len - 16);
        std::memcpy(buf + len - 16, s, 16);
        encrypt_bytes(ks, s, g);
        for (size_t b = 0; b < 4; ++b) g[b] ^= static_cast<unsigned char>(i >> (8 * b));
        xor16(buf + len - 32, g);
    }
}

inline void wbl_decrypt(const uint_least32_t* ks, unsigned char* buf, size_t len)
{
    const uint_least32_t rounds = static_cast<uint_least32_t>(2 * ((len + 15) / 16));
    unsigned char r[16], g[16];
    for (uint_least32_t i = rounds; i >= 1; --i) {
        std::memcpy(r, buf + len - 16, 16);
        std::memmove(buf + 16, buf, len - 16);
        std::memcpy(buf, r, 16);
        encrypt_bytes(ks, r, g);
        for (size_t b = 0; b < 4; ++b) g[b] ^= static_cast<unsigned char>(i >> (8 * b));
        xor16(buf + len - 16, g);
        for (size_t k = 1; 16 * (k + 1) < len; ++k) xor16(buf, buf + 16 * k);
    }
}

// belt-compr: (h0 || h1, X0 || X1) -> new h, 32-bit little-endian words
inline void compress(uint_least32_t* h, const uint_least32_t* x)
{
    uint_least32_t buf[12];
    for (size_t i = 0; i < 4; ++i) buf[i] = h[i] ^ h[4 + i];
    uint_least32_t t[4];
    belt_encrypt(x, buf, t);                        // E_X(h0 ^ h1)
    for (size_t i = 0; i < 4; ++i) buf[i] ^= t[i];  // sigma1 = E_X(h0 ^ h1) ^ h0 ^ h1
    for (size_t i = 0; i < 4; ++i) {
        buf[8 + i] = h[i];                          // h0
        buf[4 + i] = h[4 + i];                      // K1 = sigma1 || h1
    }
    belt_encrypt(buf, x, t);
    for (size_t i = 0; i < 4; ++i) h[i] = t[i] ^ x[i];               // E_K1(X0) ^ X0
    for (size_t i = 0; i < 4; ++i) buf[4 + i] = ~buf[i];             // K2 = ~sigma1 || h0
    belt_encrypt(buf + 4, x + 4, t);
    for (size_t i = 0; i < 4; ++i) h[4 + i] = t[i] ^ x[4 + i];       // E_K2(X1) ^ X1
}

// ---- policies of belt_wide_converter: encrypt/decrypt the whole buffer, return an error or nullptr

struct wbl_policy
{
    static constexpr const char* name = "belt-wbl";

    void init(const uint_least32_t*, wbl_mode const&) {}

    const char* encrypt(const uint_least32_t* ks, std::vector<unsigned char>& data) const
    {
        if (data.size() < 32) return "belt-wbl: at least 32 bytes are required";
        wbl_encrypt(ks, data.data(), data.size());
        return nullptr;
    }

    const char* decrypt(const uint_least32_t* ks, std::vector<unsigned char>& data) const
    {
        if (data.size() < 32) return "belt-wbl: at least 32 bytes are required";
        wbl_decrypt(ks, data.data(), data.size());
        return nullptr;
    }
};

struct kwp_policy
{
    static constexpr const char* name = "belt-kwp";
    unsigned char header[16] = {};

    void init(const uint_least32_t*, kwp_mode const& mode)
    {
        if (mode.header.empty()) return;
        if (mode.header.size() != 16) throw std::invalid_argument("belt-kwp: wrong header size");
        std::memcpy(header, mode.header.data(), 16);
    }

    const char* encrypt(const uint_least32_t* ks, std::vector<unsigned char>& data) const
    {
        if (data.size() < 16) return "belt-kwp: at least 16 bytes are required";
        data.insert(data.end(), header, header + 16);
        wbl_encrypt(ks, data.data(), data.size());
        return nullptr;
    }

    const char* decrypt(const uint_least32_t* ks, std::vector<unsigned char>& data) const
    {
        if (data.size() < 32) return "belt-kwp: at least 32 bytes are required";
        wbl_decrypt(ks, data.data(), data.size());
        const bool ok = equal_bytes(data.data() + data.size() - 16, header, 16);
        if (!ok) {
            std::fill(data.begin(), data.end(), 0);
            data.clear();
            return "belt-kwp: wrong key token";
        }
        data.resize(data.size() - 16);
        return nullptr;
    }
};

struct sde_policy
{
    static constexpr const char* name = "belt-sde";
    unsigned char s[16];

    void init(const uint_least32_t* ks, sde_mode const& mode)
    {
        if (mode.iv.size() != 16) throw std::invalid_argument("belt-sde: wrong IV size");
        encrypt_bytes(ks, mode.iv.data(), s); // s = E(S)
    }

    const char* encrypt(const uint_least32_t* ks, std::vector<unsigned char>& data) const
    {
        if (data.size() < 32 || data.size() % 16) return "belt-sde: the length must be a multiple of 16, at least 32 bytes";
        xor16(data.data(), s);
        wbl_encrypt(ks, data.data(), data.size());
        xor16(data.data(), s);
        return nullptr;
    }

    const char* decrypt(const uint_least32_t* ks, std::vector<unsigned char>& data) const
    {
        if (data.size() < 32 || data.size() % 16) return "belt-sde: the length must be a multiple of 16, at least 32 bytes";
        xor16(data.data(), s);
        wbl_decrypt(ks, data.data(), data.size());
        xor16(data.data(), s);
        return nullptr;
    }
};

}

namespace dataforge {

// Buffers the whole input and transforms it at the end (finish() / end of the pulled input).
template <typename ErrorHandlerT, typename PolicyT, bool DecryptV>
class belt_wide_converter : public generic_pusher<ErrorHandlerT>
{
    // the cipher quark is the destination when encrypting and the source when decrypting
    template <typename SrcQrkT, typename DestQrkT>
    static auto const& cipher_quark(SrcQrkT const& src, DestQrkT const& dest)
    {
        if constexpr (DecryptV) return src; else return dest;
    }

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename SrcQrkT, typename DestQrkT>
    belt_wide_converter(SrcQrkT const& src, DestQrkT const& dest)
        : generic_pusher<ErrorHandlerT>{ cipher_quark(src, dest) }
    {
        auto const& q = cipher_quark(src, dest);
        belt_detail::expand_key(q.key, ks_, PolicyT::name);
        policy_.init(ks_, q.mode);
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT&&)
    {
        auto sp = span_cast<const unsigned char>(ivals);
        data_.insert(data_.end(), sp.begin(), sp.end());
    }

    template <Integral<8> LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT&& cons)
    {
        push(std::span{ &ival, 1 }, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    void finish(ConsumerT&& cons)
    {
        if (const char* err = run(); err) {
            reset();
            this->on_error(err, *this);
            return;
        }
        cons(std::span<const unsigned char>{ data_.data(), data_.size() });
        reset();
    }

    template <typename ProviderT>
    std::span<const output_element_type> pull(std::span<const input_element_type>& input, ProviderT p)
    {
        if (done_) return {};
        for (;;) {
            data_.insert(data_.end(), input.begin(), input.end());
            input = span_cast<const input_element_type>(p());
            if (input.empty()) break;
        }
        done_ = true;
        if (const char* err = run(); err) {
            this->on_error(err, *this);
            return {};
        }
        return { data_.data(), data_.size() };
    }

    void reset()
    {
        std::fill(data_.begin(), data_.end(), 0); // the data may be a key
        data_.clear();
        done_ = false;
    }

private:
    const char* run()
    {
        if constexpr (DecryptV) return policy_.decrypt(ks_, data_);
        else return policy_.encrypt(ks_, data_);
    }

    uint_least32_t ks_[8];
    PolicyT policy_;
    std::vector<unsigned char> data_;
    bool done_ = false;
};

// belt-bde: streaming, a block at a time; the length must be a multiple of 16 bytes
template <typename ErrorHandlerT, bool DecryptV>
class belt_bde_converter : public generic_pusher<ErrorHandlerT>
{
    template <typename SrcQrkT, typename DestQrkT>
    static auto const& cipher_quark(SrcQrkT const& src, DestQrkT const& dest)
    {
        if constexpr (DecryptV) return src; else return dest;
    }

    static constexpr const char* length_error = "belt-bde: the length must be a non-zero multiple of 16 bytes";

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename SrcQrkT, typename DestQrkT>
    belt_bde_converter(SrcQrkT const& src, DestQrkT const& dest)
        : generic_pusher<ErrorHandlerT>{ cipher_quark(src, dest) }
    {
        auto const& q = cipher_quark(src, dest);
        belt_detail::expand_key(q.key, ks_, "belt-bde");
        if (q.mode.iv.size() != 16) throw std::invalid_argument("belt-bde: wrong IV size");
        belt_detail::encrypt_bytes(ks_, q.mode.iv.data(), s0_); // s = E(S)
        reset();
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT&& cons)
    {
        auto data = span_cast<const unsigned char>(ivals);
        while (!data.empty()) {
            size_t k = (std::min)(16 - n_, data.size());
            std::memcpy(buf_ + n_, data.data(), k);
            n_ += k;
            data = data.subspan(k);
            if (n_ == 16) {
                process();
                cons(std::span<const unsigned char>{ out_, 16 });
            }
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
        const bool ok = !n_ && blocks_;
        reset();
        if (!ok) this->on_error(length_error, *this);
    }

    template <typename ProviderT>
    std::span<const output_element_type> pull(std::span<const input_element_type>& input, ProviderT p)
    {
        while (!done_) {
            if (input.empty()) {
                input = span_cast<const input_element_type>(p());
                if (input.empty()) {
                    done_ = true;
                    if (n_ || !blocks_) this->on_error(length_error, *this);
                    return {};
                }
            }
            size_t k = (std::min)(16 - n_, input.size());
            std::memcpy(buf_ + n_, input.data(), k);
            n_ += k;
            input = input.subspan(k);
            if (n_ == 16) {
                process();
                return { out_, 16 };
            }
        }
        return {};
    }

    void reset() noexcept
    {
        std::memcpy(s_, s0_, 16);
        n_ = 0;
        blocks_ = 0;
        done_ = false;
    }

private:
    void process()
    {
        belt_detail::mul_x(s_);
        unsigned char x[16];
        std::memcpy(x, buf_, 16);
        belt_detail::xor16(x, s_);
        if constexpr (DecryptV) belt_detail::decrypt_bytes(ks_, x, out_);
        else belt_detail::encrypt_bytes(ks_, x, out_);
        belt_detail::xor16(out_, s_);
        n_ = 0;
        ++blocks_;
    }

    uint_least32_t ks_[8];
    unsigned char s0_[16];
    unsigned char s_[16];
    unsigned char buf_[16];
    unsigned char out_[16];
    size_t n_ = 0;
    uint64_t blocks_ = 0;
    bool done_ = false;
};

}
