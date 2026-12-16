/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// bcrypt of OpenBSD (lib/libc/crypt/bcrypt.c, blowfish.c): EksBlowfish and the bcrypt base64

#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "../quarks.hpp"
#include "../progress.hpp"
#include "../../ciphers/blowfish.hpp" // blowfish_detail::P_iv, S_iv

namespace dataforge {

enum class bcrypt_version : uint_least8_t { v2a, v2b, v2y };

namespace bcrypt_detail {

using word_t = uint_least32_t;

inline void secure_zero(void* p, size_t n) noexcept
{
    volatile unsigned char* v = static_cast<volatile unsigned char*>(p);
    while (n--) *v++ = 0;
}

// the Blowfish state of EksBlowfish; wiped when destroyed
struct eks_state
{
    word_t P[18];
    word_t S[4][256];

    eks_state() noexcept
    {
        for (int i = 0; i < 18; ++i) P[i] = blowfish_detail::P_iv[i] & 0xffffffffu;
        for (int i = 0; i < 4; ++i)
            for (int j = 0; j < 256; ++j) S[i][j] = blowfish_detail::S_iv[i][j] & 0xffffffffu;
    }

    eks_state(eks_state const&) = delete;
    eks_state& operator=(eks_state const&) = delete;

    ~eks_state() { secure_zero(this, sizeof(*this)); }

    word_t F(word_t x) const noexcept
    {
        return (((S[0][(x >> 24) & 0xff] + S[1][(x >> 16) & 0xff]) ^ S[2][(x >> 8) & 0xff]) + S[3][x & 0xff]) & 0xffffffffu;
    }

    void encipher(word_t& xl, word_t& xr) const noexcept
    {
        word_t l = xl, r = xr;
        for (int i = 0; i < 16; i += 2) {
            l ^= P[i];
            r ^= F(l);
            r ^= P[i + 1];
            l ^= F(r);
        }
        xl = r ^ P[17];
        xr = l ^ P[16];
    }

    // 4 bytes of the cyclic stream of data (big-endian); OpenBSD's Blowfish_stream2word
    static word_t stream2word(const unsigned char* data, size_t n, size_t& j) noexcept
    {
        word_t w = 0;
        for (int i = 0; i < 4; ++i, ++j) {
            if (j >= n) j = 0;
            w = (w << 8) | data[j];
        }
        return w;
    }

    // Blowfish_expandstate: the key into P, then P and S from the encryptions of the salt stream
    void expand(const unsigned char* salt, size_t salt_len, const unsigned char* key, size_t key_len) noexcept
    {
        size_t j = 0;
        for (int i = 0; i < 18; ++i) P[i] ^= stream2word(key, key_len, j);
        j = 0;
        word_t l = 0, r = 0;
        for (int i = 0; i < 18; i += 2) {
            l ^= stream2word(salt, salt_len, j);
            r ^= stream2word(salt, salt_len, j);
            encipher(l, r);
            P[i] = l;
            P[i + 1] = r;
        }
        for (int i = 0; i < 4; ++i) {
            for (int k = 0; k < 256; k += 2) {
                l ^= stream2word(salt, salt_len, j);
                r ^= stream2word(salt, salt_len, j);
                encipher(l, r);
                S[i][k] = l;
                S[i][k + 1] = r;
            }
        }
    }

    // Blowfish_expand0state: the key into P, then P and S from the encryptions of zeros
    void expand0(const unsigned char* key, size_t key_len) noexcept
    {
        size_t j = 0;
        for (int i = 0; i < 18; ++i) P[i] ^= stream2word(key, key_len, j);
        word_t l = 0, r = 0;
        for (int i = 0; i < 18; i += 2) {
            encipher(l, r);
            P[i] = l;
            P[i + 1] = r;
        }
        for (int i = 0; i < 4; ++i) {
            for (int k = 0; k < 256; k += 2) {
                encipher(l, r);
                S[i][k] = l;
                S[i][k + 1] = r;
            }
        }
    }
};

inline constexpr char alphabet[] = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

inline int b64_value(char c) noexcept
{
    if (c == '.') return 0;
    if (c == '/') return 1;
    if (c >= 'A' && c <= 'Z') return c - 'A' + 2;
    if (c >= 'a' && c <= 'z') return c - 'a' + 28;
    if (c >= '0' && c <= '9') return c - '0' + 54;
    return -1;
}

// the base64 of bcrypt: its own alphabet, no padding
inline void b64_encode(const unsigned char* p, size_t n, std::string& out)
{
    for (size_t i = 0; i < n; i += 3) {
        const unsigned c1 = p[i];
        out += alphabet[c1 >> 2];
        if (i + 1 >= n) { out += alphabet[(c1 & 3) << 4]; break; }
        const unsigned c2 = p[i + 1];
        out += alphabet[((c1 & 3) << 4) | (c2 >> 4)];
        if (i + 2 >= n) { out += alphabet[(c2 & 15) << 2]; break; }
        const unsigned c3 = p[i + 2];
        out += alphabet[((c2 & 15) << 2) | (c3 >> 6)];
        out += alphabet[c3 & 63];
    }
}

// n bytes from the text (4 characters per 3 bytes, the last group shorter); false on a foreign character.
// The unused low bits of the last character are ignored, as by OpenBSD.
inline bool b64_decode(std::string_view text, unsigned char* out, size_t n) noexcept
{
    if (text.size() != (n * 4 + 2) / 3) return false;
    size_t o = 0;
    for (size_t i = 0; i < text.size(); i += 4) {
        int v[4] = { 0, 0, 0, 0 };
        const size_t m = (std::min)(text.size() - i, size_t{ 4 });
        for (size_t k = 0; k < m; ++k)
            if ((v[k] = b64_value(text[i + k])) < 0) return false;
        out[o++] = static_cast<unsigned char>((v[0] << 2) | (v[1] >> 4));
        if (o == n) break;
        out[o++] = static_cast<unsigned char>(((v[1] & 15) << 4) | (v[2] >> 2));
        if (o == n) break;
        out[o++] = static_cast<unsigned char>(((v[2] & 3) << 6) | v[3]);
        if (o == n) break;
    }
    return o == n;
}

inline const char* prefix(bcrypt_version v) noexcept
{
    switch (v) {
    case bcrypt_version::v2a: return "$2a$";
    case bcrypt_version::v2y: return "$2y$";
    default: return "$2b$";
    }
}

inline void check_cost(unsigned cost)
{
    if (cost < 4 || cost > 31) throw std::invalid_argument("bcrypt: the cost must be from 4 to 31");
}

// the 23 bytes of the hash (OpenBSD bcrypt_hashpass); progress: a step per round of the key schedule
// (2^cost in all), the callback called every 16 rounds and at the end
inline std::array<unsigned char, 23> hash_raw(cbyte_span_t password, cbyte_span_t salt, unsigned cost, bcrypt_version v,
    progress_callback const& progress)
{
    check_cost(cost);
    if (salt.size() != 16) throw std::invalid_argument("bcrypt: the salt must be 16 bytes");
    if (v != bcrypt_version::v2a && v != bcrypt_version::v2b && v != bcrypt_version::v2y)
        throw std::invalid_argument("bcrypt: unknown version");

    // the key: the password and its NUL; only the first 72 bytes of the key stream are ever read, so 73 bytes
    // are enough to hold. $2b$ (and $2y$): the length capped at 72, then the NUL counted; $2a$: the length with
    // the NUL modulo 256 (the OpenBSD bug before 2b: 255 bytes and more wrap around).
    const size_t plen = password.size();
    const size_t held = (std::min)(plen, size_t{ 72 });
    std::vector<unsigned char> key(held + 1, 0);
    progress_detail::wipe_guard wk{ key };
    if (held) std::memcpy(key.data(), password.data(), held);
    size_t key_len = v == bcrypt_version::v2a ? static_cast<size_t>(static_cast<uint_least8_t>(plen + 1)) : held + 1;
    // key_len 0 ($2a$, length 255 modulo 256) cycles the first byte, as the reference does
    const size_t stream_len = key_len == 0 ? 1 : (std::min)(key_len, key.size());

    eks_state st;
    st.expand(salt.data(), 16, key.data(), stream_len);
    const uint_least64_t rounds = uint_least64_t{ 1 } << cost;
    for (uint_least64_t k = 0; k < rounds; ++k) {
        st.expand0(key.data(), stream_len);
        st.expand0(salt.data(), 16);
        if (progress && ((k + 1) % 16 == 0 || k + 1 == rounds)) {
            if (!progress(k + 1, rounds)) throw operation_cancelled{};
        }
    }

    static constexpr char magic[] = "OrpheanBeholderScryDoubt";
    word_t c[6];
    size_t j = 0;
    for (int i = 0; i < 6; ++i) c[i] = eks_state::stream2word(reinterpret_cast<const unsigned char*>(magic), 24, j);
    for (int k = 0; k < 64; ++k)
        for (int i = 0; i < 6; i += 2) st.encipher(c[i], c[i + 1]);

    unsigned char out[24];
    for (int i = 0; i < 6; ++i) {
        out[4 * i] = static_cast<unsigned char>(c[i] >> 24);
        out[4 * i + 1] = static_cast<unsigned char>(c[i] >> 16);
        out[4 * i + 2] = static_cast<unsigned char>(c[i] >> 8);
        out[4 * i + 3] = static_cast<unsigned char>(c[i]);
    }
    std::array<unsigned char, 23> r;
    std::memcpy(r.data(), out, 23);
    secure_zero(out, sizeof out);
    secure_zero(c, sizeof c);
    return r;
}

inline std::string format(bcrypt_version v, unsigned cost, const unsigned char* salt, const unsigned char* hash)
{
    std::string s = prefix(v);
    s += static_cast<char>('0' + cost / 10);
    s += static_cast<char>('0' + cost % 10);
    s += '$';
    b64_encode(salt, 16, s);
    b64_encode(hash, 23, s);
    return s;
}

}

}
