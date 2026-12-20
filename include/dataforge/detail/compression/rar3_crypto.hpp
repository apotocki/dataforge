/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The encryption of RAR 2.9-4.x (rar -p, -hp in the RAR 4 format): AES-128-CBC; the key and the IV come from
// the password and an 8-byte salt by the KDF of RAR 3: SHA-1 over 2^18 rounds of
//     password (UTF-16LE) || salt || round number (3 bytes, little-endian)
// fed into one SHA-1; the IV takes the last byte of the digest of the data so far at every 2^14 rounds, the
// key is the first 16 bytes of the final digest with each 32-bit word byte-swapped. As in the public
// descriptions of the RAR 3 password hashes ($RAR3$); confirmed on archives of RAR 6.24.
//
// RAR 3 hashes with the classic public-domain SHA-1 of Steve Reid, whose transform works in place: a whole
// 64-byte block taken straight from the input (not through the buffer of the context) is left holding the
// last 16 words of the message schedule, as host-order (little-endian) words. As the same password buffer is
// hashed in every round, long passwords (from about 28 characters on) change it, and the KDF depends on it:
// sha1_inplace below does the same.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>
#include <vector>

#include "../hashes/kdf.hpp"

namespace dataforge::rar3_detail {

struct keys
{
    std::array<unsigned char, 16> key{};
    std::array<unsigned char, 16> iv{};

    void wipe() noexcept
    {
        kdf_detail::secure_zero(key.data(), key.size());
        kdf_detail::secure_zero(iv.data(), iv.size());
    }
};

// the UTF-16LE form of a UTF-8 password, as RAR hashes it (at most 127 characters; bad UTF-8 bytes are
// taken as Latin-1)
inline std::vector<unsigned char> password_utf16le(std::string_view utf8)
{
    std::vector<unsigned char> r;
    size_t chars = 0;
    auto put = [&](uint32_t u) {
        r.push_back(static_cast<unsigned char>(u));
        r.push_back(static_cast<unsigned char>(u >> 8));
    };
    for (size_t i = 0; i < utf8.size() && chars < 127; ++chars) {
        const unsigned char b = static_cast<unsigned char>(utf8[i]);
        uint32_t cp = b;
        size_t n = 1;
        auto cont = [&](size_t k) { return static_cast<uint32_t>(static_cast<unsigned char>(utf8[i + k]) & 0x3fu); };
        if (b >= 0xf0 && i + 3 < utf8.size()) {
            cp = ((b & 7u) << 18) | (cont(1) << 12) | (cont(2) << 6) | cont(3);
            n = 4;
        } else if (b >= 0xe0 && b < 0xf0 && i + 2 < utf8.size()) {
            cp = ((b & 15u) << 12) | (cont(1) << 6) | cont(2);
            n = 3;
        } else if (b >= 0xc0 && b < 0xe0 && i + 1 < utf8.size()) {
            cp = ((b & 31u) << 6) | cont(1);
            n = 2;
        }
        i += n;
        if (cp >= 0x10000) {
            cp -= 0x10000;
            put(0xd800 + (cp >> 10));
            put(0xdc00 + (cp & 0x3ff));
        } else {
            put(cp);
        }
    }
    return r;
}

// SHA-1 with the in-place transform of RAR 3 (see above)
class sha1_inplace
{
public:
    sha1_inplace() { reset(); }

    void reset() noexcept
    {
        h_[0] = 0x67452301u; h_[1] = 0xEFCDAB89u; h_[2] = 0x98BADCFEu; h_[3] = 0x10325476u; h_[4] = 0xC3D2E1F0u;
        count_ = 0;
    }

    // data: changed by the transform of the whole blocks read from it
    void update(unsigned char* data, size_t len) noexcept
    {
        size_t j = static_cast<size_t>(count_ & 63), i = 0;
        count_ += len;
        if (j + len > 63) {
            i = 64 - j;
            std::memcpy(buf_ + j, data, i);
            transform(buf_);
            for (; i + 63 < len; i += 64) transform(data + i);
            j = 0;
        }
        std::memcpy(buf_ + j, data + i, len - i);
    }

    void digest(unsigned char out[20]) const noexcept
    {
        sha1_inplace t = *this;
        const uint64_t bits = count_ * 8;
        unsigned char pad = 0x80;
        t.update(&pad, 1);
        unsigned char zero = 0;
        while ((t.count_ & 63) != 56) t.update(&zero, 1);
        unsigned char len[8];
        for (int k = 0; k < 8; ++k) len[k] = static_cast<unsigned char>(bits >> (56 - 8 * k));
        t.update(len, 8);
        for (int k = 0; k < 20; ++k) out[k] = static_cast<unsigned char>(t.h_[k / 4] >> (24 - 8 * (k % 4)));
    }

private:
    static uint32_t rol(uint32_t v, unsigned n) noexcept { return (v << n) | (v >> (32 - n)); }

    // the block holds W[64..79] afterwards, as little-endian words
    void transform(unsigned char* block) noexcept
    {
        uint32_t w[16];
        for (int t = 0; t < 16; ++t) {
            w[t] = (uint32_t(block[4 * t]) << 24) | (uint32_t(block[4 * t + 1]) << 16) | (uint32_t(block[4 * t + 2]) << 8) | uint32_t(block[4 * t + 3]);
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4];
        for (int t = 0; t < 80; ++t) {
            uint32_t x;
            if (t < 16) {
                x = w[t];
            } else {
                x = rol(w[(t + 13) & 15] ^ w[(t + 8) & 15] ^ w[(t + 2) & 15] ^ w[t & 15], 1);
                w[t & 15] = x;
            }
            uint32_t f, k;
            if (t < 20) { f = (b & c) | (~b & d); k = 0x5A827999u; }
            else if (t < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
            else if (t < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
            const uint32_t tmp = rol(a, 5) + f + e + k + x;
            e = d; d = c; c = rol(b, 30); b = a; a = tmp;
        }
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d; h_[4] += e;
        for (int t = 0; t < 16; ++t) {
            block[4 * t] = static_cast<unsigned char>(w[t]);
            block[4 * t + 1] = static_cast<unsigned char>(w[t] >> 8);
            block[4 * t + 2] = static_cast<unsigned char>(w[t] >> 16);
            block[4 * t + 3] = static_cast<unsigned char>(w[t] >> 24);
        }
    }

    uint32_t h_[5];
    uint64_t count_;
    unsigned char buf_[64] = {};
};

inline keys derive_keys(std::span<const unsigned char> password_utf16, std::span<const unsigned char, 8> salt)
{
    constexpr uint32_t rounds = 0x40000;
    std::vector<unsigned char> raw(password_utf16.begin(), password_utf16.end());
    raw.insert(raw.end(), salt.begin(), salt.end());
    sha1_inplace h;
    keys k;
    unsigned char d[20];
    for (uint32_t i = 0; i < rounds; ++i) {
        h.update(raw.data(), raw.size());
        unsigned char n[3] = { static_cast<unsigned char>(i), static_cast<unsigned char>(i >> 8), static_cast<unsigned char>(i >> 16) };
        h.update(n, 3);
        if (i % (rounds / 16) == 0) {
            h.digest(d);
            k.iv[i / (rounds / 16)] = d[19];
        }
    }
    h.digest(d);
    for (int w = 0; w < 4; ++w) {
        for (int j = 0; j < 4; ++j) k.key[w * 4 + j] = d[w * 4 + 3 - j];
    }
    kdf_detail::secure_zero(d, sizeof d);
    kdf_detail::secure_zero(raw.data(), raw.size());
    return k;
}

// The keys of the salts met (the files of an archive share few salts; the KDF is slow).
class key_cache
{
public:
    key_cache() = default;
    key_cache(key_cache const&) = delete;
    key_cache& operator=(key_cache const&) = delete;
    key_cache(key_cache&&) noexcept = default;
    key_cache& operator=(key_cache&& rhs) noexcept
    {
        clear();
        password_ = std::move(rhs.password_);
        entries_ = std::move(rhs.entries_);
        return *this;
    }
    ~key_cache() { clear(); }

    void set_password(std::string_view utf8)
    {
        clear();
        if (!utf8.empty()) password_ = password_utf16le(utf8);
    }

    bool has_password() const noexcept { return !password_.empty(); }

    keys const& get(std::span<const unsigned char, 8> salt)
    {
        for (auto& e : entries_) {
            if (std::equal(salt.begin(), salt.end(), e.salt.begin())) return e.k;
        }
        if (entries_.size() >= 8) {
            entries_.front().k.wipe();
            entries_.erase(entries_.begin());
        }
        entry e;
        std::copy(salt.begin(), salt.end(), e.salt.begin());
        e.k = derive_keys(password_, salt);
        entries_.push_back(e);
        return entries_.back().k;
    }

    void clear() noexcept
    {
        for (auto& e : entries_) e.k.wipe();
        entries_.clear();
        if (!password_.empty()) kdf_detail::secure_zero(password_.data(), password_.size());
        password_.clear();
    }

private:
    struct entry
    {
        std::array<unsigned char, 8> salt;
        keys k;
    };
    std::vector<unsigned char> password_;
    std::vector<entry> entries_;
};

}
