/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The encryption of RAR 5: AES-256-CBC; the key is PBKDF2-HMAC-SHA256 of the UTF-8 password with the
// salt of the header and 2^n iterations. The PBKDF2 chain goes on for 16 more iterations (the XOR of all
// the outputs so far) to give the key of the checksums, and 16 more to give the password check: its 32
// bytes folded by XOR into 8, stored with the first 4 bytes of their SHA-256. With "tweaked" checksums the
// stored CRC32 is HMAC-SHA256(checksum key, CRC32 little-endian) folded by XOR into 32 bits, and the stored
// BLAKE2sp is HMAC-SHA256(checksum key, BLAKE2sp).
// The KDF follows the published description of the RAR 5 password hashes (the $rar5$ format of the
// password recovery tools: salt, iteration count, check value); checked against archives made by RAR 7.20.

#include <array>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <span>
#include <vector>

#include "../../hashes/sha2.hpp"
#include "../../hashes/hmac.hpp"
#include "../../ciphers/aes.hpp"
#include "../../push_converter.hpp"
#include "../hashes/kdf.hpp"

namespace dataforge::rar5_detail {

// RAR refuses larger counts too (the threshold of the format description)
inline constexpr unsigned max_kdf_log2 = 24;

using sha256_qrk_t = cvt_start_quark_t<std::remove_cvref_t<decltype(sha256)>>;
using hmac_sha256_t = kdf_detail::prf_t<sha256_qrk_t>;

struct keys
{
    std::array<unsigned char, 32> key{};         // AES-256
    std::array<unsigned char, 32> hash_key{};    // the tweaked checksums
    std::array<unsigned char, 8> check{};        // the password check

    void wipe() noexcept
    {
        kdf_detail::secure_zero(key.data(), key.size());
        kdf_detail::secure_zero(hash_key.data(), hash_key.size());
        kdf_detail::secure_zero(check.data(), check.size());
    }
};

inline keys derive_keys(std::span<const unsigned char> password, std::span<const unsigned char, 16> salt, unsigned log2_count)
{
    hmac_sha256_t prf{ hmac_qrk<sha256_qrk_t>{ as_start(sha256), password } };
    unsigned char u[32], t[32];
    const unsigned char one[4] = { 0, 0, 0, 1 };
    prf.reset();
    prf.input(salt.data(), salt.size());
    prf.input(one, 4);
    prf.finalize();
    std::memcpy(u, prf.digest_span().data(), 32);
    std::memcpy(t, u, 32);
    auto rounds = [&](uint64_t n) {
        for (uint64_t j = 0; j < n; ++j) {
            prf.reset();
            prf.input(u, 32);
            prf.finalize();
            std::memcpy(u, prf.digest_span().data(), 32);
            for (int k = 0; k < 32; ++k) t[k] ^= u[k];
        }
    };
    keys r;
    rounds((uint64_t{ 1 } << log2_count) - 1);
    std::memcpy(r.key.data(), t, 32);
    rounds(16);
    std::memcpy(r.hash_key.data(), t, 32);
    rounds(16);
    for (int i = 0; i < 32; ++i) r.check[i % 8] ^= t[i];
    kdf_detail::secure_zero(u, sizeof u);
    kdf_detail::secure_zero(t, sizeof t);
    return r;
}

inline std::array<unsigned char, 32> hmac_sha256(std::span<const unsigned char, 32> key, std::span<const unsigned char> data)
{
    hmac_sha256_t prf{ hmac_qrk<sha256_qrk_t>{ as_start(sha256), key } };
    prf.input(data.data(), data.size());
    prf.finalize();
    std::array<unsigned char, 32> r;
    std::memcpy(r.data(), prf.digest_span().data(), 32);
    return r;
}

// the 12-byte check value of a header: the check and the first 4 bytes of its SHA-256
inline bool check_value_valid(std::span<const unsigned char, 12> v)
{
    std::vector<unsigned char> d;
    (quark_push_iterator{ int8 | sha256, std::back_inserter(d) } << v.first<8>()).finish();
    return d.size() == 32 && std::equal(d.begin(), d.begin() + 4, v.begin() + 8);
}

inline uint32_t tweak_crc32(uint32_t crc, std::span<const unsigned char, 32> hash_key)
{
    const unsigned char le[4] = { static_cast<unsigned char>(crc), static_cast<unsigned char>(crc >> 8),
        static_cast<unsigned char>(crc >> 16), static_cast<unsigned char>(crc >> 24) };
    auto d = hmac_sha256(hash_key, le);
    uint32_t r = 0;
    for (int i = 0; i < 32; ++i) r ^= uint32_t(d[i]) << ((i & 3) * 8);
    return r;
}

// The keys of the (salt, count) pairs met: the files of an archive usually share them, and the KDF is slow.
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

    void set_password(std::span<const unsigned char> p)
    {
        clear();
        password_.assign(p.begin(), p.end());
    }

    bool has_password() const noexcept { return !password_.empty(); }

    keys const& get(std::span<const unsigned char, 16> salt, unsigned log2_count)
    {
        for (auto& e : entries_) {
            if (e.log2_count == log2_count && std::equal(salt.begin(), salt.end(), e.salt.begin())) return e.k;
        }
        if (entries_.size() >= 8) {
            entries_.front().k.wipe();
            entries_.erase(entries_.begin());
        }
        entry e;
        std::copy(salt.begin(), salt.end(), e.salt.begin());
        e.log2_count = log2_count;
        e.k = derive_keys(password_, salt, log2_count);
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

    ~key_cache() { clear(); }

private:
    struct entry
    {
        std::array<unsigned char, 16> salt;
        unsigned log2_count;
        keys k;
    };
    std::vector<unsigned char> password_;
    std::vector<entry> entries_;
};

// AES-256-CBC decryption of a stream (no padding: the data are a whole number of blocks), in portions.
class cbc_decryptor
{
public:
    cbc_decryptor() = default;
    cbc_decryptor(cbc_decryptor const&) = delete;
    cbc_decryptor& operator=(cbc_decryptor const&) = delete;
    // the converter writes to out_ through a pointer: a moved decryptor is idle until start()
    cbc_decryptor(cbc_decryptor&&) noexcept {}
    cbc_decryptor& operator=(cbc_decryptor&&) noexcept { wipe(); return *this; }

    // key: 32 bytes (AES-256, RAR 5) or 16 (AES-128, RAR 2.9-4.x)
    void start(std::span<const unsigned char> key, std::span<const unsigned char, 16> iv)
    {
        const size_t n = key.size() == 16 ? 16 : 32;
        std::copy(key.begin(), key.begin() + static_cast<ptrdiff_t>((std::min)(key.size(), n)), key_.begin());
        std::copy(iv.begin(), iv.end(), iv_.begin());
        out_.clear();
        if (n == 16) {
            std::array<unsigned char, 16> k16;
            std::copy(key_.begin(), key_.begin() + 16, k16.begin());
            cvt_ = std::make_unique<dynamic_push_converter<unsigned char>>(int8 / aes(128, k16, cbc(iv_, padding_type::none)) | int8, sink{ &out_ });
            kdf_detail::secure_zero(k16.data(), k16.size());
        } else {
            cvt_ = std::make_unique<dynamic_push_converter<unsigned char>>(int8 / aes(128, key_, cbc(iv_, padding_type::none)) | int8, sink{ &out_ });
        }
        kdf_detail::secure_zero(key_.data(), key_.size());
    }

    // the plaintext of the blocks complete so far (valid until the next call)
    std::span<const unsigned char> push(std::span<const unsigned char> in)
    {
        out_.clear();
        cvt_->push(in);
        return out_;
    }

    // the plaintext left; false if the input is not a whole number of blocks
    std::span<const unsigned char> finish()
    {
        out_.clear();
        cvt_->finish();
        return out_;
    }

    void wipe() noexcept
    {
        if (!out_.empty()) kdf_detail::secure_zero(out_.data(), out_.size());
        cvt_.reset();
    }

    ~cbc_decryptor() { wipe(); }

private:
    struct sink
    {
        std::vector<unsigned char>* v;
        void operator()(std::span<const unsigned char> s) const { v->insert(v->end(), s.begin(), s.end()); }
        template <std::integral T>
        void operator()(T b) const { v->push_back(static_cast<unsigned char>(b)); }
    };

    std::array<unsigned char, 32> key_{};
    std::array<unsigned char, 16> iv_{};
    std::vector<unsigned char> out_;
    std::unique_ptr<dynamic_push_converter<unsigned char>> cvt_;
};

// decrypts whole blocks at once
inline std::vector<unsigned char> cbc_decrypt(std::span<const unsigned char> key, std::span<const unsigned char, 16> iv,
    std::span<const unsigned char> data)
{
    cbc_decryptor d;
    d.start(key, iv);
    auto a = d.push(data);
    std::vector<unsigned char> r{ a.begin(), a.end() };
    auto b = d.finish();
    r.insert(r.end(), b.begin(), b.end());
    return r;
}

}
