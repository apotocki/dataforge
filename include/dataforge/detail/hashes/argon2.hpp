/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <vector>

#include "../quarks.hpp"
#include "kdf.hpp" // secure_zero

namespace dataforge {

enum class argon2_type : uint_least32_t { d = 0, i = 1, id = 2 };

// the version: 1.3 (0x13, RFC 9106, the default) or the older 1.0 (0x10: the passes after the first overwrite the
// blocks instead of XORing into them)
enum class argon2_version : uint_least32_t { v10 = 0x10, v13 = 0x13 };

namespace argon2_detail {

inline uint_least64_t rotr64(uint_least64_t v, int n) noexcept { return (v >> n) | (v << (64 - n)); }

inline uint_least64_t load_le64(const unsigned char* p) noexcept
{
    uint_least64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

inline void store_le64(unsigned char* p, uint_least64_t v) noexcept
{
    for (int i = 0; i < 8; ++i) p[i] = static_cast<unsigned char>(v >> (8 * i));
}

inline void store_le32(unsigned char* p, uint_least32_t v) noexcept
{
    for (int i = 0; i < 4; ++i) p[i] = static_cast<unsigned char>(v >> (8 * i));
}

// BLAKE2b (RFC 7693) without a key, with an output of 1 to 64 bytes
class blake2b
{
public:
    explicit blake2b(size_t outlen) noexcept
        : outlen_{ outlen }
    {
        for (int i = 0; i < 8; ++i) h_[i] = iv[i];
        h_[0] ^= 0x01010000u ^ outlen;
    }

    ~blake2b() { kdf_detail::secure_zero(buf_, sizeof buf_); }

    blake2b(blake2b const&) = delete;
    blake2b& operator=(blake2b const&) = delete;

    void update(const void* data, size_t len) noexcept
    {
        const unsigned char* p = static_cast<const unsigned char*>(data);
        while (len) {
            // the last block is compressed by final()
            if (buflen_ == 128) {
                count(128);
                compress(buf_, false);
                buflen_ = 0;
            }
            const size_t n = (std::min)(len, 128 - buflen_);
            std::memcpy(buf_ + buflen_, p, n);
            buflen_ += n;
            p += n;
            len -= n;
        }
    }

    void update_le32(uint_least32_t v) noexcept
    {
        unsigned char b[4];
        store_le32(b, v);
        update(b, 4);
    }

    void final(unsigned char* out) noexcept
    {
        count(buflen_);
        std::memset(buf_ + buflen_, 0, 128 - buflen_);
        compress(buf_, true);
        unsigned char full[64];
        for (int i = 0; i < 8; ++i) store_le64(full + 8 * i, h_[i]);
        std::memcpy(out, full, outlen_);
        kdf_detail::secure_zero(full, sizeof full);
    }

private:
    static constexpr uint_least64_t iv[8] = {
        0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
        0x510e527fade682d1ull, 0x9b05688c2b3e6c1full, 0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull
    };

    static constexpr unsigned char sigma[12][16] = {
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
        { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
        { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
        { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
        { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
        { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
        { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
        { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
        { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
        { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
        { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 }
    };

    void count(size_t n) noexcept
    {
        t_[0] += n;
        if (t_[0] < n) ++t_[1];
    }

    static void g(uint_least64_t* v, int a, int b, int c, int d, uint_least64_t x, uint_least64_t y) noexcept
    {
        v[a] = v[a] + v[b] + x; v[d] = rotr64(v[d] ^ v[a], 32);
        v[c] = v[c] + v[d];     v[b] = rotr64(v[b] ^ v[c], 24);
        v[a] = v[a] + v[b] + y; v[d] = rotr64(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];     v[b] = rotr64(v[b] ^ v[c], 63);
    }

    void compress(const unsigned char* block, bool last) noexcept
    {
        uint_least64_t m[16], v[16];
        for (int i = 0; i < 16; ++i) m[i] = load_le64(block + 8 * i);
        for (int i = 0; i < 8; ++i) { v[i] = h_[i]; v[i + 8] = iv[i]; }
        v[12] ^= t_[0];
        v[13] ^= t_[1];
        if (last) v[14] = ~v[14];
        for (int r = 0; r < 12; ++r) {
            const unsigned char* s = sigma[r];
            g(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for (int i = 0; i < 8; ++i) h_[i] ^= v[i] ^ v[i + 8];
        kdf_detail::secure_zero(m, sizeof m);
        kdf_detail::secure_zero(v, sizeof v);
    }

    uint_least64_t h_[8];
    uint_least64_t t_[2] = { 0, 0 };
    unsigned char buf_[128];
    size_t buflen_ = 0;
    size_t outlen_;
};

// H' (RFC 9106 section 3.3): the variable-length hash of LE32(T) || in1 || in2 into T bytes
inline void hprime(unsigned char* out, size_t t, const unsigned char* in1, size_t len1, const unsigned char* in2 = nullptr, size_t len2 = 0)
{
    if (t <= 64) {
        blake2b h{ t };
        h.update_le32(static_cast<uint_least32_t>(t));
        h.update(in1, len1);
        if (len2) h.update(in2, len2);
        h.final(out);
        return;
    }
    // V_1 = H^64(LE32(T) || A), V_i = H^64(V_{i-1}), the first 32 bytes of each; the last is
    // H^(T - 32 r)(V_r) in full
    const size_t r = (t + 31) / 32 - 2;
    unsigned char v[64];
    {
        blake2b h{ 64 };
        h.update_le32(static_cast<uint_least32_t>(t));
        h.update(in1, len1);
        if (len2) h.update(in2, len2);
        h.final(v);
    }
    std::memcpy(out, v, 32);
    for (size_t i = 1; i < r; ++i) {
        blake2b h{ 64 };
        h.update(v, 64);
        h.final(v);
        std::memcpy(out + 32 * i, v, 32);
    }
    blake2b h{ t - 32 * r };
    h.update(v, 64);
    h.final(out + 32 * r);
    kdf_detail::secure_zero(v, sizeof v);
}

constexpr size_t block_words = 128;     // a block is 1024 bytes
constexpr uint_least32_t sync_points = 4; // slices in a lane

inline uint_least64_t blamka(uint_least64_t x, uint_least64_t y) noexcept
{
    constexpr uint_least64_t m = 0xffffffffu;
    return x + y + 2 * ((x & m) * (y & m));
}

inline void gb(uint_least64_t& a, uint_least64_t& b, uint_least64_t& c, uint_least64_t& d) noexcept
{
    a = blamka(a, b); d = rotr64(d ^ a, 32);
    c = blamka(c, d); b = rotr64(b ^ c, 24);
    a = blamka(a, b); d = rotr64(d ^ a, 16);
    c = blamka(c, d); b = rotr64(b ^ c, 63);
}

// the BLAKE2 round without the message on 16 words given by their indexes in v
inline void round_nomsg(uint_least64_t* v, const size_t (&i)[16]) noexcept
{
    gb(v[i[0]], v[i[4]], v[i[8]], v[i[12]]);
    gb(v[i[1]], v[i[5]], v[i[9]], v[i[13]]);
    gb(v[i[2]], v[i[6]], v[i[10]], v[i[14]]);
    gb(v[i[3]], v[i[7]], v[i[11]], v[i[15]]);
    gb(v[i[0]], v[i[5]], v[i[10]], v[i[15]]);
    gb(v[i[1]], v[i[6]], v[i[11]], v[i[12]]);
    gb(v[i[2]], v[i[7]], v[i[8]], v[i[13]]);
    gb(v[i[3]], v[i[4]], v[i[9]], v[i[14]]);
}

// the compression G (RFC 9106 section 3.5): next = P(prev ^ ref) ^ prev ^ ref, XORed into next
// (the passes after the first, version 1.3) or written over it (the first pass; all passes of version 1.0)
inline void fill_block(const uint_least64_t* prev, const uint_least64_t* ref, uint_least64_t* next, bool with_xor) noexcept
{
    uint_least64_t r[block_words], t[block_words];
    for (size_t k = 0; k < block_words; ++k) r[k] = prev[k] ^ ref[k];
    std::memcpy(t, r, sizeof t);
    if (with_xor) for (size_t k = 0; k < block_words; ++k) t[k] ^= next[k];

    // the rows: 8 groups of 16 consecutive words
    for (size_t row = 0; row < 8; ++row) {
        size_t idx[16];
        for (size_t k = 0; k < 16; ++k) idx[k] = 16 * row + k;
        round_nomsg(r, idx);
    }
    // the columns: 8 groups of 2 words from each row
    for (size_t col = 0; col < 8; ++col) {
        size_t idx[16];
        for (size_t k = 0; k < 8; ++k) {
            idx[2 * k] = 2 * col + 16 * k;
            idx[2 * k + 1] = 2 * col + 16 * k + 1;
        }
        round_nomsg(r, idx);
    }
    for (size_t k = 0; k < block_words; ++k) next[k] = t[k] ^ r[k];
}

struct params
{
    argon2_type type;
    uint_least32_t passes;     // t
    uint_least32_t memory_kib; // m
    uint_least32_t lanes;      // p
    size_t size;               // T
    argon2_version version = argon2_version::v13;
};

inline void check(params const& pr, size_t salt_size, size_t secret_size, size_t ad_size)
{
    if (pr.type != argon2_type::d && pr.type != argon2_type::i && pr.type != argon2_type::id)
        throw std::invalid_argument("argon2: unknown type");
    if (pr.version != argon2_version::v10 && pr.version != argon2_version::v13) throw std::invalid_argument("argon2: unknown version");
    if (pr.size < 4) throw std::invalid_argument("argon2: the tag size must be at least 4 bytes");
    if (pr.size > 0xffffffffull) throw std::invalid_argument("argon2: the tag is too long");
    if (!pr.passes) throw std::invalid_argument("argon2: the number of passes must be at least 1");
    if (!pr.lanes || pr.lanes > 0xffffffu) throw std::invalid_argument("argon2: the parallelism must be 1 to 2^24 - 1");
    if (pr.memory_kib < 8ull * pr.lanes) throw std::invalid_argument("argon2: the memory must be at least 8 KiB per lane");
    if (salt_size < 8) throw std::invalid_argument("argon2: the salt must be at least 8 bytes");
    if (salt_size > 0xffffffffull || secret_size > 0xffffffffull || ad_size > 0xffffffffull)
        throw std::invalid_argument("argon2: a parameter is too long");
    constexpr uint_least64_t smax = (std::numeric_limits<size_t>::max)();
    if (static_cast<uint_least64_t>(pr.memory_kib) * 1024 > smax) throw std::invalid_argument("argon2: the memory is too large for the address space");
}

class instance
{
public:
    instance(params const& pr)
        : pr_{ pr }
        , segment_length_{ pr.memory_kib / (sync_points * pr.lanes) }
        , lane_length_{ segment_length_ * sync_points }
        , blocks_{ lane_length_ * pr.lanes } // m' = 4 p floor(m / 4 p)
        , memory_(static_cast<size_t>(blocks_) * block_words)
    {}

    ~instance() { kdf_detail::secure_zero(memory_.data(), memory_.size() * sizeof(uint_least64_t)); }

    // progress: a step per block of the memory filled, total = passes * blocks
    std::vector<unsigned char> run(cbyte_span_t password, cbyte_span_t salt, cbyte_span_t secret, cbyte_span_t ad,
        progress_callback const& progress = {})
    {
        // H_0 = H^64(LE32(p) || LE32(T) || LE32(m) || LE32(t) || LE32(v) || LE32(y) || P || S || K || X),
        // each of P, S, K, X preceded by its LE32 length
        unsigned char h0[72];
        {
            blake2b h{ 64 };
            h.update_le32(pr_.lanes);
            h.update_le32(static_cast<uint_least32_t>(pr_.size));
            h.update_le32(pr_.memory_kib);
            h.update_le32(pr_.passes);
            h.update_le32(static_cast<uint_least32_t>(pr_.version));
            h.update_le32(static_cast<uint_least32_t>(pr_.type));
            for (cbyte_span_t s : { password, salt, secret, ad }) {
                h.update_le32(static_cast<uint_least32_t>(s.size()));
                h.update(s.data(), s.size());
            }
            h.final(h0);
        }

        // B[i][0] = H'^1024(H_0 || LE32(0) || LE32(i)), B[i][1] = H'^1024(H_0 || LE32(1) || LE32(i))
        unsigned char bytes[1024];
        for (uint_least32_t lane = 0; lane < pr_.lanes; ++lane) {
            for (uint_least32_t col = 0; col < 2; ++col) {
                store_le32(h0 + 64, col);
                store_le32(h0 + 68, lane);
                hprime(bytes, 1024, h0, 72);
                uint_least64_t* b = block(lane * lane_length_ + col);
                for (size_t k = 0; k < block_words; ++k) b[k] = load_le64(bytes + 8 * k);
            }
        }
        kdf_detail::secure_zero(h0, sizeof h0);

        progress_detail::reporter rep{ progress, static_cast<uint_least64_t>(pr_.passes) * blocks_ };
        try {
            rep.advance(2 * static_cast<uint_least64_t>(pr_.lanes));
            for (uint_least32_t pass = 0; pass < pr_.passes; ++pass) {
                for (uint_least32_t slice = 0; slice < sync_points; ++slice) {
                    for (uint_least32_t lane = 0; lane < pr_.lanes; ++lane) fill_segment(pass, lane, slice, rep);
                }
            }
        } catch (...) {
            kdf_detail::secure_zero(bytes, sizeof bytes);
            throw; // the memory is wiped by the destructor
        }

        // C = the XOR of the last blocks of the lanes; the tag is H'^T(C)
        uint_least64_t c[block_words];
        std::memcpy(c, block(lane_length_ - 1), sizeof c);
        for (uint_least32_t lane = 1; lane < pr_.lanes; ++lane) {
            const uint_least64_t* b = block(lane * lane_length_ + lane_length_ - 1);
            for (size_t k = 0; k < block_words; ++k) c[k] ^= b[k];
        }
        for (size_t k = 0; k < block_words; ++k) store_le64(bytes + 8 * k, c[k]);
        std::vector<unsigned char> tag(pr_.size);
        hprime(tag.data(), pr_.size, bytes, 1024);
        kdf_detail::secure_zero(c, sizeof c);
        kdf_detail::secure_zero(bytes, sizeof bytes);
        return tag;
    }

private:
    uint_least64_t* block(size_t index) noexcept { return memory_.data() + index * block_words; }

    // the address blocks of the data-independent addressing: G(0, G(0, input)), the counter in word 6
    static void next_addresses(uint_least64_t* address, uint_least64_t* input, const uint_least64_t* zero) noexcept
    {
        ++input[6];
        fill_block(zero, input, address, false);
        fill_block(zero, address, address, false);
    }

    // the index of the reference block in its lane (RFC 9106 section 3.4.1.2)
    uint_least32_t index_alpha(uint_least32_t pass, uint_least32_t slice, uint_least32_t index, uint_least32_t pseudo_rand, bool same_lane) const noexcept
    {
        uint_least64_t area;
        if (pass == 0) {
            if (slice == 0) area = index - 1; // all the blocks of the lane computed so far but the previous
            else if (same_lane) area = slice * segment_length_ + index - 1;
            else area = slice * segment_length_ - (index == 0 ? 1 : 0);
        } else {
            if (same_lane) area = lane_length_ - segment_length_ + index - 1;
            else area = lane_length_ - segment_length_ - (index == 0 ? 1 : 0);
        }
        uint_least64_t rel = pseudo_rand;
        rel = (rel * rel) >> 32;
        rel = area - 1 - ((area * rel) >> 32);
        const uint_least64_t start = (pass != 0 && slice != sync_points - 1) ? (slice + 1) * static_cast<uint_least64_t>(segment_length_) : 0;
        return static_cast<uint_least32_t>((start + rel) % lane_length_);
    }

    void fill_segment(uint_least32_t pass, uint_least32_t lane, uint_least32_t slice, progress_detail::reporter& rep)
    {
        const bool data_independent = pr_.type == argon2_type::i
            || (pr_.type == argon2_type::id && pass == 0 && slice < sync_points / 2);

        uint_least64_t address[block_words], input[block_words], zero[block_words];
        if (data_independent) {
            std::memset(zero, 0, sizeof zero);
            std::memset(input, 0, sizeof input);
            input[0] = pass;
            input[1] = lane;
            input[2] = slice;
            input[3] = blocks_;
            input[4] = pr_.passes;
            input[5] = static_cast<uint_least64_t>(pr_.type);
        }

        uint_least32_t start = 0;
        if (pass == 0 && slice == 0) {
            start = 2; // the first two blocks are made from H_0
            if (data_independent) next_addresses(address, input, zero);
        }

        size_t cur = static_cast<size_t>(lane) * lane_length_ + static_cast<size_t>(slice) * segment_length_ + start;
        size_t prev = (cur % lane_length_ == 0) ? cur + lane_length_ - 1 : cur - 1;

        for (uint_least32_t i = start; i < segment_length_; ++i, ++cur, ++prev) {
            if (cur % lane_length_ == 1) prev = cur - 1;

            uint_least64_t pseudo_rand;
            if (data_independent) {
                if (i % block_words == 0) next_addresses(address, input, zero);
                pseudo_rand = address[i % block_words];
            } else {
                pseudo_rand = block(prev)[0];
            }

            uint_least32_t ref_lane = static_cast<uint_least32_t>((pseudo_rand >> 32) % pr_.lanes);
            if (pass == 0 && slice == 0) ref_lane = lane;
            const uint_least32_t ref_index = index_alpha(pass, slice, i, static_cast<uint_least32_t>(pseudo_rand), ref_lane == lane);

            fill_block(block(prev), block(static_cast<size_t>(ref_lane) * lane_length_ + ref_index), block(cur), pass != 0 && pr_.version != argon2_version::v10);
            if (rep.active()) {
                try {
                    rep.advance();
                } catch (...) {
                    if (data_independent) {
                        kdf_detail::secure_zero(address, sizeof address);
                        kdf_detail::secure_zero(input, sizeof input);
                    }
                    throw;
                }
            }
        }
        if (data_independent) {
            kdf_detail::secure_zero(address, sizeof address);
            kdf_detail::secure_zero(input, sizeof input);
        }
    }

    params pr_;
    uint_least32_t segment_length_;
    uint_least32_t lane_length_;
    uint_least32_t blocks_;
    std::vector<uint_least64_t> memory_;
};

inline std::vector<unsigned char> argon2(params const& pr, cbyte_span_t password, cbyte_span_t salt, cbyte_span_t secret, cbyte_span_t ad,
    progress_callback const& progress = {})
{
    check(pr, salt.size(), secret.size(), ad.size());
    if (password.size() > 0xffffffffull) throw std::invalid_argument("argon2: the password is too long");
    instance inst{ pr };
    return inst.run(password, salt, secret, ad, progress);
}

}}
