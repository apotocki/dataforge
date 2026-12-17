/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Fernet (github.com/fernet/spec, as cryptography.fernet of PyCA): the key is 32 bytes, the first 16 the
// HMAC-SHA256 signing key, the last 16 the AES-128 encryption key; the token is
// base64url(0x80 || timestamp (64-bit big-endian seconds) || IV (16) || AES-128-CBC-PKCS7(plaintext) ||
// HMAC-SHA256(signing key, all before)):
//
//     std::string t = fernet_encrypt(key32, plaintext, iv16, timestamp);   // the token, '=' padded as PyCA
//     std::string t = fernet_encrypt(key32, plaintext, timestamp, rng);    // a random IV (rng as in pubkey)
//     auto [plain, ts] = fernet_decrypt(key32, token);                     // fernet_plaintext
//     auto r = fernet_decrypt(key32, token, now, ttl);                     // also checks the age
//     auto key = fernet_key_decode(text); std::string text = fernet_key_encode(key32);
//     fernet_token f = fernet_parse(token);                                // the fields, no key needed
//
// The timestamp and the current time are parameters (seconds since the Unix epoch): nothing reads a clock.
// The token text may be with or without the '=' padding and have whitespace around it; any other character
// outside the url-safe base64 alphabet makes it invalid.
// Decryption checks the version byte (0x80), the length, then the HMAC (constant time) before it decrypts;
// any failure throws std::runtime_error("fernet: invalid token") without saying which check failed. With a
// TTL, a token older than ttl seconds (timestamp + ttl < now) throws std::runtime_error("fernet: token
// expired"), checked after the HMAC; a timestamp more than 60 seconds ahead of now (the spec's clock skew)
// is an invalid token. A key that is not 32 bytes and an IV that is not 16 bytes throw std::invalid_argument.
// The decrypted buffers of a failed decryption are wiped.

#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "../quark_push_iterator.hpp"
#include "aes.hpp"
#include "../hashes/hmac.hpp"
#include "../hashes/sha2.hpp"
#include "../detail/pubkey/random.hpp"

namespace dataforge {

struct fernet_plaintext
{
    std::vector<unsigned char> plaintext;
    uint64_t timestamp;
};

struct fernet_token
{
    unsigned char version;
    uint64_t timestamp;
    std::vector<unsigned char> iv;         // 16 bytes
    std::vector<unsigned char> ciphertext; // a multiple of 16 bytes, at least 16
    std::vector<unsigned char> hmac;       // 32 bytes
};

namespace fernet_detail {

using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;

inline constexpr uint64_t max_clock_skew = 60;

[[noreturn]] inline void invalid() { throw std::runtime_error("fernet: invalid token"); }

inline void wipe(bytes& b) noexcept
{
    volatile unsigned char* p = b.data();
    for (size_t i = 0; i < b.size(); ++i) p[i] = 0;
}

template <typename ChainT>
bytes run(ChainT&& chain, cspan data)
{
    bytes out;
    (quark_push_iterator{ std::forward<ChainT>(chain), std::back_inserter(out) } << data).finish();
    return out;
}

inline std::string b64url_encode(cspan d)
{
    static constexpr char abc[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string s;
    s.reserve((d.size() + 2) / 3 * 4);
    for (size_t i = 0; i < d.size(); i += 3) {
        const uint_least32_t v = (uint_least32_t{ d[i] } << 16)
            | (i + 1 < d.size() ? uint_least32_t{ d[i + 1] } << 8 : 0u)
            | (i + 2 < d.size() ? uint_least32_t{ d[i + 2] } : 0u);
        s += abc[(v >> 18) & 63];
        s += abc[(v >> 12) & 63];
        s += i + 1 < d.size() ? abc[(v >> 6) & 63] : '=';
        s += i + 2 < d.size() ? abc[v & 63] : '=';
    }
    return s;
}

inline bool is_space(char c) noexcept
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

inline int b64url_value(char c) noexcept
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

// url-safe base64 with or without the padding, whitespace around it allowed; false if malformed
// (a foreign character, a wrong padding, a length of 4k + 1, nonzero unused bits)
inline bool b64url_decode(std::string_view s, bytes& out)
{
    while (!s.empty() && is_space(s.front())) s.remove_prefix(1);
    while (!s.empty() && is_space(s.back())) s.remove_suffix(1);
    size_t pad = 0;
    while (!s.empty() && s.back() == '=') { s.remove_suffix(1); ++pad; }
    if (pad > 2 || (pad && (s.size() + pad) % 4) || s.size() % 4 == 1) return false;
    out.clear();
    out.reserve(s.size() * 3 / 4);
    uint_least32_t acc = 0;
    int bits = 0;
    for (char c : s) {
        const int v = b64url_value(c);
        if (v < 0) return false;
        acc = (acc << 6) | static_cast<uint_least32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<unsigned char>(acc >> bits));
            acc &= (uint_least32_t{ 1 } << bits) - 1;
        }
    }
    return acc == 0; // the unused bits of the last character are zero
}

inline void check_key(cspan key)
{
    if (key.size() != 32) throw std::invalid_argument("fernet: the key must be 32 bytes");
}

inline bytes hmac_sha256(cspan key, cspan data)
{
    return run(int8 | hmac(sha256, key), data);
}

// the decoded token, its structure checked (not the version)
inline bytes decode(std::string_view token)
{
    bytes d;
    if (!b64url_decode(token, d)) invalid();
    // version, timestamp, IV, at least one block, HMAC
    if (d.size() < 1 + 8 + 16 + 16 + 32 || (d.size() - (1 + 8 + 16 + 32)) % 16) invalid();
    return d;
}

inline uint64_t timestamp_of(bytes const& d) noexcept
{
    uint64_t t = 0;
    for (size_t i = 1; i < 9; ++i) t = (t << 8) | d[i];
    return t;
}

inline std::string encrypt(cspan key, cspan plaintext, cspan iv, uint64_t timestamp)
{
    check_key(key);
    if (iv.size() != 16) throw std::invalid_argument("fernet: the IV must be 16 bytes");
    bytes d;
    d.reserve(1 + 8 + 16 + plaintext.size() + 16 + 32);
    unsigned char head[9] = { 0x80 }; // the version, then the timestamp, big-endian
    for (int i = 0; i < 8; ++i) head[1 + i] = static_cast<unsigned char>(timestamp >> (8 * (7 - i)));
    d.insert(d.end(), head, head + 9);
    d.insert(d.end(), iv.begin(), iv.end());
    const auto ct = run(int8 | aes(128, key.subspan(16, 16), cbc(iv, padding_type::pkcs)) / int8, plaintext);
    d.insert(d.end(), ct.begin(), ct.end());
    const auto mac = hmac_sha256(key.first(16), d);
    d.insert(d.end(), mac.begin(), mac.end());
    return b64url_encode(d);
}

inline fernet_plaintext decrypt(cspan key, std::string_view token, bool check_ttl, uint64_t now, uint64_t ttl)
{
    check_key(key);
    const bytes d = decode(token);
    if (d[0] != 0x80) invalid();
    const size_t body = d.size() - 32;
    const auto mac = hmac_sha256(key.first(16), cspan{ d.data(), body });
    unsigned diff = 0;
    for (size_t i = 0; i < 32; ++i) diff |= static_cast<unsigned>(mac[i] ^ d[body + i]);
    if (diff) invalid();
    const uint64_t ts = timestamp_of(d);
    if (check_ttl) {
        if (ts > now && ts - now > max_clock_skew) invalid();
        if (now > ts && now - ts > ttl) throw std::runtime_error("fernet: token expired");
    }
    fernet_plaintext r{ {}, ts };
    r.plaintext.reserve(body - 25);
    try {
        auto chain = int8 / aes(128, key.subspan(16, 16), cbc(cspan{ d.data() + 9, 16 }, padding_type::pkcs)) | int8;
        (quark_push_iterator{ std::move(chain), std::back_inserter(r.plaintext) } << cspan{ d.data() + 25, body - 25 }).finish();
    } catch (...) {
        wipe(r.plaintext);
        invalid();
    }
    return r;
}

}

template <SpanConvertible KeyT, SpanConvertible PlainT, SpanConvertible IVT>
std::string fernet_encrypt(KeyT&& key32, PlainT&& plaintext, IVT&& iv16, uint64_t timestamp)
{
    return fernet_detail::encrypt(cipher_detail::as_byte_span(std::forward<KeyT>(key32)),
        cipher_detail::as_byte_span(std::forward<PlainT>(plaintext)), cipher_detail::as_byte_span(std::forward<IVT>(iv16)), timestamp);
}

// a random IV: rng as in the public-key functions (empty: std::random_device)
template <SpanConvertible KeyT, SpanConvertible PlainT>
std::string fernet_encrypt(KeyT&& key32, PlainT&& plaintext, uint64_t timestamp, pubkey_random const& rng)
{
    const auto key = cipher_detail::as_byte_span(std::forward<KeyT>(key32));
    fernet_detail::check_key(key);
    unsigned char iv[16];
    pubkey_detail::fill_random(rng, iv, sizeof iv);
    return fernet_detail::encrypt(key, cipher_detail::as_byte_span(std::forward<PlainT>(plaintext)), cbyte_span_t{ iv, 16 }, timestamp);
}

template <SpanConvertible KeyT>
fernet_plaintext fernet_decrypt(KeyT&& key32, std::string_view token)
{
    return fernet_detail::decrypt(cipher_detail::as_byte_span(std::forward<KeyT>(key32)), token, false, 0, 0);
}

// now and ttl in seconds: expired if timestamp + ttl < now
template <SpanConvertible KeyT>
fernet_plaintext fernet_decrypt(KeyT&& key32, std::string_view token, uint64_t now, uint64_t ttl)
{
    return fernet_detail::decrypt(cipher_detail::as_byte_span(std::forward<KeyT>(key32)), token, true, now, ttl);
}

// the fields of a token without checking the HMAC; a malformed token throws std::runtime_error("fernet:
// invalid token"), the version is returned as it is
inline fernet_token fernet_parse(std::string_view token)
{
    const auto d = fernet_detail::decode(token);
    const size_t body = d.size() - 32;
    fernet_token t;
    t.version = d[0];
    t.timestamp = fernet_detail::timestamp_of(d);
    t.iv.assign(d.begin() + 9, d.begin() + 25);
    t.ciphertext.assign(d.begin() + 25, d.begin() + static_cast<std::ptrdiff_t>(body));
    t.hmac.assign(d.begin() + static_cast<std::ptrdiff_t>(body), d.end());
    return t;
}

// the key text (url-safe base64 of 32 bytes; the padding optional, whitespace around it allowed)
inline std::vector<unsigned char> fernet_key_decode(std::string_view text)
{
    std::vector<unsigned char> k;
    if (!fernet_detail::b64url_decode(text, k) || k.size() != 32) {
        fernet_detail::wipe(k);
        throw std::invalid_argument("fernet: the key must be 32 bytes in url-safe base64");
    }
    return k;
}

template <SpanConvertible KeyT>
std::string fernet_key_encode(KeyT&& key32)
{
    const auto key = cipher_detail::as_byte_span(std::forward<KeyT>(key32));
    fernet_detail::check_key(key);
    return fernet_detail::b64url_encode(key);
}

}
