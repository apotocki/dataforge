/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// EVP_BytesToKey of OpenSSL: the key derivation of `openssl enc` without -pbkdf2 (and of the old PEM
// encryption). Any of the hashes (include the header of the hash too):
//
//     auto r = evp_bytes_to_key(md5, password, salt, count, key_len, iv_len);   // r.key, r.iv
//     auto r = evp_bytes_to_key(sha256, password, {}, 1, 32, 16);               // no salt (-nosalt)
//
// D_1 = H^count(password || salt), D_i = H^count(D_(i-1) || password || salt), where H^count is the hash
// applied count times; D_1 || D_2 || ... is cut into key_len bytes of the key and iv_len bytes of the IV.
// `openssl enc` uses count = 1 and, since OpenSSL 1.1.0, SHA-256 (MD5 before; -md selects the hash).
// The salt is empty or 8 bytes, count >= 1, key_len + iv_len from 1 to 1024; otherwise
// std::invalid_argument. The intermediate digests are wiped.
//
// The container of `openssl enc`: "Salted__", the 8-byte salt, then the ciphertext; without a salt only
// the ciphertext:
//
//     auto [salt, payload] = openssl_salted_split(data);   // no "Salted__": an empty salt, payload = data
//     auto data = openssl_salted_join(salt, payload);      // an empty salt: data = payload
//
// openssl_salted_split throws std::runtime_error when the data begins with "Salted__" but is shorter than
// the header (16 bytes). Note that OpenSSL 3 writes no header when the salt is given with -S.

#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <iterator>
#include <stdexcept>
#include <vector>

#include "../detail/quarks.hpp"
#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../detail/hashes/kdf.hpp"

namespace dataforge {

struct evp_key_iv
{
    std::vector<unsigned char> key;
    std::vector<unsigned char> iv;
};

struct openssl_salted_data
{
    std::vector<unsigned char> salt;    // empty or 8 bytes
    std::vector<unsigned char> payload; // the ciphertext
};

namespace evp_kdf_detail {

inline constexpr unsigned char salted_magic[8] = { 'S', 'a', 'l', 't', 'e', 'd', '_', '_' };

template <typename HashQrkT>
evp_key_iv bytes_to_key(HashQrkT const& hash, cbyte_span_t password, cbyte_span_t salt, uint_least64_t count,
    size_t key_len, size_t iv_len)
{
    if (!salt.empty() && salt.size() != 8) throw std::invalid_argument("evp_bytes_to_key: the salt must be empty or 8 bytes");
    if (!count) throw std::invalid_argument("evp_bytes_to_key: the count must be at least 1");
    if (key_len > 1024 || iv_len > 1024 || key_len + iv_len < 1 || key_len + iv_len > 1024)
        throw std::invalid_argument("evp_bytes_to_key: key_len + iv_len must be from 1 to 1024");

    using impl_t = typename hmac_detail::hash_traits<HashQrkT>::impl_type;
    const size_t hlen = kdf_detail::digest_size(hash);
    const size_t total = key_len + iv_len;

    std::vector<unsigned char> d(hlen), out;
    out.reserve(total + hlen);
    progress_detail::wipe_guard wd{ d }, wo{ out };
    size_t dn = 0;
    while (out.size() < total) {
        impl_t h = hmac_detail::make_hash<impl_t>(hash);
        if (dn) h.input(d.data(), dn);
        if (!password.empty()) h.input(password.data(), password.size());
        if (!salt.empty()) h.input(salt.data(), salt.size());
        dn = hmac_detail::take_digest(h, d.data());
        for (uint_least64_t c = 1; c < count; ++c) {
            impl_t h2 = hmac_detail::make_hash<impl_t>(hash);
            h2.input(d.data(), dn);
            dn = hmac_detail::take_digest(h2, d.data());
        }
        out.insert(out.end(), d.begin(), d.begin() + static_cast<std::ptrdiff_t>(dn));
    }
    evp_key_iv r;
    r.key.assign(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(key_len));
    r.iv.assign(out.begin() + static_cast<std::ptrdiff_t>(key_len), out.begin() + static_cast<std::ptrdiff_t>(total));
    return r;
}

}

template <typename HashT, SpanConvertible PasswordT, SpanConvertible SaltT>
evp_key_iv evp_bytes_to_key(HashT const& hash, PasswordT&& password, SaltT&& salt, uint_least64_t count, size_t key_len, size_t iv_len)
{
    return evp_kdf_detail::bytes_to_key(as_start(hash), cipher_detail::as_byte_span(std::forward<PasswordT>(password)),
        cipher_detail::as_byte_span(std::forward<SaltT>(salt)), count, key_len, iv_len);
}

// no salt: evp_bytes_to_key(sha256, password, {}, 1, 32, 16)
template <typename HashT, SpanConvertible PasswordT>
evp_key_iv evp_bytes_to_key(HashT const& hash, PasswordT&& password, std::initializer_list<unsigned char>, uint_least64_t count,
    size_t key_len, size_t iv_len)
{
    return evp_kdf_detail::bytes_to_key(as_start(hash), cipher_detail::as_byte_span(std::forward<PasswordT>(password)),
        cbyte_span_t{}, count, key_len, iv_len);
}

template <SpanConvertible DataT>
openssl_salted_data openssl_salted_split(DataT&& data)
{
    const auto d = cipher_detail::as_byte_span(std::forward<DataT>(data));
    openssl_salted_data r;
    if (d.size() >= 8 && std::equal(d.begin(), d.begin() + 8, evp_kdf_detail::salted_magic)) {
        if (d.size() < 16) throw std::runtime_error("openssl enc: the salt header is truncated");
        r.salt.assign(d.begin() + 8, d.begin() + 16);
        r.payload.assign(d.begin() + 16, d.end());
    } else {
        r.payload.assign(d.begin(), d.end());
    }
    return r;
}

template <SpanConvertible SaltT, SpanConvertible PayloadT>
std::vector<unsigned char> openssl_salted_join(SaltT&& salt, PayloadT&& payload)
{
    const auto s = cipher_detail::as_byte_span(std::forward<SaltT>(salt));
    const auto p = cipher_detail::as_byte_span(std::forward<PayloadT>(payload));
    if (!s.empty() && s.size() != 8) throw std::invalid_argument("openssl enc: the salt must be empty or 8 bytes");
    std::vector<unsigned char> r;
    r.reserve(16 + p.size());
    if (!s.empty()) {
        r.insert(r.end(), std::begin(evp_kdf_detail::salted_magic), std::end(evp_kdf_detail::salted_magic));
        r.insert(r.end(), s.begin(), s.end());
    }
    r.insert(r.end(), p.begin(), p.end());
    return r;
}

}
