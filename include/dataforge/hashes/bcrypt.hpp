/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// bcrypt, the password hash of OpenBSD (Provos and Mazieres, 1999): EksBlowfish with 2^cost rounds of the
// key schedule, then 64 encryptions of "OrpheanBeholderScryDoubt". The modular crypt string
// "$2b$<cost>$<22 characters of the salt><31 characters of the hash>", 60 characters, in bcrypt's own base64
// (./A-Za-z0-9):
//
//     std::string s = bcrypt_hash(password, salt16, 12);                         // $2b$12$...
//     std::string s = bcrypt_hash(password, salt16, 12, bcrypt_version::v2y, progress);
//     std::string s = bcrypt_hash(password, 12, bcrypt_version::v2b, rng);       // a random salt from rng
//     bool ok = bcrypt_verify(password, s);                                      // ... (password, s, progress)
//     bcrypt_parts p = bcrypt_parse(s);                                          // version, cost, salt, hash
//
// The password is the bytes as given (no encoding is applied). As in the reference, a NUL is appended and
// at most 72 bytes of the key are used: a password longer than 72 bytes is truncated to its first 72 bytes
// ($2b$, $2y$), and a password of 72 bytes or more has no NUL in the key. A NUL inside the password is
// kept (the C implementations would stop at it).
// Versions: $2b$ (the current one) and $2y$ (crypt_blowfish's name of the correct algorithm) are the same;
// $2a$ is the same for passwords up to 254 bytes, longer ones wrap their length modulo 256 as OpenBSD did
// before 2b (255 bytes: the key is the first byte repeated). $2x$ (crypt_blowfish's sign bug) is rejected.
// Cost from 4 to 31; every step doubles the time (cost 31 is days), hence the progress callback
// (detail/progress.hpp): a step per round of the key schedule, total 2^cost, called every 16 rounds; false
// cancels with operation_cancelled.
// Wrong parameters (the salt size, the cost) and a malformed bcrypt string throw std::invalid_argument.
// bcrypt_verify compares the hash in constant time; it decodes the salt and the hash of the string, so the
// unused low bits of their last characters are not compared. The key and the Blowfish state are wiped.
// Not constant-time against cache-timing (the S-box lookups depend on the password, as in every
// table-driven bcrypt).

#include <array>
#include <string>
#include <string_view>
#include <vector>

#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../detail/hashes/bcrypt.hpp"
#include "../detail/pubkey/random.hpp"

namespace dataforge {

struct bcrypt_parts
{
    bcrypt_version version;
    unsigned cost;
    std::array<unsigned char, 16> salt;
    std::array<unsigned char, 23> hash;
};

inline bcrypt_parts bcrypt_parse(std::string_view s)
{
    auto fail = [] { throw std::invalid_argument("bcrypt: invalid bcrypt string"); };
    if (s.size() != 60 || s[0] != '$' || s[1] != '2' || s[3] != '$' || s[6] != '$') fail();
    bcrypt_parts p{};
    switch (s[2]) {
    case 'a': p.version = bcrypt_version::v2a; break;
    case 'b': p.version = bcrypt_version::v2b; break;
    case 'y': p.version = bcrypt_version::v2y; break;
    default: fail();
    }
    if (s[4] < '0' || s[4] > '9' || s[5] < '0' || s[5] > '9') fail();
    p.cost = static_cast<unsigned>((s[4] - '0') * 10 + (s[5] - '0'));
    if (p.cost < 4 || p.cost > 31) fail();
    if (!bcrypt_detail::b64_decode(s.substr(7, 22), p.salt.data(), 16)) fail();
    if (!bcrypt_detail::b64_decode(s.substr(29, 31), p.hash.data(), 23)) fail();
    return p;
}

template <SpanConvertible PasswordT, SpanConvertible SaltT>
std::string bcrypt_hash(PasswordT&& password, SaltT&& salt16, unsigned cost, bcrypt_version version = bcrypt_version::v2b,
    progress_callback const& progress = {})
{
    const auto salt = cipher_detail::as_byte_span(std::forward<SaltT>(salt16));
    auto h = bcrypt_detail::hash_raw(cipher_detail::as_byte_span(std::forward<PasswordT>(password)), salt, cost, version, progress);
    auto s = bcrypt_detail::format(version, cost, salt.data(), h.data());
    bcrypt_detail::secure_zero(h.data(), h.size());
    return s;
}

// a random salt: rng as in the public-key functions (empty: std::random_device)
template <SpanConvertible PasswordT>
std::string bcrypt_hash(PasswordT&& password, unsigned cost, bcrypt_version version, pubkey_random const& rng,
    progress_callback const& progress = {})
{
    bcrypt_detail::check_cost(cost);
    unsigned char salt[16];
    pubkey_detail::fill_random(rng, salt, sizeof salt);
    return bcrypt_hash(std::forward<PasswordT>(password), cbyte_span_t{ salt, 16 }, cost, version, progress);
}

template <SpanConvertible PasswordT>
bool bcrypt_verify(PasswordT&& password, std::string_view bcrypt_string, progress_callback const& progress = {})
{
    const auto p = bcrypt_parse(bcrypt_string);
    auto h = bcrypt_detail::hash_raw(cipher_detail::as_byte_span(std::forward<PasswordT>(password)),
        cbyte_span_t{ p.salt.data(), 16 }, p.cost, p.version, progress);
    unsigned diff = 0;
    for (size_t i = 0; i < 23; ++i) diff |= static_cast<unsigned>(h[i] ^ p.hash[i]);
    bcrypt_detail::secure_zero(h.data(), h.size());
    return diff == 0;
}

}
