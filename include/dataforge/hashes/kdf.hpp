/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <array>

// Key derivation with HMAC over any of the hashes (include the header of the hash too):
//
// PBKDF2 (RFC 8018), a key from a password:
//     int8 | pbkdf2(sha256, salt, iterations, size)          the input is the password
//     pbkdf2(sha256, password, salt, iterations, size)       -> std::vector<unsigned char>
//     ... pbkdf2(..., size, progress)                         with a progress callback (detail/progress.hpp): a
//                                                            step per iteration, false cancels (operation_cancelled)
//
// HKDF (RFC 5869), keys from a secret (IKM):
//     int8 | hkdf(sha256, salt, info, size)                  the input is IKM
//     int8 | hkdf_expand(sha256, info, size)                 the input is PRK
//     int8 | hkdf_extract(sha256, salt)                      the input is IKM, the output PRK
//                                                            (that is hmac(sha256, salt))
//     hkdf(sha256, ikm, salt, info, size)                    -> std::vector<unsigned char>
//     hkdf_expand(sha256, prk, info, size), hkdf_extract(sha256, ikm, salt)
//
// The quarks collect the whole input and output the key in finish(). The salt and info are
// referenced, not copied. Wrong parameters throw std::invalid_argument (when the converter is
// made, or by the functions). The key of a cipher is a parameter of its quark, not stream
// data: derive the key first, then make the cipher quark with it.

#include "../detail/quarks.hpp"
#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "hmac.hpp"
#include "../detail/hashes/kdf.hpp"

namespace dataforge {

template <typename HashQrkT>
struct pbkdf2_qrk : cvt_qrk<void>
{
    HashQrkT hash;
    cbyte_span_t salt;
    uint_least64_t iterations;
    size_t size;
    progress_callback progress;

    pbkdf2_qrk(HashQrkT const& h, cbyte_span_t s, uint_least64_t c, size_t sz, progress_callback pg = {})
        : hash{ h }, salt{ s }, iterations{ c }, size{ sz }, progress{ std::move(pg) }
    {}

    void check() const { kdf_detail::pbkdf2_check(hash, iterations, size); }

    // the span parameters, copied by the converter
    std::array<cbyte_span_t*, 1> param_spans() noexcept { return { &salt }; }

    std::vector<unsigned char> derive(cbyte_span_t password) const
    {
        return kdf_detail::pbkdf2(hash, password, salt, iterations, size, progress);
    }
};

template <typename HashQrkT>
struct hkdf_qrk : cvt_qrk<void>
{
    HashQrkT hash;
    cbyte_span_t salt;
    cbyte_span_t info;
    size_t size;
    bool expand_only; // the input is PRK

    hkdf_qrk(HashQrkT const& h, cbyte_span_t s, cbyte_span_t i, size_t sz, bool eo)
        : hash{ h }, salt{ s }, info{ i }, size{ sz }, expand_only{ eo }
    {}

    void check() const { kdf_detail::hkdf_check(hash, size); }

    // the span parameters, copied by the converter
    std::array<cbyte_span_t*, 2> param_spans() noexcept { return { &salt, &info }; }

    std::vector<unsigned char> derive(cbyte_span_t secret) const
    {
        return expand_only
            ? kdf_detail::hkdf_expand(hash, secret, info, size)
            : kdf_detail::hkdf(hash, secret, salt, info, size);
    }
};

// ---- quarks

template <typename HashT, SpanConvertible SaltT>
auto pbkdf2(HashT const& hash, SaltT&& salt, uint_least64_t iterations, size_t size, progress_callback progress = {})
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return pbkdf2_qrk<hash_qrk_t>{ as_start(hash), cipher_detail::as_byte_span(std::forward<SaltT>(salt)), iterations, size, std::move(progress) } / int8;
}

template <typename HashT, SpanConvertible SaltT, SpanConvertible InfoT>
auto hkdf(HashT const& hash, SaltT&& salt, InfoT&& info, size_t size)
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return hkdf_qrk<hash_qrk_t>{ as_start(hash), cipher_detail::as_byte_span(std::forward<SaltT>(salt)),
        cipher_detail::as_byte_span(std::forward<InfoT>(info)), size, false } / int8;
}

template <typename HashT, SpanConvertible InfoT>
auto hkdf_expand(HashT const& hash, InfoT&& info, size_t size)
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return hkdf_qrk<hash_qrk_t>{ as_start(hash), cbyte_span_t{}, cipher_detail::as_byte_span(std::forward<InfoT>(info)), size, true } / int8;
}

template <typename HashT, SpanConvertible SaltT>
auto hkdf_extract(HashT const& hash, SaltT&& salt)
{
    return hmac(hash, std::forward<SaltT>(salt));
}

// ---- functions

template <typename HashT, SpanConvertible PasswordT, SpanConvertible SaltT>
std::vector<unsigned char> pbkdf2(HashT const& hash, PasswordT&& password, SaltT&& salt, uint_least64_t iterations, size_t size,
    progress_callback const& progress = {})
{
    return kdf_detail::pbkdf2(as_start(hash), cipher_detail::as_byte_span(std::forward<PasswordT>(password)),
        cipher_detail::as_byte_span(std::forward<SaltT>(salt)), iterations, size, progress);
}

template <typename HashT, SpanConvertible IkmT, SpanConvertible SaltT, SpanConvertible InfoT>
std::vector<unsigned char> hkdf(HashT const& hash, IkmT&& ikm, SaltT&& salt, InfoT&& info, size_t size)
{
    return kdf_detail::hkdf(as_start(hash), cipher_detail::as_byte_span(std::forward<IkmT>(ikm)),
        cipher_detail::as_byte_span(std::forward<SaltT>(salt)), cipher_detail::as_byte_span(std::forward<InfoT>(info)), size);
}

template <typename HashT, SpanConvertible PrkT, SpanConvertible InfoT>
std::vector<unsigned char> hkdf_expand(HashT const& hash, PrkT&& prk, InfoT&& info, size_t size)
{
    return kdf_detail::hkdf_expand(as_start(hash), cipher_detail::as_byte_span(std::forward<PrkT>(prk)),
        cipher_detail::as_byte_span(std::forward<InfoT>(info)), size);
}

template <typename HashT, SpanConvertible IkmT, SpanConvertible SaltT>
std::vector<unsigned char> hkdf_extract(HashT const& hash, IkmT&& ikm, SaltT&& salt)
{
    return kdf_detail::hkdf_extract(as_start(hash), cipher_detail::as_byte_span(std::forward<IkmT>(ikm)),
        cipher_detail::as_byte_span(std::forward<SaltT>(salt)));
}

// KDF2 and KDF3 of ANSI X9.44 (KDF2 = the KDF of ANSI X9.63, ISO 18033-2, SEC 1): `size` bytes of Hash(Z ||
// counter || info) or Hash(counter || Z || info), the counter a 32-bit big-endian number from 1
template <typename HashT, SpanConvertible ZT, SpanConvertible InfoT = cbyte_span_t>
std::vector<unsigned char> kdf2(HashT const& hash, ZT&& z, size_t size, InfoT&& info = {})
{
    return kdf_detail::x9_kdf(as_start(hash), cipher_detail::as_byte_span(std::forward<ZT>(z)),
        cipher_detail::as_byte_span(std::forward<InfoT>(info)), size, false);
}

template <typename HashT, SpanConvertible ZT, SpanConvertible InfoT = cbyte_span_t>
std::vector<unsigned char> kdf3(HashT const& hash, ZT&& z, size_t size, InfoT&& info = {})
{
    return kdf_detail::x9_kdf(as_start(hash), cipher_detail::as_byte_span(std::forward<ZT>(z)),
        cipher_detail::as_byte_span(std::forward<InfoT>(info)), size, true);
}

template <IntegralBasedQuark<8> FromQuarkT, typename HashQrkT>
struct cvt_resolver<FromQuarkT, pbkdf2_qrk<HashQrkT>>
{
    using type = buffered_puller<kdf_detail::kdf_converter<pbkdf2_qrk<HashQrkT>>>;
};

template <IntegralBasedQuark<8> FromQuarkT, typename HashQrkT>
struct cvt_resolver<FromQuarkT, hkdf_qrk<HashQrkT>>
{
    using type = buffered_puller<kdf_detail::kdf_converter<hkdf_qrk<HashQrkT>>>;
};

}
