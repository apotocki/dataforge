/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Argon2 (RFC 9106, version 1.3; and the older version 1.0): memory-hard password hashing and key derivation.
//
//     int8 | argon2id(salt, passes, memory_kib, lanes, size)                  the input is the password
//     int8 | argon2id(salt, passes, memory_kib, lanes, size, secret, ad)      with the secret K and the
//                                                                             associated data X
//     argon2id(password, salt, passes, memory_kib, lanes, size [, secret, ad])
//                                                                             -> std::vector<unsigned char>
//     argon2d(...), argon2i(...)                                              the other two types
//     argon2id(password, salt, passes, memory_kib, lanes, size, {}, {}, progress)
//                                                                             with a progress callback
//                                                                             (detail/progress.hpp): a step
//                                                                             per memory block, total passes *
//                                                                             blocks; false cancels
//                                                                             (operation_cancelled)
//     argon2id(argon2_version::v10, ...)                                      version 1.0 (0x10) of the
//                                                                             reference implementation
//
// passes is t (at least 1), memory_kib is m (KiB, at least 8 per lane), lanes is the
// parallelism p (1 to 2^24 - 1), size the tag length T (at least 4 bytes); the salt is at least
// 8 bytes. RFC 9106 recommends argon2id with t = 1, m = 2 GiB, p = 4, or t = 3, m = 64 MiB, p = 4
// when the memory is short. The memory (m rounded down to a multiple of 4 p KiB) is allocated for
// the derivation (std::bad_alloc if it is not available). The lanes are computed one after
// another on the calling thread: the result is that of p lanes, the time that of one thread.
//
// The result is the raw tag, not the encoded "$argon2id$v=19$..." string. Like the other KDF
// quarks it collects the whole input and outputs the tag in finish(); the salt, secret and
// associated data are copied when the converter is made. Wrong parameters throw
// std::invalid_argument.

#include "../detail/quarks.hpp"
#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../detail/hashes/argon2.hpp"
#include "../detail/hashes/kdf.hpp" // kdf_converter

namespace dataforge {

struct argon2_qrk : cvt_qrk<void>
{
    argon2_detail::params params;
    cbyte_span_t salt;
    cbyte_span_t secret;
    cbyte_span_t ad;
    progress_callback progress;

    argon2_qrk(argon2_detail::params const& pr, cbyte_span_t s, cbyte_span_t k, cbyte_span_t x, progress_callback pg = {})
        : params{ pr }, salt{ s }, secret{ k }, ad{ x }, progress{ std::move(pg) }
    {}

    void check() const { argon2_detail::check(params, salt.size(), secret.size(), ad.size()); }

    // the span parameters, copied by the converter
    std::array<cbyte_span_t*, 3> param_spans() noexcept { return { &salt, &secret, &ad }; }

    std::vector<unsigned char> derive(cbyte_span_t password) const
    {
        return argon2_detail::argon2(params, password, salt, secret, ad, progress);
    }
};

namespace argon2_detail {

template <typename SaltT, typename SecretT, typename AdT>
argon2_qrk make_qrk(argon2_type type, argon2_version v, SaltT&& salt, uint_least32_t passes, uint_least32_t memory_kib, uint_least32_t lanes, size_t size, SecretT&& secret, AdT&& ad,
    progress_callback progress)
{
    return argon2_qrk{ params{ type, passes, memory_kib, lanes, size, v },
        cipher_detail::as_byte_span(std::forward<SaltT>(salt)),
        cipher_detail::as_byte_span(std::forward<SecretT>(secret)),
        cipher_detail::as_byte_span(std::forward<AdT>(ad)), std::move(progress) };
}

template <typename PasswordT, typename SaltT, typename SecretT, typename AdT>
std::vector<unsigned char> derive(argon2_type type, argon2_version v, PasswordT&& password, SaltT&& salt, uint_least32_t passes, uint_least32_t memory_kib, uint_least32_t lanes, size_t size, SecretT&& secret, AdT&& ad,
    progress_callback const& progress)
{
    return argon2(params{ type, passes, memory_kib, lanes, size, v },
        cipher_detail::as_byte_span(std::forward<PasswordT>(password)),
        cipher_detail::as_byte_span(std::forward<SaltT>(salt)),
        cipher_detail::as_byte_span(std::forward<SecretT>(secret)),
        cipher_detail::as_byte_span(std::forward<AdT>(ad)), progress);
}

}

// ---- quarks and functions; the quark takes the salt first, the function the password, then the salt

// argon2id(salt, ...) and argon2id(password, salt, ...) are version 1.3; argon2id(version, salt, ...) and
// argon2id(version, password, salt, ...) take the version
#define DATAFORGE_ARGON2_FUNCTIONS(name, type)                                                                          \
template <SpanConvertible SaltT, SpanConvertible SecretT = cbyte_span_t, SpanConvertible AdT = cbyte_span_t>          \
auto name(argon2_version v, SaltT&& salt, uint_least32_t passes, uint_least32_t memory_kib, uint_least32_t lanes,      \
    size_t size, SecretT&& secret = {}, AdT&& ad = {}, progress_callback progress = {})                                \
{                                                                                                                      \
    return argon2_detail::make_qrk(type, v, std::forward<SaltT>(salt), passes, memory_kib, lanes, size,                \
        std::forward<SecretT>(secret), std::forward<AdT>(ad), std::move(progress)) / int8;                             \
}                                                                                                                      \
template <SpanConvertible SaltT, SpanConvertible SecretT = cbyte_span_t, SpanConvertible AdT = cbyte_span_t>          \
auto name(SaltT&& salt, uint_least32_t passes, uint_least32_t memory_kib, uint_least32_t lanes, size_t size,           \
    SecretT&& secret = {}, AdT&& ad = {}, progress_callback progress = {})                                             \
{                                                                                                                      \
    return name(argon2_version::v13, std::forward<SaltT>(salt), passes, memory_kib, lanes, size,                       \
        std::forward<SecretT>(secret), std::forward<AdT>(ad), std::move(progress));                                    \
}                                                                                                                      \
template <SpanConvertible PasswordT, SpanConvertible SaltT, SpanConvertible SecretT = cbyte_span_t,                    \
    SpanConvertible AdT = cbyte_span_t>                                                                                \
std::vector<unsigned char> name(argon2_version v, PasswordT&& password, SaltT&& salt, uint_least32_t passes,           \
    uint_least32_t memory_kib, uint_least32_t lanes, size_t size, SecretT&& secret = {}, AdT&& ad = {},                \
    progress_callback const& progress = {})                                                                            \
{                                                                                                                      \
    return argon2_detail::derive(type, v, std::forward<PasswordT>(password), std::forward<SaltT>(salt), passes,        \
        memory_kib, lanes, size, std::forward<SecretT>(secret), std::forward<AdT>(ad), progress);                      \
}                                                                                                                      \
template <SpanConvertible PasswordT, SpanConvertible SaltT, SpanConvertible SecretT = cbyte_span_t,                    \
    SpanConvertible AdT = cbyte_span_t>                                                                                \
std::vector<unsigned char> name(PasswordT&& password, SaltT&& salt, uint_least32_t passes, uint_least32_t memory_kib,  \
    uint_least32_t lanes, size_t size, SecretT&& secret = {}, AdT&& ad = {}, progress_callback const& progress = {})   \
{                                                                                                                      \
    return name(argon2_version::v13, std::forward<PasswordT>(password), std::forward<SaltT>(salt), passes,             \
        memory_kib, lanes, size, std::forward<SecretT>(secret), std::forward<AdT>(ad), progress);                      \
}

DATAFORGE_ARGON2_FUNCTIONS(argon2d, argon2_type::d)
DATAFORGE_ARGON2_FUNCTIONS(argon2i, argon2_type::i)
DATAFORGE_ARGON2_FUNCTIONS(argon2id, argon2_type::id)

#undef DATAFORGE_ARGON2_FUNCTIONS

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, argon2_qrk>
{
    using type = buffered_puller<kdf_detail::kdf_converter<argon2_qrk>>;
};

}
