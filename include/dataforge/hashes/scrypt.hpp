/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// scrypt (RFC 7914), a memory-hard key derivation from a password:
//
//     int8 | scrypt(salt, N, r, p, size)                 the input is the password
//     scrypt(password, salt, N, r, p, size)              -> std::vector<unsigned char>
//     ... scrypt(..., size, progress)                     with a progress callback (detail/progress.hpp): a step
//                                                        per BlockMix (total 2 N p), false cancels (operation_cancelled)
//
// N (the CPU/memory cost) is a power of 2 greater than 1, r the block size, p the
// parallelization; the memory is 128 * r * N bytes (16 MiB for N = 2^14, r = 8), allocated for
// the derivation (std::bad_alloc if it is not available). The p lanes are computed one after
// another. Like the other KDF quarks it collects the whole input and outputs the key in finish();
// the salt is copied when the converter is made. Wrong parameters throw std::invalid_argument.

#include "../detail/quarks.hpp"
#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "sha2.hpp"
#include "kdf.hpp"
#include "../detail/hashes/scrypt.hpp"

namespace dataforge {

namespace scrypt_detail {

inline std::vector<unsigned char> scrypt(cbyte_span_t password, cbyte_span_t salt, uint_least64_t n, uint_least32_t r, uint_least32_t p, size_t size,
    progress_callback const& progress = {})
{
    check(n, r, p, size);
    auto b = kdf_detail::pbkdf2(as_start(sha256), password, salt, 1, static_cast<size_t>(p) * 128 * r);
    try {
        mix(b, n, r, p, progress);
    } catch (...) {
        kdf_detail::secure_zero(b.data(), b.size());
        throw;
    }
    auto result = kdf_detail::pbkdf2(as_start(sha256), password, b, 1, size);
    kdf_detail::secure_zero(b.data(), b.size());
    return result;
}

}

struct scrypt_qrk : cvt_qrk<void>
{
    cbyte_span_t salt;
    uint_least64_t n;
    uint_least32_t r, p;
    size_t size;
    progress_callback progress;

    scrypt_qrk(cbyte_span_t s, uint_least64_t n_val, uint_least32_t r_val, uint_least32_t p_val, size_t sz, progress_callback pg = {})
        : salt{ s }, n{ n_val }, r{ r_val }, p{ p_val }, size{ sz }, progress{ std::move(pg) }
    {}

    void check() const { scrypt_detail::check(n, r, p, size); }

    // the span parameters, copied by the converter
    std::array<cbyte_span_t*, 1> param_spans() noexcept { return { &salt }; }

    std::vector<unsigned char> derive(cbyte_span_t password) const
    {
        return scrypt_detail::scrypt(password, salt, n, r, p, size, progress);
    }
};

template <SpanConvertible SaltT>
auto scrypt(SaltT&& salt, uint_least64_t n, uint_least32_t r, uint_least32_t p, size_t size, progress_callback progress = {})
{
    return scrypt_qrk{ cipher_detail::as_byte_span(std::forward<SaltT>(salt)), n, r, p, size, std::move(progress) } / int8;
}

template <SpanConvertible PasswordT, SpanConvertible SaltT>
std::vector<unsigned char> scrypt(PasswordT&& password, SaltT&& salt, uint_least64_t n, uint_least32_t r, uint_least32_t p, size_t size,
    progress_callback const& progress = {})
{
    return scrypt_detail::scrypt(cipher_detail::as_byte_span(std::forward<PasswordT>(password)),
        cipher_detail::as_byte_span(std::forward<SaltT>(salt)), n, r, p, size, progress);
}

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, scrypt_qrk>
{
    using type = buffered_puller<kdf_detail::kdf_converter<scrypt_qrk>>;
};

}
