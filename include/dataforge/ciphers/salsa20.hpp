/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Salsa20 stream cipher (eSTREAM), its reduced-round variants Salsa20/12 and Salsa20/8, and
// XSalsa20 (the NaCl / libsodium stream cipher).
//
//   int8 | salsa20(key, nonce, counter, rounds) / int8      encryption (decryption is the same:
//   int8 / salsa20(key, nonce, counter, rounds) | int8      the keystream is xored with the input)
//   int8 | xsalsa20(key, nonce24, counter) / int8
//
//   int8 | xsalsa20_poly1305(key, nonce24) / int8      the NaCl / libsodium secretbox:
//                                                      tag (16 bytes) || ciphertext
//   int8 / xsalsa20_poly1305(key, nonce24) | int8      checks the tag, then decrypts
//
// salsa20: key 32 or 16 bytes, nonce 8 bytes, 64-bit block counter, rounds 20 (default), 12 or 8.
// xsalsa20: key 32 bytes, nonce 24 bytes, 20 rounds. The key and the nonce are read when the
// converter is made.
//
// xsalsa20_poly1305 is crypto_secretbox_easy (crypto_secretbox_xsalsa20poly1305): the output is
// the tag followed by the ciphertext, so the whole message is collected and transformed in
// finish(); decryption outputs nothing unless the tag is right ("authentication failed").
// There is no associated data.
//
// One encrypter encrypts one message: after finish() it reports a nonce reuse.

#include "../detail/quarks.hpp"

#include "modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler>
struct salsa20_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    cbyte_span_t key;
    cbyte_span_t nonce;
    uint_least64_t counter;
    unsigned int rounds;
    bool extended; // XSalsa20

    template <typename ... EHArgTs>
    salsa20_qrk(cbyte_span_t key_val, cbyte_span_t nonce_val, uint_least64_t counter_val, unsigned int rounds_val, bool extended_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ key_val }, nonce{ nonce_val }, counter{ counter_val }, rounds{ rounds_val }, extended{ extended_val }
    {}
};

template <SpanConvertible KT, SpanConvertible NT>
auto salsa20(KT&& key, NT&& nonce, uint_least64_t counter = 0, unsigned int rounds = 20)
{
    return salsa20_qrk<>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<NT>(nonce)), counter, rounds, false };
}

template <SpanConvertible KT, SpanConvertible NT>
auto xsalsa20(KT&& key, NT&& nonce, uint_least64_t counter = 0)
{
    return salsa20_qrk<>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<NT>(nonce)), counter, 20, true };
}

template <typename ErrorHandlerT = throw_error_handler>
struct xsalsa20_poly1305_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    cbyte_span_t key;
    cbyte_span_t nonce;

    template <typename ... EHArgTs>
    xsalsa20_poly1305_qrk(cbyte_span_t key_val, cbyte_span_t nonce_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }, key{ key_val }, nonce{ nonce_val }
    {}
};

template <SpanConvertible KT, SpanConvertible NT>
auto xsalsa20_poly1305(KT&& key, NT&& nonce)
{
    return xsalsa20_poly1305_qrk<>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<NT>(nonce)) };
}

}

#include "../detail/ciphers/salsa20.hpp"
#include "../detail/utility/stream_cipher.hpp"
#include "../detail/ciphers/xsalsa20_poly1305.hpp"
#include "../detail/utility/message_converter.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, salsa20_qrk<ErrorHandlerT>>
{
    using type = stream_cipher_converter<salsa20_keystream, ErrorHandlerT, true>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<salsa20_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = stream_cipher_converter<salsa20_keystream, ErrorHandlerT, false>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, xsalsa20_poly1305_qrk<ErrorHandlerT>>
{
    using type = message_converter<xsalsa20_poly1305_policy, ErrorHandlerT, false>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<xsalsa20_poly1305_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = message_converter<xsalsa20_poly1305_policy, ErrorHandlerT, true>;
};

}
