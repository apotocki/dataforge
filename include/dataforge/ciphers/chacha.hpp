/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// ChaCha20 stream cipher and the ChaCha20-Poly1305 AEAD (RFC 8439), XChaCha20 and
// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03).
//
//   int8 | chacha20(key, nonce, counter) / int8             encryption (decryption is the same:
//   int8 / chacha20(key, nonce, counter) | int8             the keystream is xored with the input)
//   int8 | xchacha20(key, nonce24) / int8
//
//   int8 | chacha20_poly1305(key, nonce, aad) / int8        ciphertext || 16-byte tag
//   int8 / chacha20_poly1305(key, nonce, aad) | int8        checks the tag in finish()
//   int8 | xchacha20_poly1305(key, nonce24, aad) / int8
//
// key: 32 bytes. nonce: 12 bytes (RFC 8439, 32-bit block counter) or 8 bytes (the original
// ChaCha20, 64-bit block counter); 24 bytes for the X variants. The quarks keep references
// to the key, nonce and AAD: they must outlive the quark and its converters.
//
// One encrypter encrypts one message: after finish() it reports a nonce reuse. The decrypted
// output of chacha20_poly1305 is not authenticated until finish() has checked the tag (as GCM).

#include "../detail/quarks.hpp"

#include "modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler>
struct chacha20_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    cbyte_span_t key;
    cbyte_span_t nonce;
    uint_least64_t counter;
    bool extended; // XChaCha20

    template <typename ... EHArgTs>
    chacha20_qrk(cbyte_span_t key_val, cbyte_span_t nonce_val, uint_least64_t counter_val, bool extended_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ key_val }, nonce{ nonce_val }, counter{ counter_val }, extended{ extended_val }
    {}
};

template <typename ErrorHandlerT = throw_error_handler>
struct chacha20_poly1305_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    cbyte_span_t key;
    cbyte_span_t nonce;
    cbyte_span_t aad;
    bool extended; // XChaCha20-Poly1305

    template <typename ... EHArgTs>
    chacha20_poly1305_qrk(cbyte_span_t key_val, cbyte_span_t nonce_val, cbyte_span_t aad_val, bool extended_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ key_val }, nonce{ nonce_val }, aad{ aad_val }, extended{ extended_val }
    {}
};

template <SpanConvertible KT, SpanConvertible NT>
auto chacha20(KT&& key, NT&& nonce, uint_least64_t counter = 0)
{
    return chacha20_qrk<>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<NT>(nonce)), counter, false };
}

template <SpanConvertible KT, SpanConvertible NT>
auto xchacha20(KT&& key, NT&& nonce, uint_least64_t counter = 0)
{
    return chacha20_qrk<>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<NT>(nonce)), counter, true };
}

template <SpanConvertible KT, SpanConvertible NT, SpanConvertible AadT = cbyte_span_t>
auto chacha20_poly1305(KT&& key, NT&& nonce, AadT&& aad = {})
{
    return chacha20_poly1305_qrk<>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<NT>(nonce)),
        cipher_detail::as_byte_span(std::forward<AadT>(aad)), false };
}

template <SpanConvertible KT, SpanConvertible NT, SpanConvertible AadT = cbyte_span_t>
auto xchacha20_poly1305(KT&& key, NT&& nonce, AadT&& aad = {})
{
    return chacha20_poly1305_qrk<>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<NT>(nonce)),
        cipher_detail::as_byte_span(std::forward<AadT>(aad)), true };
}

}

#include "../detail/ciphers/chacha.hpp"
#include "../detail/ciphers/chacha20_poly1305.hpp"
#include "../detail/utility/stream_cipher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, chacha20_qrk<ErrorHandlerT>>
{
    using type = stream_cipher_converter<chacha20_keystream, ErrorHandlerT, true>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<chacha20_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = stream_cipher_converter<chacha20_keystream, ErrorHandlerT, false>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, chacha20_poly1305_qrk<ErrorHandlerT>>
{
    using type = aead_encrypter<shared_algorithm<chacha20_poly1305_cipher<>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<chacha20_poly1305_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = aead_decrypter<shared_algorithm<chacha20_poly1305_cipher<>>, ErrorHandlerT>;
};

}
