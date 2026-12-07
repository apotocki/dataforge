/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Ascon-AEAD128 (NIST SP 800-232): lightweight authenticated encryption.
//
//   int8 | ascon_aead128(key, nonce, aad) / int8      ciphertext || 16-byte tag
//   int8 / ascon_aead128(key, nonce, aad) | int8      checks the tag in finish()
//
// key 16 bytes, nonce 16 bytes (unique for each message under a key), aad optional. As with GCM,
// the decrypted output is not authenticated until finish() has checked the tag ("authentication
// failed"). One encrypter encrypts one message. The parameters are read when the converter is
// made. Ascon-Hash256 and the XOFs are in hashes/ascon.hpp.

#include "../detail/quarks.hpp"
#include "modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler>
struct ascon_aead128_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    cbyte_span_t key;
    cbyte_span_t nonce;
    cbyte_span_t aad;

    template <typename ... EHArgTs>
    ascon_aead128_qrk(cbyte_span_t key_val, cbyte_span_t nonce_val, cbyte_span_t aad_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }, key{ key_val }, nonce{ nonce_val }, aad{ aad_val }
    {}
};

template <SpanConvertible KT, SpanConvertible NT, SpanConvertible AadT = cbyte_span_t>
auto ascon_aead128(KT&& key, NT&& nonce, AadT&& aad = {})
{
    return ascon_aead128_qrk<>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<NT>(nonce)),
        cipher_detail::as_byte_span(std::forward<AadT>(aad)) };
}

}

#include "../detail/ciphers/ascon.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, ascon_aead128_qrk<ErrorHandlerT>>
{
    using type = aead_encrypter<shared_algorithm<ascon_aead128_cipher<>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<ascon_aead128_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = aead_decrypter<shared_algorithm<ascon_aead128_cipher<>>, ErrorHandlerT>;
};

}
