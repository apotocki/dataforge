/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// AEGIS-128L and AEGIS-256 (draft-irtf-cfrg-aegis-aead; libsodium crypto_aead_aegis128l /
// crypto_aead_aegis256): fast authenticated encryption on the AES round function.
//
//   int8 | aegis128l(key, nonce, aad, tag_size) / int8      ciphertext || tag
//   int8 / aegis128l(key, nonce, aad, tag_size) | int8      checks the tag in finish()
//   int8 | aegis256(key, nonce, aad, tag_size) / int8
//
// AEGIS-128L: a 16-byte key and nonce; AEGIS-256: a 32-byte key and nonce (a random nonce is
// safe). The tag is 32 bytes (the default, as libsodium) or 16. A nonce must not encrypt two
// messages under a key; one encrypter encrypts one message. As with GCM, the decrypted output is not
// authenticated until finish() has checked the tag ("authentication failed"). The parameters are
// read when the converter is made.

#include "../detail/quarks.hpp"
#include "modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

template <bool L128, typename ErrorHandlerT = throw_error_handler>
struct aegis_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    cbyte_span_t key;
    cbyte_span_t nonce;
    cbyte_span_t aad;
    size_t tag_size;

    template <typename ... EHArgTs>
    aegis_qrk(cbyte_span_t key_val, cbyte_span_t nonce_val, cbyte_span_t aad_val, size_t tag_size_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }, key{ key_val }, nonce{ nonce_val }, aad{ aad_val }, tag_size{ tag_size_val }
    {}
};

template <SpanConvertible KT, SpanConvertible NT, SpanConvertible AadT = cbyte_span_t>
auto aegis128l(KT&& key, NT&& nonce, AadT&& aad = {}, size_t tag_size = 32)
{
    return aegis_qrk<true>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<NT>(nonce)),
        cipher_detail::as_byte_span(std::forward<AadT>(aad)), tag_size };
}

template <SpanConvertible KT, SpanConvertible NT, SpanConvertible AadT = cbyte_span_t>
auto aegis256(KT&& key, NT&& nonce, AadT&& aad = {}, size_t tag_size = 32)
{
    return aegis_qrk<false>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<NT>(nonce)),
        cipher_detail::as_byte_span(std::forward<AadT>(aad)), tag_size };
}

}

#include "../detail/ciphers/aegis.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, bool L128, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, aegis_qrk<L128, ErrorHandlerT>>
{
    using type = aead_encrypter<shared_algorithm<aead_stream_cipher<aegis_policy<L128>>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, bool L128, typename ErrorHandlerT>
struct cvt_resolver<aegis_qrk<L128, ErrorHandlerT>, DestQrkT>
{
    using type = aead_decrypter<shared_algorithm<aead_stream_cipher<aegis_policy<L128>>>, ErrorHandlerT>;
};

}
