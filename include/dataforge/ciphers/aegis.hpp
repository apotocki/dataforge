/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// AEGIS-128L and AEGIS-256 (draft-irtf-cfrg-aegis-aead; libsodium crypto_aead_aegis128l /
// crypto_aead_aegis256): fast authenticated encryption on the AES round function; their parallel
// modes AEGIS-128X and AEGIS-256X (the degree 2 or 4) and the MACs (AEGISMAC).
//
//   int8 | aegis128l(key, nonce, aad, tag_size) / int8      ciphertext || tag
//   int8 / aegis128l(key, nonce, aad, tag_size) | int8      checks the tag in finish()
//   int8 | aegis256(key, nonce, aad, tag_size) / int8
//   int8 | aegis128x2(key, nonce, aad, tag_size) / int8     also aegis128x4, aegis256x2, aegis256x4
//   int8 | aegis128l_mac(key, nonce, tag_size) | base16l    AEGISMAC: the tag of the input; also
//                                                           aegis256_mac, aegis128x2_mac, ... _x4_mac
//
// AEGIS-128L / 128X: a 16-byte key and nonce; AEGIS-256 / 256X: a 32-byte key and nonce (a random
// nonce is safe). The parallel modes give other ciphertexts than 128L / 256 (the lanes are separated).
// The MACs may reuse a (key, nonce) pair for different messages; the converter starts again after
// each message. The tag is 32 bytes (the default, as libsodium) or 16. A nonce must not encrypt two
// messages under a key; one encrypter encrypts one message. As with GCM, the decrypted output is not
// authenticated until finish() has checked the tag ("authentication failed"). The parameters are
// read when the converter is made.

#include "../detail/quarks.hpp"
#include "modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

template <bool L128, typename ErrorHandlerT = throw_error_handler, size_t D = 1>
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

namespace aegis_detail {

template <bool L128, size_t D, typename KT, typename NT, typename AadT>
auto make_aegis(KT&& key, NT&& nonce, AadT&& aad, size_t tag_size)
{
    return aegis_qrk<L128, throw_error_handler, D>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<NT>(nonce)),
        cipher_detail::as_byte_span(std::forward<AadT>(aad)), tag_size };
}

}

// AEGIS-128X2, AEGIS-128X4: a 16-byte key and nonce
template <SpanConvertible KT, SpanConvertible NT, SpanConvertible AadT = cbyte_span_t>
auto aegis128x2(KT&& key, NT&& nonce, AadT&& aad = {}, size_t tag_size = 32)
{
    return aegis_detail::make_aegis<true, 2>(std::forward<KT>(key), std::forward<NT>(nonce), std::forward<AadT>(aad), tag_size);
}

template <SpanConvertible KT, SpanConvertible NT, SpanConvertible AadT = cbyte_span_t>
auto aegis128x4(KT&& key, NT&& nonce, AadT&& aad = {}, size_t tag_size = 32)
{
    return aegis_detail::make_aegis<true, 4>(std::forward<KT>(key), std::forward<NT>(nonce), std::forward<AadT>(aad), tag_size);
}

// AEGIS-256X2, AEGIS-256X4: a 32-byte key and nonce
template <SpanConvertible KT, SpanConvertible NT, SpanConvertible AadT = cbyte_span_t>
auto aegis256x2(KT&& key, NT&& nonce, AadT&& aad = {}, size_t tag_size = 32)
{
    return aegis_detail::make_aegis<false, 2>(std::forward<KT>(key), std::forward<NT>(nonce), std::forward<AadT>(aad), tag_size);
}

template <SpanConvertible KT, SpanConvertible NT, SpanConvertible AadT = cbyte_span_t>
auto aegis256x4(KT&& key, NT&& nonce, AadT&& aad = {}, size_t tag_size = 32)
{
    return aegis_detail::make_aegis<false, 4>(std::forward<KT>(key), std::forward<NT>(nonce), std::forward<AadT>(aad), tag_size);
}

// AEGISMAC
template <bool L128, size_t D, typename ErrorHandlerT = throw_error_handler>
struct aegis_mac_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    cbyte_span_t key;
    cbyte_span_t nonce;
    size_t tag_size;

    template <typename ... EHArgTs>
    aegis_mac_qrk(cbyte_span_t key_val, cbyte_span_t nonce_val, size_t tag_size_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }, key{ key_val }, nonce{ nonce_val }, tag_size{ tag_size_val }
    {}
};

namespace aegis_detail {

template <bool L128, size_t D, typename KT, typename NT>
auto make_mac(KT&& key, NT&& nonce, size_t tag_size)
{
    return aegis_mac_qrk<L128, D>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<NT>(nonce)), tag_size } / int8;
}

}

template <SpanConvertible KT, SpanConvertible NT>
auto aegis128l_mac(KT&& key, NT&& nonce, size_t tag_size = 32) { return aegis_detail::make_mac<true, 1>(std::forward<KT>(key), std::forward<NT>(nonce), tag_size); }
template <SpanConvertible KT, SpanConvertible NT>
auto aegis128x2_mac(KT&& key, NT&& nonce, size_t tag_size = 32) { return aegis_detail::make_mac<true, 2>(std::forward<KT>(key), std::forward<NT>(nonce), tag_size); }
template <SpanConvertible KT, SpanConvertible NT>
auto aegis128x4_mac(KT&& key, NT&& nonce, size_t tag_size = 32) { return aegis_detail::make_mac<true, 4>(std::forward<KT>(key), std::forward<NT>(nonce), tag_size); }
template <SpanConvertible KT, SpanConvertible NT>
auto aegis256_mac(KT&& key, NT&& nonce, size_t tag_size = 32) { return aegis_detail::make_mac<false, 1>(std::forward<KT>(key), std::forward<NT>(nonce), tag_size); }
template <SpanConvertible KT, SpanConvertible NT>
auto aegis256x2_mac(KT&& key, NT&& nonce, size_t tag_size = 32) { return aegis_detail::make_mac<false, 2>(std::forward<KT>(key), std::forward<NT>(nonce), tag_size); }
template <SpanConvertible KT, SpanConvertible NT>
auto aegis256x4_mac(KT&& key, NT&& nonce, size_t tag_size = 32) { return aegis_detail::make_mac<false, 4>(std::forward<KT>(key), std::forward<NT>(nonce), tag_size); }

}

#include "../detail/ciphers/aegis.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, bool L128, typename ErrorHandlerT, size_t D>
struct cvt_resolver<FromQrkT, aegis_qrk<L128, ErrorHandlerT, D>>
{
    using type = aead_encrypter<shared_algorithm<aead_stream_cipher<aegis_policy<L128, D>>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, bool L128, typename ErrorHandlerT, size_t D>
struct cvt_resolver<aegis_qrk<L128, ErrorHandlerT, D>, DestQrkT>
{
    using type = aead_decrypter<shared_algorithm<aead_stream_cipher<aegis_policy<L128, D>>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, bool L128, size_t D, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, aegis_mac_qrk<L128, D, ErrorHandlerT>>
{
    using type = aegis_mac_converter<L128, D, ErrorHandlerT>;
};

}
