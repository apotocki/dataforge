/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Serpent block cipher: 128-bit block, a key of 0 to 32 bytes (16, 24 and 32 are the usual sizes; a
// shorter key is padded with the byte 0x01 and zeros). The byte order is the NESSIE one (as in Botan,
// Crypto++, libgcrypt, Linux), not the one of the original AES submission tables.
//
//   int8 | serpent(key, cbc(iv, padding_type::pkcs)) / int8
//   int8 | serpent(key, gcm(iv, aad)) / int8                   Serpent-GCM

#include "../detail/quarks.hpp"

#include "modes.hpp"

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler, CipherMode ModeT = block_cipher_mode>
struct serpent_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode, gcm_mode, xts_mode, ccm_mode, kw_mode, kwp_mode, ocb_mode, eax_mode, siv_mode>, "serpent: unsupported mode (supported: block modes, GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV)");

    cbyte_span_t key;
    ModeT mode;

    template <typename ... EHArgTs>
    serpent_qrk(cbyte_span_t key_val, ModeT mode_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ key_val }
        , mode{ mode_val }
    {}
};

template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto serpent(KT&& key, ModeT mode = ecb())
{
    return serpent_qrk<throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), mode };
}

}

#include "../detail/ciphers/serpent.hpp"
#include "../detail/utility/basic_block_cipher.hpp"
#include "../detail/utility/gcm_policy.hpp"
#include "../detail/utility/xts.hpp"
#include "../detail/utility/message_aead.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, serpent_qrk<ErrorHandlerT>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<serpent_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<serpent_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<serpent_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, serpent_qrk<ErrorHandlerT, gcm_mode>>
{
    using type = aead_encrypter<shared_algorithm<gcm_block_cipher<serpent_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<serpent_qrk<ErrorHandlerT, gcm_mode>, DestQrkT>
{
    using type = aead_decrypter<shared_algorithm<gcm_block_cipher<serpent_cipher_type_factory>>, ErrorHandlerT>;
};

// XTS (IEEE 1619): serpent(key1, xts(key2, sector, sector_size))
template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, serpent_qrk<ErrorHandlerT, xts_mode>>
{
    using type = xts_encrypter<serpent_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<serpent_qrk<ErrorHandlerT, xts_mode>, DestQrkT>
{
    using type = xts_decrypter<serpent_cipher_type_factory, ErrorHandlerT>;
};

// CCM (NIST SP 800-38C), KW (RFC 3394) and KWP (RFC 5649): whole-message modes, 128-bit block
template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, serpent_qrk<ErrorHandlerT, ccm_mode>>
{
    using type = ccm_encrypter<serpent_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<serpent_qrk<ErrorHandlerT, ccm_mode>, DestQrkT>
{
    using type = ccm_decrypter<serpent_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, serpent_qrk<ErrorHandlerT, kw_mode>>
{
    using type = kw_encrypter<serpent_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<serpent_qrk<ErrorHandlerT, kw_mode>, DestQrkT>
{
    using type = kw_decrypter<serpent_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, serpent_qrk<ErrorHandlerT, kwp_mode>>
{
    using type = kwp_encrypter<serpent_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<serpent_qrk<ErrorHandlerT, kwp_mode>, DestQrkT>
{
    using type = kwp_decrypter<serpent_cipher_type_factory, ErrorHandlerT>;
};

// OCB (RFC 7253), EAX, SIV (RFC 5297): whole-message AEAD modes, 128-bit block
template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, serpent_qrk<ErrorHandlerT, ocb_mode>>
{
    using type = ocb_encrypter<serpent_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<serpent_qrk<ErrorHandlerT, ocb_mode>, DestQrkT>
{
    using type = ocb_decrypter<serpent_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, serpent_qrk<ErrorHandlerT, eax_mode>>
{
    using type = eax_encrypter<serpent_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<serpent_qrk<ErrorHandlerT, eax_mode>, DestQrkT>
{
    using type = eax_decrypter<serpent_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, serpent_qrk<ErrorHandlerT, siv_mode>>
{
    using type = siv_encrypter<serpent_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<serpent_qrk<ErrorHandlerT, siv_mode>, DestQrkT>
{
    using type = siv_decrypter<serpent_cipher_type_factory, ErrorHandlerT>;
};

}
