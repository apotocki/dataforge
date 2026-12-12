/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Kalyna block cipher (DSTU 7624:2014, Ukraine): a 128, 256 or 512-bit block (the first argument,
// in bits) and a key of the block size or twice it (128-bit block: 16 or 32 bytes; 256-bit block:
// 32 or 64 bytes; 512-bit block: 64 bytes).
//
//   int8 | kalyna(128, key, cbc(iv, padding_type::pkcs)) / int8
//   int8 | kalyna(256, key64, ctr(iv32)) / int8
//   int8 | kalyna(128, key, gcm(iv, aad)) / int8          the 128-bit modes need kalyna(128, ...)

#include "../detail/quarks.hpp"

#include "modes.hpp"

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler, CipherMode ModeT = block_cipher_mode>
struct kalyna_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode, gcm_mode, xts_mode, ccm_mode, kw_mode, kwp_mode, ocb_mode, eax_mode, siv_mode>, "kalyna: unsupported mode (supported: block modes; GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV with a 128-bit block)");

    cbyte_span_t key;
    int blocksize_in_bits;
    ModeT mode;

    template <SpanOfIntegrals<8> KT, typename ... EHArgTs>
    kalyna_qrk(int bit_sz_val, KT key_val, ModeT mode_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ reinterpret_cast<const unsigned char*>(key_val.data()), key_val.size() }
        , blocksize_in_bits{ bit_sz_val }
        , mode{ mode_val }
    {}

    template <SpanOfIntegrals<8> KT, SpanOfIntegrals<8> IVT, typename ... EHArgTs>
    requires std::is_same_v<ModeT, block_cipher_mode>
    kalyna_qrk(int bit_sz_val, KT key_val, cipher_mode_type cmt_val, IVT iv_val, padding_type pt_val, EHArgTs&& ... ehargs)
        : kalyna_qrk{ bit_sz_val, key_val, block_cipher_mode{ cmt_val, cipher_detail::as_byte_span(iv_val), pt_val }, std::forward<EHArgTs>(ehargs) ... }
    {}
};

// kalyna(128, key, cbc(iv, padding_type::pkcs)), kalyna(128, key, gcm(iv, aad))
template <SpanConvertible KeyT, CipherMode ModeT>
auto kalyna(int bit_sz, KeyT&& key, ModeT mode)
{
    return kalyna_qrk<throw_error_handler, ModeT>{ bit_sz, std::span{ key }, mode };
}

template <SpanConvertible KeyT, SpanConvertible IVT = cbyte_span_t>
auto kalyna(
    int bit_sz,
    KeyT&& key,
    cipher_mode_type cmt = cipher_mode_type::ECB,
    IVT&& iv = {},
    padding_type pt = padding_type::zero)
{
    return kalyna_qrk<>{ bit_sz, std::span{ key }, cmt, std::span{ iv }, pt };
}

}

#include "../detail/ciphers/kalyna.hpp"
#include "../detail/utility/basic_block_cipher.hpp"
#include "../detail/utility/gcm_policy.hpp"
#include "../detail/utility/xts.hpp"
#include "../detail/utility/message_aead.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<kalyna_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kalyna_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<kalyna_cipher_type_factory>>, ErrorHandlerT>;
};

// GCM: only kalyna(128, ...), the block size is checked when the cipher is created
template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, gcm_mode>>
{
    using type = aead_encrypter<shared_algorithm<gcm_block_cipher<kalyna_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kalyna_qrk<ErrorHandlerT, gcm_mode>, DestQrkT>
{
    using type = aead_decrypter<shared_algorithm<gcm_block_cipher<kalyna_cipher_type_factory>>, ErrorHandlerT>;
};

// XTS (IEEE 1619): kalyna(128, key1, xts(key2, sector, sector_size))
template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, xts_mode>>
{
    using type = xts_encrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kalyna_qrk<ErrorHandlerT, xts_mode>, DestQrkT>
{
    using type = xts_decrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

// CCM (NIST SP 800-38C), KW (RFC 3394) and KWP (RFC 5649): whole-message modes, 128-bit block
template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, ccm_mode>>
{
    using type = ccm_encrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kalyna_qrk<ErrorHandlerT, ccm_mode>, DestQrkT>
{
    using type = ccm_decrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, kw_mode>>
{
    using type = kw_encrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kalyna_qrk<ErrorHandlerT, kw_mode>, DestQrkT>
{
    using type = kw_decrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, kwp_mode>>
{
    using type = kwp_encrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kalyna_qrk<ErrorHandlerT, kwp_mode>, DestQrkT>
{
    using type = kwp_decrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

// OCB (RFC 7253), EAX, SIV (RFC 5297), whole-message AEAD modes, 128-bit block
template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, ocb_mode>>
{
    using type = ocb_encrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kalyna_qrk<ErrorHandlerT, ocb_mode>, DestQrkT>
{
    using type = ocb_decrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, eax_mode>>
{
    using type = eax_encrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kalyna_qrk<ErrorHandlerT, eax_mode>, DestQrkT>
{
    using type = eax_decrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, siv_mode>>
{
    using type = siv_encrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kalyna_qrk<ErrorHandlerT, siv_mode>, DestQrkT>
{
    using type = siv_decrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

}
