/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include "../detail/quarks.hpp"

#include "modes.hpp"

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler, CipherMode ModeT = block_cipher_mode>
struct kuznyechik_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode, gcm_mode, mgm_mode, xts_mode, ctr_acpkm_mode, ccm_mode, kw_mode, kwp_mode, ocb_mode, eax_mode, siv_mode>, "kuznyechik: unsupported mode (supported: block modes, MGM, GCM, XTS, CTR-ACPKM, CCM, KW, KWP, OCB, EAX, SIV)");

    cbyte_span_t key;
    ModeT mode;

    template <SpanOfIntegrals<8> KT, typename ... EHArgTs>
    kuznyechik_qrk(KT key_val, ModeT mode_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ reinterpret_cast<const unsigned char*>(key_val.data()), key_val.size() }
        , mode{ mode_val }
    {}

    template <SpanOfIntegrals<8> KT, SpanOfIntegrals<8> IVT = cbyte_span_t, typename ... EHArgTs>
    requires std::is_same_v<ModeT, block_cipher_mode>
    kuznyechik_qrk(
        KT key_val,
        cipher_mode_type cmt_val = cipher_mode_type::ECB,
        IVT iv_val = {},
        padding_type pt_val = padding_type::zero,
        EHArgTs&& ... ehargs)
            : kuznyechik_qrk{ key_val, block_cipher_mode{ cmt_val, cipher_detail::as_byte_span(iv_val), pt_val }, std::forward<EHArgTs>(ehargs) ... }
    {}
};

template <SpanConvertible KT, CipherMode ModeT>
auto kuznyechik(KT&& key, ModeT mode)
{
    return kuznyechik_qrk<throw_error_handler, ModeT>{ std::span{ key }, mode };
}

template <SpanConvertible KT, SpanConvertible IVT = cbyte_span_t>
auto kuznyechik(
    KT&& key,
    cipher_mode_type cmt = cipher_mode_type::ECB,
    IVT&& iv = {},
    padding_type pt = padding_type::zero)
{
    return kuznyechik_qrk<>{ std::span{ key }, cmt, std::span{ iv }, pt };
}

}

#include "../detail/ciphers/kuznyechik.hpp"
#include "../detail/utility/basic_block_cipher.hpp"
#include "../detail/utility/gcm_policy.hpp"
#include "../detail/utility/xts.hpp"
#include "../detail/utility/message_aead.hpp"
#include "../detail/utility/mgm_policy.hpp"
#include "../detail/utility/ctr_acpkm.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kuznyechik_qrk<ErrorHandlerT>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<kuznyechik_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kuznyechik_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<kuznyechik_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kuznyechik_qrk<ErrorHandlerT, gcm_mode>>
{
    using type = aead_encrypter<shared_algorithm<gcm_block_cipher<kuznyechik_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kuznyechik_qrk<ErrorHandlerT, gcm_mode>, DestQrkT>
{
    using type = aead_decrypter<shared_algorithm<gcm_block_cipher<kuznyechik_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kuznyechik_qrk<ErrorHandlerT, mgm_mode>>
{
    using type = aead_encrypter<shared_algorithm<mgm_block_cipher<kuznyechik_cipher_type_factory, 16>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kuznyechik_qrk<ErrorHandlerT, mgm_mode>, DestQrkT>
{
    using type = aead_decrypter<shared_algorithm<mgm_block_cipher<kuznyechik_cipher_type_factory, 16>>, ErrorHandlerT>;
};

// XTS (IEEE 1619): kuznyechik(key1, xts(key2, sector, sector_size))
template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kuznyechik_qrk<ErrorHandlerT, xts_mode>>
{
    using type = xts_encrypter<kuznyechik_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kuznyechik_qrk<ErrorHandlerT, xts_mode>, DestQrkT>
{
    using type = xts_decrypter<kuznyechik_cipher_type_factory, ErrorHandlerT>;
};

// CTR-ACPKM (R 1323565.1.017-2018): kuznyechik(key, ctr_acpkm(iv8, section_size)), the same both ways
template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kuznyechik_qrk<ErrorHandlerT, ctr_acpkm_mode>>
{
    using type = ctr_acpkm_converter<kuznyechik_cipher_type_factory, ErrorHandlerT, false>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kuznyechik_qrk<ErrorHandlerT, ctr_acpkm_mode>, DestQrkT>
{
    using type = ctr_acpkm_converter<kuznyechik_cipher_type_factory, ErrorHandlerT, true>;
};

// CCM (NIST SP 800-38C), KW (RFC 3394) and KWP (RFC 5649): whole-message modes, 128-bit block
template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kuznyechik_qrk<ErrorHandlerT, ccm_mode>>
{
    using type = ccm_encrypter<kuznyechik_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kuznyechik_qrk<ErrorHandlerT, ccm_mode>, DestQrkT>
{
    using type = ccm_decrypter<kuznyechik_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kuznyechik_qrk<ErrorHandlerT, kw_mode>>
{
    using type = kw_encrypter<kuznyechik_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kuznyechik_qrk<ErrorHandlerT, kw_mode>, DestQrkT>
{
    using type = kw_decrypter<kuznyechik_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kuznyechik_qrk<ErrorHandlerT, kwp_mode>>
{
    using type = kwp_encrypter<kuznyechik_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kuznyechik_qrk<ErrorHandlerT, kwp_mode>, DestQrkT>
{
    using type = kwp_decrypter<kuznyechik_cipher_type_factory, ErrorHandlerT>;
};

// OCB (RFC 7253), EAX, SIV (RFC 5297): whole-message AEAD modes, 128-bit block
template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kuznyechik_qrk<ErrorHandlerT, ocb_mode>>
{
    using type = ocb_encrypter<kuznyechik_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kuznyechik_qrk<ErrorHandlerT, ocb_mode>, DestQrkT>
{
    using type = ocb_decrypter<kuznyechik_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kuznyechik_qrk<ErrorHandlerT, eax_mode>>
{
    using type = eax_encrypter<kuznyechik_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kuznyechik_qrk<ErrorHandlerT, eax_mode>, DestQrkT>
{
    using type = eax_decrypter<kuznyechik_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kuznyechik_qrk<ErrorHandlerT, siv_mode>>
{
    using type = siv_encrypter<kuznyechik_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kuznyechik_qrk<ErrorHandlerT, siv_mode>, DestQrkT>
{
    using type = siv_decrypter<kuznyechik_cipher_type_factory, ErrorHandlerT>;
};

}
