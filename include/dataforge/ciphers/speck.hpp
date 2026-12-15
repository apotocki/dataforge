/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SPECK (the NSA lightweight block ciphers, 2013; ISO/IEC 29167-22), an ARX design, fast in software:
//
//   int8 | speck64(key, cbc(iv8, padding_type::pkcs)) / int8      SPECK64/96, SPECK64/128: a 64-bit block,
//                                                              a 12 or 16-byte key; the block modes
//   int8 | speck128(key, gcm(iv, aad)) / int8                     SPECK128/128, /192, /256: a 128-bit block,
//                                                              a 16, 24 or 32-byte key; all the modes
//
// The byte order is that of the reference implementation (Crypto++, the Linux kernel): little-endian
// words, the paper prints them in the reverse order.
//
//   int8 | speck32(key8, ctr(iv4)) / int8                       SPECK32/64: a 32-bit block, an 8-byte key
//   int8 | speck48(key, ofb(iv6)) / int8                        SPECK48/72, /96: a 9 or 12-byte key
//   int8 | speck96(key, cbc(iv12, padding_type::pkcs)) / int8   SPECK96/96, /144: a 12 or 18-byte key
//
// The 32, 48 and 96-bit blocks have the block modes only (ECB, CBC, CFB, OFB, CTR).

#include "../detail/quarks.hpp"

#include "modes.hpp"

namespace dataforge {

template <size_t N, typename ErrorHandlerT = throw_error_handler, CipherMode ModeT = block_cipher_mode>
struct speck_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode> || (N == 64 && is_one_of_modes_v<ModeT, gcm_mode, xts_mode, ccm_mode, kw_mode, kwp_mode, ocb_mode, eax_mode, siv_mode>) ||
        (N == 32 && is_one_of_modes_v<ModeT, eax_mode>),
        "speck: unsupported mode (supported: block modes; GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV with the 128-bit block, speck128; EAX also with the 64-bit block, speck64)");

    cbyte_span_t key;
    ModeT mode;

    template <typename ... EHArgTs>
    speck_qrk(cbyte_span_t key_val, ModeT mode_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ key_val }
        , mode{ mode_val }
    {}
};

// a 32-bit block, an 8-byte key
template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto speck32(KT&& key, ModeT mode = ecb())
{
    return speck_qrk<16, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), mode };
}

// a 48-bit block, a 9 or 12-byte key
template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto speck48(KT&& key, ModeT mode = ecb())
{
    return speck_qrk<24, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), mode };
}

// a 64-bit block, a 12 or 16-byte key
template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto speck64(KT&& key, ModeT mode = ecb())
{
    return speck_qrk<32, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), mode };
}

// a 96-bit block, a 12 or 18-byte key
template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto speck96(KT&& key, ModeT mode = ecb())
{
    return speck_qrk<48, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), mode };
}

// a 128-bit block, a 16, 24 or 32-byte key
template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto speck128(KT&& key, ModeT mode = ecb())
{
    return speck_qrk<64, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), mode };
}

}

#include "../detail/ciphers/simon_speck.hpp"
#include "../detail/utility/basic_block_cipher.hpp"
#include "../detail/utility/gcm_policy.hpp"
#include "../detail/utility/xts.hpp"
#include "../detail/utility/message_aead.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, speck_qrk<N, ErrorHandlerT>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<speck_cipher_type_factory<N>>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<speck_qrk<N, ErrorHandlerT>, DestQrkT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<speck_cipher_type_factory<N>>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, speck_qrk<N, ErrorHandlerT, gcm_mode>>
{
    using type = aead_encrypter<shared_algorithm<gcm_block_cipher<speck_cipher_type_factory<N>>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<speck_qrk<N, ErrorHandlerT, gcm_mode>, DestQrkT>
{
    using type = aead_decrypter<shared_algorithm<gcm_block_cipher<speck_cipher_type_factory<N>>>, ErrorHandlerT>;
};

// XTS (IEEE 1619): speck(key1, xts(key2, sector, sector_size))
template <IntegralBasedQuark<8> FromQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, speck_qrk<N, ErrorHandlerT, xts_mode>>
{
    using type = xts_encrypter<speck_cipher_type_factory<N>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<speck_qrk<N, ErrorHandlerT, xts_mode>, DestQrkT>
{
    using type = xts_decrypter<speck_cipher_type_factory<N>, ErrorHandlerT>;
};

// CCM (NIST SP 800-38C), KW (RFC 3394) and KWP (RFC 5649): whole-message modes, 128-bit block
template <IntegralBasedQuark<8> FromQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, speck_qrk<N, ErrorHandlerT, ccm_mode>>
{
    using type = ccm_encrypter<speck_cipher_type_factory<N>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<speck_qrk<N, ErrorHandlerT, ccm_mode>, DestQrkT>
{
    using type = ccm_decrypter<speck_cipher_type_factory<N>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, speck_qrk<N, ErrorHandlerT, kw_mode>>
{
    using type = kw_encrypter<speck_cipher_type_factory<N>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<speck_qrk<N, ErrorHandlerT, kw_mode>, DestQrkT>
{
    using type = kw_decrypter<speck_cipher_type_factory<N>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, speck_qrk<N, ErrorHandlerT, kwp_mode>>
{
    using type = kwp_encrypter<speck_cipher_type_factory<N>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<speck_qrk<N, ErrorHandlerT, kwp_mode>, DestQrkT>
{
    using type = kwp_decrypter<speck_cipher_type_factory<N>, ErrorHandlerT>;
};

// OCB (RFC 7253), EAX, SIV (RFC 5297): whole-message AEAD modes, 128-bit block
template <IntegralBasedQuark<8> FromQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, speck_qrk<N, ErrorHandlerT, ocb_mode>>
{
    using type = ocb_encrypter<speck_cipher_type_factory<N>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<speck_qrk<N, ErrorHandlerT, ocb_mode>, DestQrkT>
{
    using type = ocb_decrypter<speck_cipher_type_factory<N>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, speck_qrk<N, ErrorHandlerT, eax_mode>>
{
    using type = eax_encrypter<speck_cipher_type_factory<N>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<speck_qrk<N, ErrorHandlerT, eax_mode>, DestQrkT>
{
    using type = eax_decrypter<speck_cipher_type_factory<N>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, speck_qrk<N, ErrorHandlerT, siv_mode>>
{
    using type = siv_encrypter<speck_cipher_type_factory<N>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, size_t N, typename ErrorHandlerT>
struct cvt_resolver<speck_qrk<N, ErrorHandlerT, siv_mode>, DestQrkT>
{
    using type = siv_decrypter<speck_cipher_type_factory<N>, ErrorHandlerT>;
};

}
