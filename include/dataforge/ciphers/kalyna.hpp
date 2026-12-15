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
//
// The modes of DSTU 7624:2014 itself, with all three block sizes (as Bouncy Castle has them):
//
//   int8 | kalyna(256, key, dstu_ctr(iv32)) / int8         CTR: s = E(IV), s + 1 (little-endian) per block
//   int8 | kalyna(256, key, dstu_gcm(iv, aad, 32)) / int8  GCM (GF(2^n) of the block size): C || tag
//   int8 | kalyna(128, key, dstu_gmac(16)) / int8          GMAC: the tag of the input
//   int8 | kalyna(512, key, dstu_ccm(nonce, aad, 64, 8)) / int8   CCM: C || tag, Nb 4, 6 or 8
//   int8 | kalyna(128, key, dstu_xts(iv16)) / int8         XTS: one key, whole blocks
//   int8 | kalyna(256, kek, dstu_kw()) / int8              the key wrap: whole blocks, one block longer
//   int8 | kalyna(512, key, dstu_cmac(16)) / int8          CMAC: the tag of the input
//
// The tag sizes default to the block size (0). CTR and XTS take an IV of the block size; GCM an IV
// and CCM a nonce of 1 to block-size bytes (GCM pads it with zeros on the left, CCM on the right).
// The MACs have no decryption: compare the tags.

#include "../detail/quarks.hpp"

#include "modes.hpp"

namespace dataforge {

// ---- the modes of DSTU 7624:2014 (Kalyna only)

// CTR: the IV of the block size
struct dstu_ctr_mode : block_cipher_mode {};

struct dstu_gcm_mode
{
    cbyte_span_t iv;
    cbyte_span_t aad;
    size_t tag_size = 0; // 0: the block size; 8 to the block size
};

struct dstu_gmac_mode { size_t tag_size = 0; };

struct dstu_ccm_mode
{
    cbyte_span_t nonce;
    cbyte_span_t aad;
    size_t tag_size = 0; // 0: the block size; 8, 16, 32, 48, 64
    size_t nb = 4;       // the Nb of the standard: 4, 6 or 8
};

struct dstu_xts_mode { cbyte_span_t iv; };
struct dstu_kw_mode {};
struct dstu_cmac_mode { size_t tag_size = 0; }; // 0: the block size; 1 to the block size

template <> struct is_cipher_mode<dstu_ctr_mode> : std::true_type {};
template <> struct is_cipher_mode<dstu_gcm_mode> : std::true_type {};
template <> struct is_cipher_mode<dstu_gmac_mode> : std::true_type {};
template <> struct is_cipher_mode<dstu_ccm_mode> : std::true_type {};
template <> struct is_cipher_mode<dstu_xts_mode> : std::true_type {};
template <> struct is_cipher_mode<dstu_kw_mode> : std::true_type {};
template <> struct is_cipher_mode<dstu_cmac_mode> : std::true_type {};

template <SpanConvertible IVT>
dstu_ctr_mode dstu_ctr(IVT&& iv)
{
    dstu_ctr_mode m;
    m.cmt = cipher_mode_type::CTR;
    m.iv = cipher_detail::as_byte_span(std::forward<IVT>(iv));
    m.pt = padding_type::none;
    return m;
}

template <SpanConvertible IVT, SpanConvertible AT = cbyte_span_t>
dstu_gcm_mode dstu_gcm(IVT&& iv, AT&& aad = {}, size_t tag_size = 0)
{
    return { cipher_detail::as_byte_span(std::forward<IVT>(iv)), cipher_detail::as_byte_span(std::forward<AT>(aad)), tag_size };
}

inline dstu_gmac_mode dstu_gmac(size_t tag_size = 0) { return { tag_size }; }

template <SpanConvertible NT, SpanConvertible AT = cbyte_span_t>
dstu_ccm_mode dstu_ccm(NT&& nonce, AT&& aad = {}, size_t tag_size = 0, size_t nb = 4)
{
    return { cipher_detail::as_byte_span(std::forward<NT>(nonce)), cipher_detail::as_byte_span(std::forward<AT>(aad)), tag_size, nb };
}

template <SpanConvertible IVT>
dstu_xts_mode dstu_xts(IVT&& iv) { return { cipher_detail::as_byte_span(std::forward<IVT>(iv)) }; }

inline dstu_kw_mode dstu_kw() { return {}; }
inline dstu_cmac_mode dstu_cmac(size_t tag_size = 0) { return { tag_size }; }

namespace kalyna_detail {

// the DSTU 7624 CTR is the CTR of basic_block_cipher with the reversed flag (as for belt)
template <bool> struct ctr_flag_base {};
template <> struct ctr_flag_base<true> { struct reversed_ctr_flag {}; };

}

template <typename ErrorHandlerT = throw_error_handler, CipherMode ModeT = block_cipher_mode>
struct kalyna_qrk : cvt_qrk<ErrorHandlerT>, kalyna_detail::ctr_flag_base<std::is_same_v<ModeT, dstu_ctr_mode>>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode, gcm_mode, xts_mode, ccm_mode, kw_mode, kwp_mode, ocb_mode, eax_mode, siv_mode,
        dstu_ctr_mode, dstu_gcm_mode, dstu_gmac_mode, dstu_ccm_mode, dstu_xts_mode, dstu_kw_mode, dstu_cmac_mode>,
        "kalyna: unsupported mode (supported: block modes; GCM, XTS, CCM, KW, KWP, OCB, EAX, SIV with a 128-bit block; the DSTU 7624 modes)");

    cbyte_span_t key;
    int blocksize_in_bits;
    ModeT mode;

    template <SpanOfIntegrals<8> KT, typename ... EHArgTs>
    kalyna_qrk(int bit_sz_val, KT key_val, ModeT mode_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ reinterpret_cast<const unsigned char*>(key_val.data()), key_val.size() }
        , blocksize_in_bits{ bit_sz_val }
        , mode{ mode_val }
    {
        if constexpr (std::is_same_v<ModeT, dstu_ctr_mode>) {
            if (mode.iv.size() * 8 != static_cast<size_t>(blocksize_in_bits)) throw std::invalid_argument("kalyna: wrong IV size of the DSTU 7624 CTR, the block size expected");
        }
    }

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
#include "../detail/utility/dstu7624_modes.hpp"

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

// ---- the DSTU 7624 modes

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, dstu_ctr_mode>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<kalyna_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kalyna_qrk<ErrorHandlerT, dstu_ctr_mode>, DestQrkT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<kalyna_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, dstu_gcm_mode>>
{
    using type = dstu_gcm_encrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kalyna_qrk<ErrorHandlerT, dstu_gcm_mode>, DestQrkT>
{
    using type = dstu_gcm_decrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, dstu_gmac_mode>>
{
    using type = dstu_gmac_encrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, dstu_ccm_mode>>
{
    using type = dstu_ccm_encrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kalyna_qrk<ErrorHandlerT, dstu_ccm_mode>, DestQrkT>
{
    using type = dstu_ccm_decrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, dstu_xts_mode>>
{
    using type = dstu_xts_encrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kalyna_qrk<ErrorHandlerT, dstu_xts_mode>, DestQrkT>
{
    using type = dstu_xts_decrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, dstu_kw_mode>>
{
    using type = dstu_kw_encrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<kalyna_qrk<ErrorHandlerT, dstu_kw_mode>, DestQrkT>
{
    using type = dstu_kw_decrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, kalyna_qrk<ErrorHandlerT, dstu_cmac_mode>>
{
    using type = dstu_cmac_encrypter<kalyna_cipher_type_factory, ErrorHandlerT>;
};

}
