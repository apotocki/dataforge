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

template <size_t W, typename ErrorHandlerT = throw_error_handler, CipherMode ModeT = block_cipher_mode>
struct rc5_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode, gcm_mode, eax_mode>, "rc5: unsupported mode (supported: block modes, EAX, GCM for rc5<64>)");

    std::span<const unsigned char> key;
    ModeT mode;
    uint_least8_t r;

    template <SpanOfIntegrals<8> KT, typename ... EHArgTs>
    rc5_qrk(uint_least8_t r_val, KT key_val, ModeT mode_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ reinterpret_cast<const unsigned char*>(key_val.data()), key_val.size() }
        , mode{ mode_val }
        , r{ r_val }
    {}

    template <Integral<8> KET, size_t EV, Integral<8> IVET, size_t EV2, typename ... EHArgTs>
    requires std::is_same_v<ModeT, block_cipher_mode>
    rc5_qrk(uint_least8_t r_val, std::span<KET, EV> key_val, cipher_mode_type cmt_val, std::span<IVET, EV2> iv_val, padding_type pt_val, EHArgTs&& ... ehargs)
        : rc5_qrk{ r_val, key_val, block_cipher_mode{ cmt_val, cipher_detail::as_byte_span(iv_val), pt_val }, std::forward<EHArgTs>(ehargs) ... }
    {}

    rc5_qrk(
        uint_least8_t r_val,
        std::span<const unsigned char> key_val,
        cipher_mode_type cmt_val = cipher_mode_type::ECB,
        std::span<const unsigned char> iv_val = {},
        padding_type pt_val = padding_type::zero)
        requires std::is_same_v<ModeT, block_cipher_mode>
            : rc5_qrk{ r_val, key_val, block_cipher_mode{ cmt_val, iv_val, pt_val } }
    {}
};

// rc5<W>(rounds, key, cbc(iv, padding_type::pkcs)); GCM: rc5<64>(rounds, key, gcm(iv, aad))
template <size_t W, SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto rc5(uint_least8_t r, KT&& key, ModeT mode = ecb())
{
    return rc5_qrk<W, throw_error_handler, ModeT>{ r, std::span{ key }, mode };
}

}

#include "../detail/ciphers/rc5.hpp"
#include "../detail/utility/basic_block_cipher.hpp"
#include "../detail/utility/message_aead.hpp"
#include "../detail/utility/gcm_policy.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, size_t W, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, rc5_qrk<W, ErrorHandlerT>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<rc5_cipher_type_factory<W>>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, size_t W, typename ErrorHandlerT>
struct cvt_resolver<rc5_qrk<W, ErrorHandlerT>, DestQrkT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<rc5_cipher_type_factory<W>>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, size_t W, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, rc5_qrk<W, ErrorHandlerT, eax_mode>>
{
    using type = eax_encrypter<rc5_cipher_type_factory<W>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, size_t W, typename ErrorHandlerT>
struct cvt_resolver<rc5_qrk<W, ErrorHandlerT, eax_mode>, DestQrkT>
{
    using type = eax_decrypter<rc5_cipher_type_factory<W>, ErrorHandlerT>;
};

// GCM: 128-bit block only, that is rc5<64>
template <IntegralBasedQuark<8> FromQrkT, size_t W, typename ErrorHandlerT>
requires (W == 64)
struct cvt_resolver<FromQrkT, rc5_qrk<W, ErrorHandlerT, gcm_mode>>
{
    using type = aead_encrypter<shared_algorithm<gcm_block_cipher<rc5_cipher_type_factory<W>>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, size_t W, typename ErrorHandlerT>
requires (W == 64)
struct cvt_resolver<rc5_qrk<W, ErrorHandlerT, gcm_mode>, DestQrkT>
{
    using type = aead_decrypter<shared_algorithm<gcm_block_cipher<rc5_cipher_type_factory<W>>>, ErrorHandlerT>;
};

}
