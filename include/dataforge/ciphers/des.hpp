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
struct des_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode, eax_mode>, "des: unsupported mode (supported: block modes, EAX)");

    std::span<const unsigned char> key;
    ModeT mode;
    int levels;
    bool ed_mode;

    template <SpanOfIntegrals<8> KT, typename ... EHArgTs>
    des_qrk(int levels_val, KT key_val, ModeT mode_val, bool ed_val = true, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ reinterpret_cast<const unsigned char*>(key_val.data()), key_val.size() }
        , mode{ mode_val }
        , levels{ levels_val }
        , ed_mode{ ed_val }
    {}

    template <Integral<8> KET, size_t EV, Integral<8> IVET, size_t EV2, typename ... EHArgTs>
    des_qrk(int levels_val, std::span<KET, EV> key_val, cipher_mode_type cmt_val, std::span<IVET, EV2> iv_val, padding_type pt_val, bool ed_val, EHArgTs&& ... ehargs)
        : des_qrk{ levels_val, key_val, block_cipher_mode{ cmt_val, cipher_detail::as_byte_span(iv_val), pt_val }, ed_val, std::forward<EHArgTs>(ehargs) ... }
    {}

    des_qrk(
        int levels_val,
        std::span<const unsigned char> key_val,
        cipher_mode_type cmt_val = cipher_mode_type::ECB,
        std::span<const unsigned char> iv_val = {},
        padding_type pt_val = padding_type::zero,
        bool ed_val = true)
            : des_qrk{ levels_val, key_val, block_cipher_mode{ cmt_val, iv_val, pt_val }, ed_val }
    {}
};

// des(1, key, cbc(iv, padding_type::pkcs)); levels: 1 - DES, 2 or 3 - Triple DES with 2 or 3 keys
// (a key of 8 bytes per level; with 2 the first key is the third one too);
// des(3, key, eax(nonce, aad)): EAX (a tag of 1 to 8 bytes)
template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto des(int levels, KT&& key, ModeT mode = ecb(), bool ed_mode = true)
{
    return des_qrk<throw_error_handler, ModeT>{ levels, std::span{ key }, mode, ed_mode };
}

}

#include "../detail/ciphers/des.hpp"
#include "../detail/utility/basic_block_cipher.hpp"
#include "../detail/utility/message_aead.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, des_qrk<ErrorHandlerT>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<des_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<des_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<des_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, des_qrk<ErrorHandlerT, eax_mode>>
{
    using type = eax_encrypter<des_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<des_qrk<ErrorHandlerT, eax_mode>, DestQrkT>
{
    using type = eax_decrypter<des_cipher_type_factory, ErrorHandlerT>;
};

}
