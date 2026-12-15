/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// DESX (Rivest, 1984; RSA BSAFE, OpenSSL desx-cbc): C = K2 ^ DES_K(P ^ K1), 64-bit block. The 24-byte
// key is K || K1 || K2 as in OpenSSL (Crypto++ DES_XEX3 takes K1 || K || K2). The block modes only.
//
//   int8 | desx(key24, cbc(iv8, padding_type::pkcs)) / int8

#include "../detail/quarks.hpp"

#include "modes.hpp"

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler, CipherMode ModeT = block_cipher_mode>
struct desx_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode, eax_mode>, "desx: unsupported mode (supported: block modes, EAX)");

    cbyte_span_t key;
    ModeT mode;

    // for the DES core
    static constexpr int levels = 1;
    static constexpr bool ed_mode = true;

    template <typename ... EHArgTs>
    desx_qrk(cbyte_span_t key_val, ModeT mode_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ key_val }
        , mode{ mode_val }
    {}
};

template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto desx(KT&& key, ModeT mode = ecb())
{
    return desx_qrk<throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), mode };
}

}

#include "../detail/ciphers/desx.hpp"
#include "../detail/utility/basic_block_cipher.hpp"
#include "../detail/utility/message_aead.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, desx_qrk<ErrorHandlerT>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<desx_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<desx_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<desx_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, desx_qrk<ErrorHandlerT, eax_mode>>
{
    using type = eax_encrypter<desx_cipher_type_factory, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<desx_qrk<ErrorHandlerT, eax_mode>, DestQrkT>
{
    using type = eax_decrypter<desx_cipher_type_factory, ErrorHandlerT>;
};

}
