/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// TEA (Wheeler, Needham, 1994) and XTEA (1997): 64-bit block, 16-byte key, big-endian words (the byte
// order of Crypto++ and Botan). The number of cycles (two Feistel rounds each) is 32 by default.
// The block modes only.
//
//   int8 | tea(key, cbc(iv8, padding_type::pkcs)) / int8
//   int8 | xtea(key, ecb(), 64) / int8                     XTEA with 64 cycles

#include "../detail/quarks.hpp"

#include "modes.hpp"

namespace dataforge {

template <bool XteaV, typename ErrorHandlerT = throw_error_handler, CipherMode ModeT = block_cipher_mode>
struct tea_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode, eax_mode>, "tea: unsupported mode (supported: block modes, EAX)");

    cbyte_span_t key;
    ModeT mode;
    unsigned int rounds;

    template <typename ... EHArgTs>
    tea_qrk(cbyte_span_t key_val, ModeT mode_val, unsigned int rounds_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ key_val }
        , mode{ mode_val }
        , rounds{ rounds_val }
    {}
};

template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto tea(KT&& key, ModeT mode = ecb(), unsigned int cycles = 32)
{
    return tea_qrk<false, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), mode, cycles };
}

template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto xtea(KT&& key, ModeT mode = ecb(), unsigned int cycles = 32)
{
    return tea_qrk<true, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), mode, cycles };
}

}

#include "../detail/ciphers/tea.hpp"
#include "../detail/utility/basic_block_cipher.hpp"
#include "../detail/utility/message_aead.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, bool XteaV, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, tea_qrk<XteaV, ErrorHandlerT>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<tea_cipher_type_factory<XteaV>>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, bool XteaV, typename ErrorHandlerT>
struct cvt_resolver<tea_qrk<XteaV, ErrorHandlerT>, DestQrkT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<tea_cipher_type_factory<XteaV>>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, bool XteaV, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, tea_qrk<XteaV, ErrorHandlerT, eax_mode>>
{
    using type = eax_encrypter<tea_cipher_type_factory<XteaV>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, bool XteaV, typename ErrorHandlerT>
struct cvt_resolver<tea_qrk<XteaV, ErrorHandlerT, eax_mode>, DestQrkT>
{
    using type = eax_decrypter<tea_cipher_type_factory<XteaV>, ErrorHandlerT>;
};

}
