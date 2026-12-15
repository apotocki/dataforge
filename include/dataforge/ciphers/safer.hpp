/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SAFER K-64, K-128 (Massey) and SAFER SK-64, SK-128 (the strengthened key schedule): 64-bit block,
// 8 or 16-byte key, at most 13 rounds. Rounds = 0 takes the default: 6 for K-64, 8 for SK-64, 10 for
// the 16-byte keys (as Crypto++). The block modes only.
//
//   int8 | safer_sk(key16, cbc(iv8, padding_type::pkcs)) / int8
//   int8 | safer_k(key8, ecb(), 8) / int8                   SAFER K-64 with 8 rounds

#include "../detail/quarks.hpp"

#include "modes.hpp"

namespace dataforge {

template <bool StrengthenedV, typename ErrorHandlerT = throw_error_handler, CipherMode ModeT = block_cipher_mode>
struct safer_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode, eax_mode>, "safer: unsupported mode (supported: block modes, EAX)");

    cbyte_span_t key;
    ModeT mode;
    unsigned int rounds;

    template <typename ... EHArgTs>
    safer_qrk(cbyte_span_t key_val, ModeT mode_val, unsigned int rounds_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ key_val }
        , mode{ mode_val }
        , rounds{ rounds_val }
    {}
};

template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto safer_k(KT&& key, ModeT mode = ecb(), unsigned int rounds = 0)
{
    return safer_qrk<false, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), mode, rounds };
}

template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto safer_sk(KT&& key, ModeT mode = ecb(), unsigned int rounds = 0)
{
    return safer_qrk<true, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), mode, rounds };
}

}

#include "../detail/ciphers/safer.hpp"
#include "../detail/utility/basic_block_cipher.hpp"
#include "../detail/utility/message_aead.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, bool StrengthenedV, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, safer_qrk<StrengthenedV, ErrorHandlerT>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<safer_cipher_type_factory<StrengthenedV>>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, bool StrengthenedV, typename ErrorHandlerT>
struct cvt_resolver<safer_qrk<StrengthenedV, ErrorHandlerT>, DestQrkT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<safer_cipher_type_factory<StrengthenedV>>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> FromQrkT, bool StrengthenedV, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, safer_qrk<StrengthenedV, ErrorHandlerT, eax_mode>>
{
    using type = eax_encrypter<safer_cipher_type_factory<StrengthenedV>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, bool StrengthenedV, typename ErrorHandlerT>
struct cvt_resolver<safer_qrk<StrengthenedV, ErrorHandlerT, eax_mode>, DestQrkT>
{
    using type = eax_decrypter<safer_cipher_type_factory<StrengthenedV>, ErrorHandlerT>;
};

}
