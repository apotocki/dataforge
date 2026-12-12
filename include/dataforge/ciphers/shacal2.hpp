/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SHACAL-2 (NESSIE, 2000): the SHA-256 compression function as a block cipher; 256-bit block, a key of
// 16 to 64 bytes in steps of 4. The block modes only (the AEAD modes need a 128-bit block).
//
//   int8 | shacal2(key, cbc(iv32, padding_type::pkcs)) / int8

#include "../detail/quarks.hpp"

#include "modes.hpp"

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler, CipherMode ModeT = block_cipher_mode>
struct shacal2_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode>, "shacal2: unsupported mode (supported: block modes)");

    cbyte_span_t key;
    ModeT mode;

    template <typename ... EHArgTs>
    shacal2_qrk(cbyte_span_t key_val, ModeT mode_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ key_val }
        , mode{ mode_val }
    {}
};

template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto shacal2(KT&& key, ModeT mode = ecb())
{
    return shacal2_qrk<throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), mode };
}

}

#include "../detail/ciphers/shacal2.hpp"
#include "../detail/utility/basic_block_cipher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, shacal2_qrk<ErrorHandlerT>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<shacal2_cipher_type_factory>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<shacal2_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<shacal2_cipher_type_factory>>, ErrorHandlerT>;
};

}
