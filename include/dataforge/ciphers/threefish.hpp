/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Threefish (the tweakable block cipher of Skein 1.3): a 256, 512 or 1024-bit block and key, a 16-byte
// tweak (zero when not given), little-endian 64-bit words. The block modes only.
//
//   int8 | threefish512(key64, tweak16, cbc(iv64, padding_type::pkcs)) / int8
//   int8 | threefish256(key32) / int8                     ECB with the zero tweak

#include "../detail/quarks.hpp"

#include "modes.hpp"

namespace dataforge {

template <size_t Nw, typename ErrorHandlerT = throw_error_handler, CipherMode ModeT = block_cipher_mode>
struct threefish_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;
    static_assert(is_one_of_modes_v<ModeT, block_cipher_mode>, "threefish: unsupported mode (supported: block modes)");

    cbyte_span_t key;
    ModeT mode;
    cbyte_span_t tweak;

    template <typename ... EHArgTs>
    threefish_qrk(cbyte_span_t key_val, cbyte_span_t tweak_val, ModeT mode_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , key{ key_val }
        , mode{ mode_val }
        , tweak{ tweak_val }
    {}
};

// a 256-bit block, a 32-byte key
template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto threefish256(KT&& key, ModeT mode = ecb())
{
    return threefish_qrk<4, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), {}, mode };
}

template <SpanConvertible KT, SpanConvertible TT, CipherMode ModeT = block_cipher_mode>
auto threefish256(KT&& key, TT&& tweak, ModeT mode = ecb())
{
    return threefish_qrk<4, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<TT>(tweak)), mode };
}

// a 512-bit block, a 64-byte key
template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto threefish512(KT&& key, ModeT mode = ecb())
{
    return threefish_qrk<8, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), {}, mode };
}

template <SpanConvertible KT, SpanConvertible TT, CipherMode ModeT = block_cipher_mode>
auto threefish512(KT&& key, TT&& tweak, ModeT mode = ecb())
{
    return threefish_qrk<8, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<TT>(tweak)), mode };
}

// a 1024-bit block, a 128-byte key
template <SpanConvertible KT, CipherMode ModeT = block_cipher_mode>
auto threefish1024(KT&& key, ModeT mode = ecb())
{
    return threefish_qrk<16, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), {}, mode };
}

template <SpanConvertible KT, SpanConvertible TT, CipherMode ModeT = block_cipher_mode>
auto threefish1024(KT&& key, TT&& tweak, ModeT mode = ecb())
{
    return threefish_qrk<16, throw_error_handler, ModeT>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<TT>(tweak)), mode };
}

}

#include "../detail/ciphers/threefish.hpp"
#include "../detail/utility/basic_block_cipher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, size_t Nw, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, threefish_qrk<Nw, ErrorHandlerT>>
{
    using type = generic_block_encrypter<shared_algorithm<basic_block_cipher<threefish_cipher_type_factory<Nw>>>, ErrorHandlerT>;
};

template <IntegralBasedQuark<8> DestQrkT, size_t Nw, typename ErrorHandlerT>
struct cvt_resolver<threefish_qrk<Nw, ErrorHandlerT>, DestQrkT>
{
    using type = generic_block_decrypter<shared_algorithm<basic_block_cipher<threefish_cipher_type_factory<Nw>>>, ErrorHandlerT>;
};

}
