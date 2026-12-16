/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The MAC of GOST 28147-89 (имитовставка, GOST 28147-89 section 5; gost-engine's gost-mac):
//
//     int8 | gost89_mac(magma_qrk<std::endian::little>{ key, ecb(), magma_sbox_CryptoPro_A }) | base16l
//     int8 | gost89_mac(magma_qrk<std::endian::little>{ key, ecb(), sbox }, 8, key_meshing::cryptopro, iv)
//
// 16 rounds of the cipher (K1..K8 twice) over the 64-bit blocks chained by xor, starting from the IV (zeros by
// default; gost-engine's gost-mac takes none); the last block is padded with zeros, and a message of one block or
// shorter is followed by a zero block (as gost-engine). The tag is the first tag_size bytes (1 to 8, by default 4).
// key_meshing::cryptopro changes the key after every 1024 bytes (RFC 4357 section 2.3.2), as gost-engine's
// gost-mac does. Not the MAC of GOST R 34.13-2015 (that is cmac(magma(key), 4)). The cipher quark is given
// without a mode (ECB); the keys are referenced, not copied, until the converter is made; then one converter
// authenticates many messages (finish() after each).

#include "../detail/quarks.hpp"
#include "modes.hpp"
#include "magma.hpp"

namespace dataforge {

template <typename CipherQrkT>
struct gost89_mac_qrk : cvt_qrk<void>
{
    CipherQrkT cipher;
    size_t tag_size;
    key_meshing meshing;
    cbyte_span_t iv;

    gost89_mac_qrk(CipherQrkT const& c, size_t ts, key_meshing km, cbyte_span_t iv_val)
        : cipher{ c }, tag_size{ ts }, meshing{ km }, iv{ iv_val }
    {}
};

template <typename ErrorHandlerT, SpanConvertible IVT = cbyte_span_t>
auto gost89_mac(magma_qrk<std::endian::little, ErrorHandlerT> const& cipher, size_t tag_size = 4,
    key_meshing km = key_meshing::none, IVT&& iv = {})
{
    using qrk_t = gost89_mac_qrk<magma_qrk<std::endian::little, ErrorHandlerT>>;
    return qrk_t{ cipher, tag_size, km, cipher_detail::as_byte_span(std::forward<IVT>(iv)) } / int8;
}

}

#include "../detail/utility/gost89_modes.hpp"
#include "../detail/hashes/digest_generic_pusher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT, typename ErrorHandlerT>
struct cvt_resolver<FromQuarkT, gost89_mac_qrk<magma_qrk<std::endian::little, ErrorHandlerT>>>
{
    using type = digest_generic_pusher<gost89_detail::mac_impl<magma_cipher_type_factory<std::endian::little>,
        magma_qrk<std::endian::little, ErrorHandlerT>>>;
};

}
