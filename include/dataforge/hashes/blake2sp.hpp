/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// BLAKE2sp: 8 BLAKE2s leaves in parallel under a BLAKE2s root, a 32-byte digest (the hash of RAR 5
// archives; b2sum -a blake2sp).
//
//     int8 | blake2sp() | base16l                 the hash
//     int8 | blake2sp_keyed(key) | base16l        keyed (MAC / PRF): a key of 1 to 32 bytes
//
// The key is read when the converter is made; reset() and the next message reuse it. A portable
// implementation: the leaves are computed one after another.

#include "../detail/quarks.hpp"
#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../detail/hashes/blake2sp.hpp"

namespace dataforge {

struct blake2sp_qrk : cvt_qrk<void>
{
    cbyte_span_t key;

    explicit blake2sp_qrk(cbyte_span_t k = {}) : key{ k } {}
};

inline auto blake2sp()
{
    return blake2sp_qrk{} / int8;
}

template <SpanConvertible KT>
auto blake2sp_keyed(KT&& key)
{
    return blake2sp_qrk{ cipher_detail::as_byte_span(std::forward<KT>(key)) } / int8;
}

}

#include "../detail/hashes/digest_generic_pusher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, blake2sp_qrk>
{
    using type = digest_generic_pusher<blake2sp_detail::blake2sp_impl>;
};

}
