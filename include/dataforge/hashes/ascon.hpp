/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The Ascon hash functions (NIST SP 800-232):
//
//   int8 | ascon_hash256 | base16l                  Ascon-Hash256, a 32-byte digest
//   int8 | ascon_xof128(size) | base16l             Ascon-XOF128, `size` bytes
//   int8 | ascon_cxof128(size, custom) | base16l    Ascon-CXOF128 with a customization string
//                                                   (at most 256 bytes)
//
// A shorter XOF output is a prefix of a longer one. The customization string is read when the
// converter is made. Ascon-AEAD128 is in ciphers/ascon.hpp.

#include "../detail/quarks.hpp"
#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../detail/ciphers/ascon.hpp"

namespace dataforge {

struct ascon_hash_qrk : cvt_qrk<void>
{
    ascon_hash_type type;
    size_t size;
    cbyte_span_t custom;

    ascon_hash_qrk(ascon_hash_type t, size_t sz, cbyte_span_t c = {})
        : type{ t }, size{ sz }, custom{ c }
    {}
};

inline auto ascon_hash256 = ascon_hash_qrk{ ascon_hash_type::hash256, 32 } / int8;

inline auto ascon_xof128(size_t size)
{
    return ascon_hash_qrk{ ascon_hash_type::xof128, size } / int8;
}

template <SpanConvertible ST>
auto ascon_cxof128(size_t size, ST&& custom)
{
    return ascon_hash_qrk{ ascon_hash_type::cxof128, size, cipher_detail::as_byte_span(std::forward<ST>(custom)) } / int8;
}

}

#include "../detail/hashes/digest_generic_pusher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, ascon_hash_qrk>
{
    using type = digest_generic_pusher<ascon_detail::hash_impl>;
};

}
