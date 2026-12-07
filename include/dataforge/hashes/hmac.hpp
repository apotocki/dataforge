/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// HMAC (RFC 2104, FIPS 198-1) over any of the hashes: the tag of the input.
//
//     int8 | hmac(sha256, key) | base16l
//
// The hash is given by its quark (sha256, sha3_512, streebog256, belt_hash, blake2b512, ...);
// include its header too. The key may be of any length: a key longer than the block of the
// hash is hashed first (RFC 2104). The key is read when the converter is made (it is
// referenced, not copied, until then); reset() and the next message reuse the keyed state.
// Not for MD6 (another converter) and the XOFs (SHAKE).

#include "../detail/quarks.hpp"
#include "../ciphers/modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

template <typename HashQrkT>
struct hmac_qrk : cvt_qrk<void>
{
    HashQrkT hash;
    cbyte_span_t key;

    hmac_qrk(HashQrkT const& hash_val, cbyte_span_t key_val)
        : hash{ hash_val }
        , key{ key_val }
    {}
};

template <typename HashT, SpanConvertible KT>
auto hmac(HashT const& hash, KT&& key)
{
    using hash_qrk_t = cvt_start_quark_t<HashT>;
    return hmac_qrk<hash_qrk_t>{ as_start(hash), cipher_detail::as_byte_span(std::forward<KT>(key)) } / int8;
}

}

#include "../detail/hashes/hmac.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT, typename HashQrkT>
struct cvt_resolver<FromQuarkT, hmac_qrk<HashQrkT>>
{
    using type = digest_generic_pusher<hmac_detail::hmac_impl<HashQrkT>>;
};

}
