/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// CMAC (NIST SP 800-38B, RFC 4493; OMAC1) over a block cipher with a 64 or 128-bit block:
//
//     int8 | cmac(aes(128, key)) | base16l           AES-CMAC (RFC 4493), a 16-byte tag
//     int8 | cmac(des(3, key), 4)                     TDEA-CMAC truncated to 4 bytes
//     int8 | cmac(kuznyechik(key), 8)                 the MAC of GOST R 34.13-2015 (s = 64)
//
// The cipher is given by its quark without a mode (include its header too); tag_size 0 (the
// default) means the block size. The keys are referenced, not copied, until the converter is made;
// then one converter authenticates many messages (finish() after each).

#include "../detail/quarks.hpp"
#include "modes.hpp"

namespace dataforge {

template <typename CipherQrkT>
struct cmac_qrk : cvt_qrk<void>
{
    CipherQrkT cipher;
    size_t tag_size;

    cmac_qrk(CipherQrkT const& c, size_t ts)
        : cipher{ c }, tag_size{ ts }
    {}
};

template <typename CipherQrkT>
auto cmac(CipherQrkT const& cipher, size_t tag_size = 0)
{
    return cmac_qrk<CipherQrkT>{ cipher, tag_size } / int8;
}

}

#include "../detail/utility/cmac.hpp"
#include "../detail/hashes/digest_generic_pusher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQuarkT, typename CipherQrkT>
struct cvt_resolver<FromQuarkT, cmac_qrk<CipherQrkT>>
{
    using type = digest_generic_pusher<cmac_detail::cmac_impl<CipherQrkT>>;
};

}
