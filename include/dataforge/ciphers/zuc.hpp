/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// ZUC stream cipher (GM/T 0001-2012; 3GPP 128-EEA3 / 128-EIA3) and ZUC-256.
//
//   int8 | zuc(key, iv) / int8                     encryption; key 16 bytes and IV 16 bytes
//                                                  (ZUC-128), or key 32 bytes and IV 25 or 23
//                                                  bytes (ZUC-256, see below)
//   int8 / zuc(key, iv) | int8                     decryption
//   int8 | eea3(key, count, bearer, direction) / int8
//                                                  128-EEA3: the IV from COUNT (32 bits),
//                                                  BEARER (5 bits) and DIRECTION (0 or 1)
//   int8 | eia3(key, count, bearer, direction)     128-EIA3: the 4-byte MAC
//   int8 | zuc_mac(key, iv, tag_size = 4)          the MAC with a raw IV: ZUC-128 (a 4-byte tag,
//                                                  the EIA3 algorithm) or ZUC-256 (4, 8 or 16)
//
// The ZUC-256 IV: 25 bytes as in its specification (IV0..IV16, then IV17..IV24 of 6 bits each, every
// byte below 64), or 23 bytes, the packing of GmSSL (IV17..IV24 in the last 6 bytes, the high bits
// first). The keystream words and the tag are written big-endian. The data is bytes: EEA3 and
// EIA3 messages whose length in bits is not a multiple of 8 are not supported by the quarks.
//
// The key and the IV are read when the converter is made. One encrypter encrypts one message;
// wrong sizes throw std::invalid_argument then.

#include "../detail/quarks.hpp"
#include "modes.hpp" // cipher_detail::as_byte_span

namespace dataforge {

template <typename ErrorHandlerT = throw_error_handler>
struct zuc_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    cbyte_span_t key;
    cbyte_span_t iv;
    bool derived = false; // the IV of EEA3 from count, bearer and direction
    uint_least32_t count = 0;
    unsigned bearer = 0, direction = 0;

    template <typename ... EHArgTs>
    zuc_qrk(cbyte_span_t key_val, cbyte_span_t iv_val, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }, key{ key_val }, iv{ iv_val }
    {}
};

struct zuc_mac_qrk : cvt_qrk<void>
{
    cbyte_span_t key;
    cbyte_span_t iv;
    size_t tag_size = 4;
    bool derived = false; // the IV of EIA3 from count, bearer and direction
    uint_least32_t count = 0;
    unsigned bearer = 0, direction = 0;

    zuc_mac_qrk(cbyte_span_t key_val, cbyte_span_t iv_val, size_t tag_size_val)
        : key{ key_val }, iv{ iv_val }, tag_size{ tag_size_val }
    {}
};

template <SpanConvertible KT, SpanConvertible IVT>
auto zuc(KT&& key, IVT&& iv)
{
    return zuc_qrk<>{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<IVT>(iv)) };
}

template <SpanConvertible KT>
auto eea3(KT&& key, uint_least32_t count, unsigned bearer, unsigned direction)
{
    zuc_qrk<> q{ cipher_detail::as_byte_span(std::forward<KT>(key)), {} };
    q.derived = true;
    q.count = count;
    q.bearer = bearer;
    q.direction = direction;
    return q;
}

template <SpanConvertible KT, SpanConvertible IVT>
auto zuc_mac(KT&& key, IVT&& iv, size_t tag_size = 4)
{
    return zuc_mac_qrk{ cipher_detail::as_byte_span(std::forward<KT>(key)), cipher_detail::as_byte_span(std::forward<IVT>(iv)), tag_size } / int8;
}

template <SpanConvertible KT>
auto eia3(KT&& key, uint_least32_t count, unsigned bearer, unsigned direction)
{
    zuc_mac_qrk q{ cipher_detail::as_byte_span(std::forward<KT>(key)), {}, 4 };
    q.derived = true;
    q.count = count;
    q.bearer = bearer;
    q.direction = direction;
    return q / int8;
}

}

#include "../detail/ciphers/zuc.hpp"
#include "../detail/utility/stream_cipher.hpp"
#include "../detail/hashes/digest_generic_pusher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, zuc_qrk<ErrorHandlerT>>
{
    using type = stream_cipher_converter<zuc_keystream, ErrorHandlerT, true>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<zuc_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = stream_cipher_converter<zuc_keystream, ErrorHandlerT, false>;
};

template <IntegralBasedQuark<8> FromQuarkT>
struct cvt_resolver<FromQuarkT, zuc_mac_qrk>
{
    using type = digest_generic_pusher<zuc_mac_impl>;
};

}
