/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <type_traits>

#include "../detail/quarks.hpp"

// Block cipher modes as values that carry their own parameters:
//
//     aes(128, key, cbc(iv, padding_type::pkcs))
//     aes(128, key, gcm(iv, aad))
//     magma(key, mgm(nonce, aad))
//     belt(key, dwp(iv, aad))
//     belt(key, kwp(header))
//
// The type of the mode object is part of the cipher quark type, so the converter
// that implements the mode is chosen at compile time (see cvt_resolver specializations
// in the cipher headers). A cipher that does not support a mode does not compile with it.

namespace dataforge {

enum class padding_type : uint_least8_t
{
    none,
    zero,
    pkcs
};

// 1st bit signals the no need for a padding
enum class cipher_mode_type : uint_least8_t
{
    ECB = 0,
    CBC = 2,
    CFB = 3,
    OFB = 5,
    CTR = 7,
    PCBC = 8
};

// ECB, CBC, CFB, OFB, CTR, PCBC: the mode is chosen at run time, the engine is basic_block_cipher.
struct block_cipher_mode
{
    cipher_mode_type cmt = cipher_mode_type::ECB;
    cbyte_span_t iv;
    padding_type pt = padding_type::zero;
};

// Galois/Counter Mode, NIST SP 800-38D. Defined for 128-bit block ciphers only.
// Encryption appends the authentication tag (tag_size bytes) to the ciphertext;
// decryption expects it at the end of the input and checks it in finish().
struct gcm_mode
{
    cbyte_span_t iv;
    cbyte_span_t aad; // additional authenticated data
    uint_least8_t tag_size = 16; // in bytes: 16, 15, 14, 13, 12, 8 or 4
};

// Multilinear Galois Mode, RFC 9058 (Р 1323565.1.026-2019), for Magma and Kuznyechik.
// The nonce is one block long (8 or 16 bytes) and its most significant bit must be zero.
// Encryption appends the tag to the ciphertext; decryption checks it in finish().
// The message and the associated data must not both be empty.
struct mgm_mode
{
    cbyte_span_t nonce;
    cbyte_span_t aad; // additional authenticated data
    uint_least8_t tag_size = 0; // in bytes, from 4 to the block size; 0 means the block size
};

// belt-dwp, STB 34.101.31: authenticated encryption for belt. The IV is 16 bytes,
// the tag is 8 bytes; encryption appends it to the ciphertext, decryption checks it in finish().
struct dwp_mode
{
    cbyte_span_t iv;
    cbyte_span_t aad; // additional authenticated data
};

// belt-che, STB 34.101.31-2020: the second authenticated encryption mode of belt;
// the same interface as dwp_mode (16-byte IV, 8-byte tag appended to the ciphertext).
struct che_mode
{
    cbyte_span_t iv;
    cbyte_span_t aad; // additional authenticated data
};

// The whole-message transforms of belt (STB 34.101.31): the output is produced only when the
// whole input is known (finish() in the push model, the end of input in the pull model), so the
// input is buffered in memory.
//   wbl: wide block encryption, at least 32 bytes;
//   kwp: key wrap: encryption gives wbl(X || header), at least 16 bytes of X; decryption checks
//        the header (16 bytes, zeros by default) and returns X;
//   sde: sector encryption with a 16-byte IV (sector number), a multiple of 16 bytes, at least 32.
struct wbl_mode {};

struct kwp_mode
{
    cbyte_span_t header; // empty means 16 zero bytes
};

struct sde_mode
{
    cbyte_span_t iv;
};

// belt-bde, STB 34.101.31-2020: block disk encryption with a 16-byte IV (sector number);
// streaming, the length must be a multiple of 16 bytes.
struct bde_mode
{
    cbyte_span_t iv;
};

// belt-fmt, STB 34.101.31-2020: format preserving encryption. The input is a string of 2 to 600
// digits 0 <= d < mod (2 <= mod <= 65536), one digit per element (int16, or int8 for mod <= 256);
// the output is a string of the same length and alphabet. The IV is 16 bytes, empty means zeros.
// The whole string is buffered and transformed at the end.
struct fmt_mode
{
    uint_least32_t mod;
    cbyte_span_t iv;
};

template <typename T> struct is_cipher_mode : std::false_type {};
template <> struct is_cipher_mode<block_cipher_mode> : std::true_type {};
template <> struct is_cipher_mode<gcm_mode> : std::true_type {};
template <> struct is_cipher_mode<mgm_mode> : std::true_type {};
template <> struct is_cipher_mode<dwp_mode> : std::true_type {};
template <> struct is_cipher_mode<che_mode> : std::true_type {};
template <> struct is_cipher_mode<wbl_mode> : std::true_type {};
template <> struct is_cipher_mode<kwp_mode> : std::true_type {};
template <> struct is_cipher_mode<sde_mode> : std::true_type {};
template <> struct is_cipher_mode<bde_mode> : std::true_type {};
template <> struct is_cipher_mode<fmt_mode> : std::true_type {};

template <typename T>
concept CipherMode = is_cipher_mode<std::remove_cvref_t<T>>::value;

// for the static_assert of a cipher quark: the modes it supports
template <typename ModeT, typename ... SupportedT>
inline constexpr bool is_one_of_modes_v = (std::is_same_v<ModeT, SupportedT> || ...);

namespace cipher_detail {

// the result refers to the caller's data, it must outlive the quark (as with keys and IVs)
template <SpanConvertible T>
cbyte_span_t as_byte_span(T&& v)
{
    auto sp = std::span{ v };
    static_assert(sizeof(typename decltype(sp)::element_type) == 1, "a span of bytes is expected");
    return { reinterpret_cast<const unsigned char*>(sp.data()), sp.size() };
}

}

inline block_cipher_mode ecb(padding_type pt = padding_type::zero)
{
    return { cipher_mode_type::ECB, {}, pt };
}

template <SpanConvertible IVT>
block_cipher_mode cbc(IVT&& iv, padding_type pt = padding_type::zero)
{
    return { cipher_mode_type::CBC, cipher_detail::as_byte_span(std::forward<IVT>(iv)), pt };
}

template <SpanConvertible IVT>
block_cipher_mode pcbc(IVT&& iv, padding_type pt = padding_type::zero)
{
    return { cipher_mode_type::PCBC, cipher_detail::as_byte_span(std::forward<IVT>(iv)), pt };
}

// stream-like modes do not need padding, so it is off by default
template <SpanConvertible IVT>
block_cipher_mode cfb(IVT&& iv, padding_type pt = padding_type::none)
{
    return { cipher_mode_type::CFB, cipher_detail::as_byte_span(std::forward<IVT>(iv)), pt };
}

template <SpanConvertible IVT>
block_cipher_mode ofb(IVT&& iv, padding_type pt = padding_type::none)
{
    return { cipher_mode_type::OFB, cipher_detail::as_byte_span(std::forward<IVT>(iv)), pt };
}

template <SpanConvertible IVT>
block_cipher_mode ctr(IVT&& iv, padding_type pt = padding_type::none)
{
    return { cipher_mode_type::CTR, cipher_detail::as_byte_span(std::forward<IVT>(iv)), pt };
}

template <SpanConvertible IVT, SpanConvertible AadT = cbyte_span_t>
gcm_mode gcm(IVT&& iv, AadT&& aad = {}, size_t tag_size = 16)
{
    return {
        cipher_detail::as_byte_span(std::forward<IVT>(iv)),
        cipher_detail::as_byte_span(std::forward<AadT>(aad)),
        static_cast<uint_least8_t>(tag_size <= 16 ? tag_size : 0) // 0 is rejected when the cipher is created
    };
}

template <SpanConvertible NonceT, SpanConvertible AadT = cbyte_span_t>
mgm_mode mgm(NonceT&& nonce, AadT&& aad = {}, size_t tag_size = 0)
{
    return {
        cipher_detail::as_byte_span(std::forward<NonceT>(nonce)),
        cipher_detail::as_byte_span(std::forward<AadT>(aad)),
        static_cast<uint_least8_t>(tag_size <= 16 ? tag_size : 1) // 1 is rejected when the cipher is created
    };
}

template <SpanConvertible IVT, SpanConvertible AadT = cbyte_span_t>
dwp_mode dwp(IVT&& iv, AadT&& aad = {})
{
    return {
        cipher_detail::as_byte_span(std::forward<IVT>(iv)),
        cipher_detail::as_byte_span(std::forward<AadT>(aad))
    };
}

template <SpanConvertible IVT, SpanConvertible AadT = cbyte_span_t>
che_mode che(IVT&& iv, AadT&& aad = {})
{
    return {
        cipher_detail::as_byte_span(std::forward<IVT>(iv)),
        cipher_detail::as_byte_span(std::forward<AadT>(aad))
    };
}

inline wbl_mode wbl() { return {}; }

template <SpanConvertible HeaderT = cbyte_span_t>
kwp_mode kwp(HeaderT&& header = {})
{
    return { cipher_detail::as_byte_span(std::forward<HeaderT>(header)) };
}

template <SpanConvertible IVT>
sde_mode sde(IVT&& iv)
{
    return { cipher_detail::as_byte_span(std::forward<IVT>(iv)) };
}

template <SpanConvertible IVT>
bde_mode bde(IVT&& iv)
{
    return { cipher_detail::as_byte_span(std::forward<IVT>(iv)) };
}

template <SpanConvertible IVT = cbyte_span_t>
fmt_mode fmt(uint_least32_t mod, IVT&& iv = {})
{
    return { mod, cipher_detail::as_byte_span(std::forward<IVT>(iv)) };
}

}
