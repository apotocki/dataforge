/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <array>
#include <cstdint>
#include <initializer_list>
#include <vector>
#include <type_traits>

#include "../detail/quarks.hpp"

// Block cipher modes as values that carry their own parameters:
//
//     aes(128, key, cbc(iv, padding_type::pkcs))
//     aes(128, key, gcm(iv, aad))
//     magma(key, mgm(nonce, aad))
//     belt(key, dwp(iv, aad))
//     belt(key, kwp(header))
//     aes(128, key1, xts(key2, sector, 512))
//
// The type of the mode object is part of the cipher quark type, so the converter
// that implements the mode is chosen at compile time (see cvt_resolver specializations
// in the cipher headers). A cipher that does not support a mode does not compile with it.

namespace dataforge {

// What is done with the last block of ECB, CBC, PCBC (and, if asked, CFB, OFB, CTR).
//   none:     no padding; ECB and CBC end with ciphertext stealing (as cs2), the other modes give
//             the length of the input;
//   zero:     zero bytes up to the block size, not removed by decryption;
//   pkcs:     PKCS#7 (RFC 5652): n bytes of value n;
//   iso7816:  ISO/IEC 7816-4 (ISO/IEC 9797-1 method 2, GOST R 34.13-2015 procedure 2): 0x80, then zeros;
//   ansi_x923: ANSI X9.23: zeros, then the length of the padding in the last byte;
//   iso10126: ISO 10126: random bytes, then the length of the padding in the last byte;
//   cs1, cs2, cs3: CBC with ciphertext stealing, NIST SP 800-38A addendum (CBC only); the output
//             has the length of the input, at least one block. cs3 is the Kerberos one (RFC 3962).
// pkcs, iso7816, ansi_x923 and iso10126 always add 1 to block-size bytes, and decryption checks and
// removes them.
enum class padding_type : uint_least8_t
{
    none,
    zero,
    pkcs,
    iso7816,
    ansi_x923,
    iso10126,
    cs1,
    cs2,
    cs3
};

// 1st bit signals the no need for a padding
enum class cipher_mode_type : uint_least8_t
{
    ECB = 0,
    CBC = 2,
    CFB = 3,
    OFB = 5,
    CTR = 7,
    PCBC = 8,
    CFB8 = 9,  // CFB with 8-bit segments, NIST SP 800-38A
    CFB1 = 11  // CFB with 1-bit segments (the bits of a byte from the most significant one)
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

// kwp() is also the key wrap with padding of the other 128-bit block ciphers (AES-KWP):
// RFC 5649 / NIST SP 800-38F KWP, any key data of 1 byte or more; the header must be empty there.
struct kwp_mode
{
    cbyte_span_t header; // empty means 16 zero bytes
};

// KW, RFC 3394 / NIST SP 800-38F: the key wrap (without padding) of the 128-bit block ciphers
// (AES; Camellia, RFC 3657; SEED, RFC 4010; ...). The key data is a multiple of 8 bytes, at least
// 16; the output is 8 bytes longer. Unwrapping checks the integrity. A whole-message transform:
// the input is buffered and the output produced at the end.
struct kw_mode {};

// Counter with CBC-MAC, NIST SP 800-38C / RFC 3610, for the 128-bit block ciphers. The nonce is
// 7 to 13 bytes (15 - L, the message is shorter than 2^(8L) bytes); the tag is 4, 6, 8, 10, 12,
// 14 or 16 bytes. Encryption gives ciphertext || tag; decryption checks the tag. CCM needs the
// length of the message before it starts, so the whole message is buffered and the output
// produced at the end (finish() in the push model, the end of input in the pull model).
struct ccm_mode
{
    cbyte_span_t nonce;
    cbyte_span_t aad; // additional authenticated data
    uint_least8_t tag_size = 16;
};

// OCB (OCB3), RFC 7253, for the 128-bit block ciphers. The nonce is 1 to 15 bytes, the tag 1 to 16
// (16, 12 and 8 are the usual sizes). Encryption gives ciphertext || tag; decryption checks the tag.
// The whole message is buffered and the output produced at the end; one message per encrypter.
struct ocb_mode
{
    cbyte_span_t nonce;
    cbyte_span_t aad; // additional authenticated data
    uint_least8_t tag_size = 16;
};

// EAX (Bellare, Rogaway, Wagner), for the 64 and 128-bit block ciphers: CTR and OMAC (CMAC). The nonce can
// have any length, the tag is 1 to 16 bytes (1 to 8 for a 64-bit block), by default the block size. Encryption gives
// ciphertext || tag; decryption checks the tag. The whole message is buffered and the output produced at the end; one
// message per encrypter.
struct eax_mode
{
    static constexpr uint_least8_t block_tag = 0xff; // the tag of the block size

    cbyte_span_t nonce;
    cbyte_span_t aad; // additional authenticated data
    uint_least8_t tag_size = block_tag;
};

// SIV, RFC 5297 (AES-SIV-CMAC), for the 128-bit block ciphers: a deterministic, nonce misuse
// resistant AEAD. The SIV key K1 || K2 is split: K1 (S2V, CMAC) is the cipher key, key2 = K2 (CTR)
// must have the same size. ad: the associated data components of S2V in order; a nonce, if any, is
// the last one. Encryption gives V || ciphertext (V: 16 bytes); decryption checks V. The same input
// gives the same output, so one encrypter can encrypt any number of messages.
struct siv_mode
{
    cbyte_span_t key2;
    std::vector<cbyte_span_t> ad;
};

// AES-GCM-SIV, RFC 8452: a nonce misuse resistant AEAD, AES-128 and AES-256 only (16 or 32-byte key).
// The nonce is 12 bytes, the tag 16 bytes; encryption gives ciphertext || tag. A repeated nonce reveals
// only that the messages are equal, so one encrypter can encrypt any number of messages. The whole
// message is buffered (two passes) and the output produced at the end.
struct gcm_siv_mode
{
    cbyte_span_t nonce;
    cbyte_span_t aad; // additional authenticated data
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

// XTS, IEEE 1619-2018 / NIST SP 800-38E: the tweakable mode for disk sectors, 128-bit block
// ciphers only. The cipher key is key1, key2 (of the same size) encrypts the tweak; the XTS-AES key
// K1 || K2 is split between them. The tweak of a data unit is its sequence number (sector) as a
// 128-bit little-endian number, or 16 bytes given as they are. sector_size 0: the whole input is one
// data unit; otherwise the input is cut into units of sector_size bytes (the last one can be
// shorter), the tweak incremented for each. A unit must be at least 16 bytes; a unit that is not a
// multiple of 16 bytes ends with ciphertext stealing. No padding and no authentication. key1 and key2
// must differ (checked when the cipher is created).
struct xts_mode
{
    cbyte_span_t key2;
    std::array<unsigned char, 16> tweak{};
    size_t tweak_size = 16; // the size of the tweak given, checked when the cipher is created
    size_t sector_size = 0;
};

// CTR-ACPKM, R 1323565.1.017-2018 (RFC 8645 section 6.2.2), for Kuznyechik and Magma: the CTR mode of
// GOST R 34.13-2015 whose key changes after each section of section_size bytes. The IV is half a block
// (8 bytes for Kuznyechik, 4 for Magma), the counter starts at IV || 0..0 and runs on across the
// sections; the key of the next section is E_K(D_1) || ... || E_K(D_J), D = 80 81 ... 9f. The key must
// be 32 bytes, section_size a multiple of the block; 0 takes the sections of gost-engine: 4096 bytes
// for Kuznyechik, 1024 for Magma. No padding; encryption and decryption are the same xor.
struct ctr_acpkm_mode
{
    cbyte_span_t iv;
    size_t section_size = 0;
};

// The key meshing of GOST 28147-89: none, or CryptoPro's (RFC 4357 section 2.3.2): after every 1024 bytes
// K' = D_K(C) (C: the 32-byte CryptoProKeyMeshingKey, ECB), and the mode's register is encrypted with K'.
// The caller chooses it: gost-engine meshes in gost89, gost89-cnt and gost-mac with every parameter set (the test set
// too); off is the plain GOST 28147-89.
enum class key_meshing : uint_least8_t
{
    none,
    cryptopro
};

// The modes of GOST 28147-89 (the little-endian Magma, magma_qrk<std::endian::little>) as gost-engine has them,
// with the key meshing:
//   cnt: the gamma mode (GOST 28147-89 section 3, gost-engine's gost89-cnt): S = E_K(IV), then for each block
//        S.w0 += 0x01010101 (mod 2^32), S.w1 += 0x01010104 (mod 2^32 - 1) (little-endian words), gamma = E_K(S);
//        the meshing encrypts S;
//   cfb: the gamma mode with feedback (64-bit CFB, gost-engine's gost89); the meshing encrypts the last
//        ciphertext block.
// The IV is 8 bytes, no padding (the last block can be partial).
enum class gost89_mode_type : uint_least8_t
{
    cnt,
    cfb
};

struct gost89_mode
{
    gost89_mode_type type = gost89_mode_type::cnt;
    cbyte_span_t iv;
    key_meshing meshing = key_meshing::none;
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
template <> struct is_cipher_mode<xts_mode> : std::true_type {};
template <> struct is_cipher_mode<ctr_acpkm_mode> : std::true_type {};
template <> struct is_cipher_mode<gost89_mode> : std::true_type {};
template <> struct is_cipher_mode<kw_mode> : std::true_type {};
template <> struct is_cipher_mode<ccm_mode> : std::true_type {};
template <> struct is_cipher_mode<ocb_mode> : std::true_type {};
template <> struct is_cipher_mode<eax_mode> : std::true_type {};
template <> struct is_cipher_mode<siv_mode> : std::true_type {};
template <> struct is_cipher_mode<gcm_siv_mode> : std::true_type {};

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

// CFB of GOST 28147-89 with its key meshing (gost-engine's gost89), for magma_qrk<std::endian::little> only:
//     magma_qrk<std::endian::little>{ key, cfb(iv, key_meshing::cryptopro), magma_sbox_CryptoPro_A }
template <SpanConvertible IVT>
gost89_mode cfb(IVT&& iv, key_meshing km)
{
    return { gost89_mode_type::cfb, cipher_detail::as_byte_span(std::forward<IVT>(iv)), km };
}

// the gamma mode of GOST 28147-89 (gost-engine's gost89-cnt), for magma_qrk<std::endian::little> only
template <SpanConvertible IVT>
gost89_mode gost89_cnt(IVT&& iv, key_meshing km = key_meshing::none)
{
    return { gost89_mode_type::cnt, cipher_detail::as_byte_span(std::forward<IVT>(iv)), km };
}

// CFB-8 and CFB-1 (NIST SP 800-38A): the output has the length of the input, no padding
template <SpanConvertible IVT>
block_cipher_mode cfb8(IVT&& iv)
{
    return { cipher_mode_type::CFB8, cipher_detail::as_byte_span(std::forward<IVT>(iv)), padding_type::none };
}

template <SpanConvertible IVT>
block_cipher_mode cfb1(IVT&& iv)
{
    return { cipher_mode_type::CFB1, cipher_detail::as_byte_span(std::forward<IVT>(iv)), padding_type::none };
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

inline kw_mode kw() { return {}; }

template <SpanConvertible NonceT, SpanConvertible AadT = cbyte_span_t>
ccm_mode ccm(NonceT&& nonce, AadT&& aad = {}, size_t tag_size = 16)
{
    return {
        cipher_detail::as_byte_span(std::forward<NonceT>(nonce)),
        cipher_detail::as_byte_span(std::forward<AadT>(aad)),
        static_cast<uint_least8_t>(tag_size <= 16 ? tag_size : 0) // 0 is rejected when the cipher is created
    };
}

template <SpanConvertible NonceT, SpanConvertible AadT = cbyte_span_t>
ocb_mode ocb(NonceT&& nonce, AadT&& aad = {}, size_t tag_size = 16)
{
    return {
        cipher_detail::as_byte_span(std::forward<NonceT>(nonce)),
        cipher_detail::as_byte_span(std::forward<AadT>(aad)),
        static_cast<uint_least8_t>(tag_size <= 16 ? tag_size : 0) // 0 is rejected when the cipher is created
    };
}

template <SpanConvertible NonceT, SpanConvertible AadT = cbyte_span_t>
eax_mode eax(NonceT&& nonce, AadT&& aad = {}, size_t tag_size = eax_mode::block_tag)
{
    return {
        cipher_detail::as_byte_span(std::forward<NonceT>(nonce)),
        cipher_detail::as_byte_span(std::forward<AadT>(aad)),
        static_cast<uint_least8_t>(tag_size <= 16 || tag_size == eax_mode::block_tag ? tag_size : 0) // 0 is rejected when the cipher is created
    };
}

// siv(key2): no associated data
template <SpanConvertible Key2T>
siv_mode siv(Key2T&& key2)
{
    return { cipher_detail::as_byte_span(std::forward<Key2T>(key2)), {} };
}

// siv(key2, ad): one associated data component (even if empty)
template <SpanConvertible Key2T, SpanConvertible AdT>
siv_mode siv(Key2T&& key2, AdT&& ad)
{
    return { cipher_detail::as_byte_span(std::forward<Key2T>(key2)), { cipher_detail::as_byte_span(std::forward<AdT>(ad)) } };
}

// siv(key2, ad, nonce): the components ad and nonce (an empty nonce is left out)
template <SpanConvertible Key2T, SpanConvertible AdT, SpanConvertible NonceT>
siv_mode siv(Key2T&& key2, AdT&& ad, NonceT&& nonce)
{
    siv_mode m = siv(std::forward<Key2T>(key2), std::forward<AdT>(ad));
    if (auto n = cipher_detail::as_byte_span(std::forward<NonceT>(nonce)); !n.empty()) m.ad.push_back(n);
    return m;
}

// siv(key2, { ad1, ad2, ..., nonce }): the components as they are
template <SpanConvertible Key2T>
siv_mode siv(Key2T&& key2, std::initializer_list<cbyte_span_t> components)
{
    return { cipher_detail::as_byte_span(std::forward<Key2T>(key2)), std::vector<cbyte_span_t>(components) };
}

template <SpanConvertible NonceT, SpanConvertible AadT = cbyte_span_t>
gcm_siv_mode gcm_siv(NonceT&& nonce, AadT&& aad = {})
{
    return {
        cipher_detail::as_byte_span(std::forward<NonceT>(nonce)),
        cipher_detail::as_byte_span(std::forward<AadT>(aad))
    };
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

// ctr_acpkm(iv, section_size): kuznyechik(key, ctr_acpkm(iv8)), magma(key, ctr_acpkm(iv4, 1024))
template <SpanConvertible IVT>
ctr_acpkm_mode ctr_acpkm(IVT&& iv, size_t section_size = 0)
{
    return { cipher_detail::as_byte_span(std::forward<IVT>(iv)), section_size };
}

// xts(key2, sector, sector_size): the tweak of the first data unit is the sector number
template <SpanConvertible Key2T>
xts_mode xts(Key2T&& key2, uint_least64_t sector = 0, size_t sector_size = 0)
{
    xts_mode m{ cipher_detail::as_byte_span(std::forward<Key2T>(key2)), {}, 16, sector_size };
    for (size_t i = 0; i < 8; ++i) m.tweak[i] = static_cast<unsigned char>(sector >> (8 * i));
    return m;
}

// xts(key2, tweak, sector_size): the 16-byte tweak of the first data unit as it is
template <SpanConvertible Key2T, SpanConvertible TweakT>
xts_mode xts(Key2T&& key2, TweakT&& tweak, size_t sector_size = 0)
{
    xts_mode m{ cipher_detail::as_byte_span(std::forward<Key2T>(key2)), {}, 0, sector_size };
    auto tw = cipher_detail::as_byte_span(std::forward<TweakT>(tweak));
    m.tweak_size = tw.size();
    for (size_t i = 0; i < tw.size() && i < 16; ++i) m.tweak[i] = tw[i];
    return m;
}

template <SpanConvertible IVT = cbyte_span_t>
fmt_mode fmt(uint_least32_t mod, IVT&& iv = {})
{
    return { mod, cipher_detail::as_byte_span(std::forward<IVT>(iv)) };
}

}
