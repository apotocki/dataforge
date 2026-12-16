/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Bitwise and arithmetic operations on bytes, as in a hex editor (CyberChef's "Arithmetic / Logic").
// Every one is a stream: the output has the length of the input.
//
//   int8 | xor_key(key) / int8                   each byte ^ the key byte (the key repeated)
//   int8 | xor_key(key, xor_scheme::input_differential, true) / int8
//   int8 | and_key(key) / int8                   & the key byte
//   int8 | or_key(key) / int8                    | the key byte
//   int8 | add_key(key) / int8                   + the key byte, mod 256
//   int8 | sub_key(key) / int8                   - the key byte (input - key), mod 256
//   int8 | not_bits() / int8                     ~ each byte
//   int8 | shl_bits(n) / int8                    each byte shifted left by n (0..7), zeros in
//   int8 | shr_bits(n) / int8                    each byte shifted right by n, zeros in
//   int8 | rol_bits(n) / int8                    each byte rotated left by n
//   int8 | ror_bits(n) / int8                    each byte rotated right by n
//   int8 | shl_bits(n, bit_scope::data) / int8   the whole data as one bit string (big-endian: the
//                                                first byte's high bit is the first bit); the bits
//                                                go from byte to byte (CyberChef's "carry through"
//                                                for the rotations)
//   int8 | bitwise_qrk{ op, key, ... } / int8    the operation chosen at run time
//
// The key: 1 byte or more (an empty key: std::invalid_argument), its position goes on from one
// piece of the input to the next. The quark keeps a reference to the key, it must live until the
// converter is made (the converter copies it).
//
// The XOR schemes (CyberChef's, the same results), with a key of L bytes:
//   standard             the key repeated;
//   input_differential   after byte i the key byte i % L becomes input byte i (so the key of byte
//                        i >= L is input byte i - L: with a 1-byte key, the previous input byte);
//   output_differential  the same with output byte i;
//   cascade              byte i ^ input byte i + 1, the last byte ^ 0; the key is not used (it may
//                        be empty). The output of a byte waits for the next one.
// null_preserving: a byte that is 0 or equal to its key byte is left as it is (and in the
// differential schemes does not change the key).
//
// The reverse direction (int8 / q | int8) undoes the operation: xor (every scheme) and not undo
// themselves, add and sub undo each other, rol and ror too. and, or, shl and shr lose bits, they
// have no reverse (std::invalid_argument when the converter is made).
//
// Memory: the data-wide shl, shr, rol and the cascade xor hold one byte; the data-wide ror and the
// reverse of the cascade xor and of the data-wide rol need the last byte before the first one is
// out, they keep the whole input until finish().

#include <cstdint>
#include <span>
#include <type_traits>

#include "../detail/quarks.hpp"

namespace dataforge {

enum class bitwise_op : unsigned char
{
    xor_key, and_key, or_key, add_key, sub_key, // with a key
    invert,                                     // not
    shl, shr, rol, ror                          // by `amount` bits
};

enum class xor_scheme : unsigned char { standard, input_differential, output_differential, cascade };

// bit_scope::byte: the shifts and rotations of each byte; bit_scope::data: of the whole data
enum class bit_scope : unsigned char { byte, data };

template <typename ErrorHandlerT = throw_error_handler>
struct bitwise_qrk : cvt_qrk<ErrorHandlerT>
{
    using cvt_qrk_t = cvt_qrk<ErrorHandlerT>;

    bitwise_op op;
    cbyte_span_t key;
    unsigned int amount;            // the shifts and rotations: 0..7
    bit_scope scope;
    xor_scheme scheme;              // xor_key only
    bool null_preserving;           // xor_key only

    template <typename ... EHArgTs>
    explicit bitwise_qrk(bitwise_op op_val, cbyte_span_t key_val = {}, unsigned int amount_val = 0,
        bit_scope scope_val = bit_scope::byte, xor_scheme scheme_val = xor_scheme::standard,
        bool null_preserving_val = false, EHArgTs&& ... ehargs)
        : cvt_qrk_t{ std::forward<EHArgTs>(ehargs) ... }
        , op{ op_val }
        , key{ key_val }
        , amount{ amount_val }
        , scope{ scope_val }
        , scheme{ scheme_val }
        , null_preserving{ null_preserving_val }
    {}
};

explicit bitwise_qrk(bitwise_op) -> bitwise_qrk<throw_error_handler>;
explicit bitwise_qrk(bitwise_op, cbyte_span_t, unsigned int = 0, bit_scope = bit_scope::byte,
    xor_scheme = xor_scheme::standard, bool = false) -> bitwise_qrk<throw_error_handler>;

namespace bitwise_detail {

template <typename T>
cbyte_span_t as_byte_span(T&& v)
{
    auto sp = std::span{ v };
    static_assert(sizeof(typename decltype(sp)::element_type) == 1, "a span of bytes is expected");
    return { reinterpret_cast<const unsigned char*>(sp.data()), sp.size() };
}

}

template <SpanConvertible KT>
auto xor_key(KT&& key, xor_scheme scheme = xor_scheme::standard, bool null_preserving = false)
{
    return bitwise_qrk<>{ bitwise_op::xor_key, bitwise_detail::as_byte_span(std::forward<KT>(key)), 0,
        bit_scope::byte, scheme, null_preserving };
}

template <SpanConvertible KT>
auto and_key(KT&& key) { return bitwise_qrk<>{ bitwise_op::and_key, bitwise_detail::as_byte_span(std::forward<KT>(key)) }; }

template <SpanConvertible KT>
auto or_key(KT&& key) { return bitwise_qrk<>{ bitwise_op::or_key, bitwise_detail::as_byte_span(std::forward<KT>(key)) }; }

template <SpanConvertible KT>
auto add_key(KT&& key) { return bitwise_qrk<>{ bitwise_op::add_key, bitwise_detail::as_byte_span(std::forward<KT>(key)) }; }

template <SpanConvertible KT>
auto sub_key(KT&& key) { return bitwise_qrk<>{ bitwise_op::sub_key, bitwise_detail::as_byte_span(std::forward<KT>(key)) }; }

inline auto not_bits() { return bitwise_qrk<>{ bitwise_op::invert }; }

inline auto shl_bits(unsigned int n, bit_scope scope = bit_scope::byte) { return bitwise_qrk<>{ bitwise_op::shl, {}, n, scope }; }
inline auto shr_bits(unsigned int n, bit_scope scope = bit_scope::byte) { return bitwise_qrk<>{ bitwise_op::shr, {}, n, scope }; }
inline auto rol_bits(unsigned int n, bit_scope scope = bit_scope::byte) { return bitwise_qrk<>{ bitwise_op::rol, {}, n, scope }; }
inline auto ror_bits(unsigned int n, bit_scope scope = bit_scope::byte) { return bitwise_qrk<>{ bitwise_op::ror, {}, n, scope }; }

}

#include "../detail/basic/bitwise_pusher.hpp"

namespace dataforge {

template <IntegralBasedQuark<8> FromQrkT, typename ErrorHandlerT>
struct cvt_resolver<FromQrkT, bitwise_qrk<ErrorHandlerT>>
{
    using type = buffered_puller<bitwise_pusher<ErrorHandlerT, false>>;
};

template <IntegralBasedQuark<8> DestQrkT, typename ErrorHandlerT>
struct cvt_resolver<bitwise_qrk<ErrorHandlerT>, DestQrkT>
{
    using type = buffered_puller<bitwise_pusher<ErrorHandlerT, true>>;
};

}
