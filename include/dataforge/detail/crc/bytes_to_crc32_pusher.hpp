/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include "crc.hpp"
#include "crc32.hpp"

namespace dataforge {

// The named variants (crc32.hpp: by hardware or slicing-by-8). Each reflects both the input and the
// result or neither, so the register is kept in the result's bit order.
class bytes_to_crc32_pusher : public generic_pusher<void>
{
    crc_detail::crc32_constants const* constants_;
    uint32_t crc_, init_, xorout_;
    bool reflected_;

    template <uint32_t PolynomialV, bool ReflectedV>
    void setup(uint32_t init, uint32_t xorout) noexcept
    {
        constants_ = &crc_detail::crc32_constants_v<PolynomialV, ReflectedV>;
        crc_ = init_ = init; // 0 or all ones: the same reflected
        xorout_ = xorout;
        reflected_ = ReflectedV;
    }

    void input(const void* data, size_t len) noexcept
    {
        auto const* p = static_cast<const unsigned char*>(data);
        crc_ = reflected_ ? crc_detail::crc32_input<true>(*constants_, crc_, p, len)
                          : crc_detail::crc32_input<false>(*constants_, crc_, p, len);
    }

public:
    using input_element_type = unsigned char;
    using output_element_type = uint32_t;

    template <typename SrcTagT>
    bytes_to_crc32_pusher(SrcTagT const&, crc_qrk<crc32_type> const& quark)
    {
        switch (quark.type) {
        case crc32_type::BZIP2:
            setup<0x04C11DB7, false>(0xFFFFFFFF, 0xFFFFFFFF); break;
        case crc32_type::C:
            setup<0x1EDC6F41, true>(0xFFFFFFFF, 0xFFFFFFFF); break;
        case crc32_type::D:
            setup<0xA833982B, true>(0xFFFFFFFF, 0xFFFFFFFF); break;
        case crc32_type::MPEG2:
            setup<0x04C11DB7, false>(0xFFFFFFFF, 0); break;
        case crc32_type::POSIX:
            setup<0x04C11DB7, false>(0, 0xFFFFFFFF); break;
        case crc32_type::Q:
            setup<0x814141AB, false>(0, 0); break;
        case crc32_type::JAMCRC:
            setup<0x04C11DB7, true>(0xFFFFFFFF, 0); break;
        case crc32_type::XFER:
            setup<0x000000AF, false>(0, 0); break;
        case crc32_type::DEFAULT:
        default:
            setup<0x04C11DB7, true>(0xFFFFFFFF, 0xFFFFFFFF); break;
        }
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    inline void push(SpanT ivals, ConsumerT&&)
    {
        input(ivals.data(), ivals.size());
    }

    template <Integral<8> LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT&&)
    {
        input(&ival, 1);
    }

    template <typename ConsumerT>
    void finish(ConsumerT cons)
    {
        cons(crc_ ^ xorout_);
        reset();
    }

    void reset() noexcept { crc_ = init_; }
};

// Any other CRC of the width: byte by byte, its table is built with the pusher
class bytes_to_custom_crc32_pusher
    : public crc_detail::bytes_to_crc_pusher_base<uint32_t>
    , public generic_pusher<void>
{
public:
    template <typename SrcTagT>
    bytes_to_custom_crc32_pusher(SrcTagT const&, crc_custom_qrk<32> const& quark)
    {
        generate_table(quark.polynomial, quark.reflectin, quark.reflectout, quark.init, quark.out);
    }
};

template <typename FromEHT>
struct cvt_resolver<int_qrk<8, FromEHT>, crc_qrk<crc32_type>>
{
    using type = bytes_to_crc32_pusher;
};

template <typename FromEHT>
struct cvt_resolver<int_qrk<8, FromEHT>, crc_custom_qrk<32>>
{
    using type = bytes_to_custom_crc32_pusher;
};

}
