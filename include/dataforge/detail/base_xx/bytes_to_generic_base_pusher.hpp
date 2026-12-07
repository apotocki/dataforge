/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <vector>

namespace dataforge {

// Bytes to a base of the alphabet's size (base58, ...): the bytes are one big-endian number written in that base, the
// leading zero bytes as the alphabet's first character each. The number is accumulated as it comes (not at finish), so
// the quadratic work goes along with the input: a caller reading it in parts sees the work progress and can stop it
// between the parts. The value is kept as little-endian limbs in base radix_ = B^limb_digits_ (the largest power of the
// base B not above 2^30), the input taken 4 bytes at a time: limb * 2^32 + carry stays below 2^63.
template <std::integral BufferElementT, std::integral DblBufferElementT>
class bytes_to_generic_base_pusher : public generic_pusher<void>
{
    static_assert(sizeof(BufferElementT) == 4 && sizeof(DblBufferElementT) == 8, "limbs of 32 bits with 64-bit arithmetic");

protected:
    const std::span<const char> alphabet;
    std::vector<BufferElementT> limbs_;   // the value so far, the least significant limb first
    DblBufferElementT radix_;
    uint_least8_t limb_digits_;
    uint_least8_t pending_count_ : 3;     // bytes in pending_, not yet in limbs_
    uint_least8_t head_state : 1;
    BufferElementT pending_;

    void mul_add(DblBufferElementT mult, DblBufferElementT carry)
    {
        for (auto& limb : limbs_) {
            DblBufferElementT t = static_cast<DblBufferElementT>(limb) * mult + carry;
            limb = static_cast<BufferElementT>(t % radix_);
            carry = t / radix_;
        }
        while (carry) {
            limbs_.push_back(static_cast<BufferElementT>(carry % radix_));
            carry /= radix_;
        }
    }

public:
    using input_element_type = unsigned char;
    using output_element_type = char;

    template <IntegralBasedQuark<8> SrcTagT, typename ErrorHandlerT>
    bytes_to_generic_base_pusher(SrcTagT const&, base_qrk<ErrorHandlerT> const& desttag)
        : alphabet{ desttag.alphabet }, radix_{ 1 }, limb_digits_{ 0 }, pending_count_{ 0 }, head_state{ 1 }, pending_{ 0 }
    {
        DblBufferElementT const base = alphabet.size();
        while (radix_ * base <= (DblBufferElementT{ 1 } << 30)) {
            radix_ *= base;
            ++limb_digits_;
        }
    }

    inline void push_element(unsigned char e)
    {
        pending_ = (pending_ << 8) | e;
        if (++pending_count_ == 4) {
            mul_add(DblBufferElementT{ 1 } << 32, pending_);
            pending_ = 0;
            pending_count_ = 0;
        }
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ispan, ConsumerT cons)
    {
        auto ivals = std::span{ ispan.data(), ispan.size() }; // to ensure subspan availability
        if (head_state) {
            while (!ivals.empty() && !ivals.front()) {
                cons(alphabet.front());
                ivals = ivals.subspan(1);
            }
            if (ivals.empty()) return;
            head_state = 0;
        }
        for (auto ival : ivals) {
            push_element(static_cast<unsigned char>(ival));
        }
    }

    template <std::integral LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT cons)
    {
        if (head_state) {
            if (!ival) {
                cons(alphabet.front());
                return;
            } else {
                head_state = 0;
            }
        }
        push_element(static_cast<unsigned char>(ival));
    }

    template <typename ConsumerT>
    void finish(ConsumerT cons)
    {
        if (pending_count_) {
            mul_add(DblBufferElementT{ 1 } << (8 * pending_count_), pending_);
        }
        // the digits, the most significant first: the top limb without its leading zeros, the others in full
        DblBufferElementT const base = alphabet.size();
        std::vector<char> digits;
        for (size_t i = 0; i < limbs_.size(); ++i) {
            BufferElementT limb = limbs_[i];
            bool const top = i + 1 == limbs_.size();
            for (uint_least8_t d = 0; d < limb_digits_ && (!top || limb); ++d) {
                digits.push_back(static_cast<char>(limb % base));
                limb = static_cast<BufferElementT>(limb / base);
            }
        }
        for (auto rit = digits.rbegin(), reit = digits.rend(); rit != reit; ++rit) {
            cons(alphabet[static_cast<unsigned char>(*rit)]);
        }

        reset();
    }

    void reset()
    {
        limbs_.clear();
        pending_ = 0;
        pending_count_ = 0;
        head_state = 1;
    }
};

template <typename FromEHT, typename ToEHT>
struct cvt_resolver<int_qrk<8, FromEHT>, base_qrk<ToEHT>>
{
    using type = buffered_puller<bytes_to_generic_base_pusher<uint_least32_t, uint_least64_t>>;
    //using type = byte_to_generic_base_pusher<uint_least16_t, uint_least32_t>;
    //using type = byte_to_generic_base_pusher<uint_least8_t, uint_least16_t>;
};

}
