/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// XTS-AES (IEEE 1619-2018, NIST SP 800-38E) for any 128-bit block cipher of basic_block_cipher.
//
//   T = E_K2(tweak): the tweak of a data unit is its 128-bit little-endian sequence number
//   block j of the unit: C_j = E_K1(P_j ^ T_j) ^ T_j, T_{j+1} = T_j * alpha in GF(2^128)
//     (T as a little-endian 128-bit number: shift left by 1, if a bit falls out, xor 0x87 into byte 0)
//   a unit that is not a multiple of 16 bytes ends with ciphertext stealing:
//     CC = enc_{T_{m-1}}(P_{m-1}), C_m = the first b bytes of CC, C_{m-1} = enc_{T_m}(P_m || the rest of CC)
//   decryption: PP = dec_{T_m}(C_{m-1}), P_m = the first b bytes of PP, P_{m-1} = dec_{T_{m-1}}(C_m || the rest of PP)
//
// The stream is one data unit (sector_size 0) or a sequence of units of sector_size bytes (the
// last one can be shorter), the tweak incremented by one for every unit. A unit must be at least
// 16 bytes. Up to 32 bytes of a unit are held back until it is known whether its end needs
// ciphertext stealing.

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>

#include "dataforge/ciphers/modes.hpp"
#include "concepts.hpp"
#include "data_ops.hpp"

namespace dataforge {

namespace xts_detail {

// T * alpha: T is a little-endian 128-bit number
inline void mul_alpha(unsigned char* t) noexcept
{
    unsigned int carry = 0;
    for (size_t i = 0; i < 16; ++i) {
        const unsigned int c = t[i] >> 7;
        t[i] = static_cast<unsigned char>((t[i] << 1) | carry);
        carry = c;
    }
    if (carry) t[0] ^= 0x87;
}

inline void xor16(unsigned char* x, const unsigned char* y) noexcept
{
    for (size_t i = 0; i < 16; ++i) x[i] ^= y[i];
}

// the next tweak: + 1 as a little-endian 128-bit number
inline void increment(unsigned char* t) noexcept
{
    for (size_t i = 0; i < 16 && ++t[i] == 0; ++i);
}

}

// One instance of a block cipher with its own key, bytes in and out. Allocated with the size the
// algorithm asks for (some keep the key schedule after the object).
template <class AlgoFactoryT, typename AllocatorT = std::allocator<char>>
class block_cipher_instance
    : public AlgoFactoryT::template apply<block_cipher_instance<AlgoFactoryT, AllocatorT>>::type
    , AllocatorT
{
    using algo_t = typename AlgoFactoryT::template apply<block_cipher_instance>::type;
    using word_type = typename algo_t::word_type;
    static constexpr size_t bsz = 16;
    static constexpr size_t wcount = bsz * 8 / algo_t::word_size;

    template <typename QrkT>
    block_cipher_instance(QrkT const& q, cbyte_span_t key, AllocatorT alloc, size_t osz)
        : algo_t{ q }, AllocatorT{ alloc }, object_size_{ osz }
    {
        algo_t::expand_key(key);
    }

public:
    // q: the cipher quark (it sets the algorithm parameters), key: the key to expand
    template <typename QrkT>
    [[nodiscard]] static block_cipher_instance* create(QrkT const& q, cbyte_span_t key, const char* mode_name, AllocatorT alloc = AllocatorT{})
    {
        algo_t zombie{ q };
        if (zombie.block_wsize() * algo_t::word_size != bsz * 8) {
            throw std::invalid_argument(std::string{ mode_name } + " requires a 128-bit block cipher");
        }
        size_t total_sz = sizeof(block_cipher_instance);
        if constexpr (requires{ zombie.calculate_size(); }) {
            total_sz = (std::max)(total_sz, zombie.calculate_size());
        }
        auto* place = alloc.allocate(total_sz);
        try {
            return new(place) block_cipher_instance{ q, key, std::move(alloc), total_sz };
        } catch (...) {
            alloc.deallocate(place, total_sz);
            throw;
        }
    }

    void destroy() noexcept
    {
        size_t osz = object_size_;
        AllocatorT alloc = std::move(static_cast<AllocatorT&>(*this));
        this->~block_cipher_instance();
        alloc.deallocate(reinterpret_cast<char*>(this), osz);
    }

    void encrypt_bytes(const unsigned char* in, unsigned char* out)
    {
        word_type win[wcount], wout[wcount];
        xe_copy<8, algo_t::word_size>(in, bsz, win);
        algo_t::encrypt_block(win, wout);
        xe_copy<algo_t::word_size, 8>(wout, wcount, out);
    }

    void decrypt_bytes(const unsigned char* in, unsigned char* out)
    {
        word_type win[wcount], wout[wcount];
        xe_copy<8, algo_t::word_size>(in, bsz, win);
        algo_t::decrypt_block(win, wout);
        xe_copy<algo_t::word_size, 8>(wout, wcount, out);
    }

private:
    template <size_t SrcBitC, size_t DestBitC, typename SrcT, typename T>
    void xe_copy(SrcT const* src, size_t n, T* dest)
    {
        if (algo_t::cipher_endianness() == std::endian::little) {
            le_copy<SrcBitC, DestBitC>(src, n, dest);
        } else {
            be_copy<SrcBitC, DestBitC>(src, n, dest);
        }
    }

    size_t object_size_;
};

// The XTS converter: push and pull, encryption (DecryptV false) or decryption.
template <class AlgoFactoryT, typename ErrorHandlerT, bool DecryptV>
class xts_converter : public generic_pusher<ErrorHandlerT>
{
    using instance_t = block_cipher_instance<AlgoFactoryT>;

    struct destroyer
    {
        void operator()(instance_t* p) const noexcept { p->destroy(); }
    };

    template <typename SrcQrkT, typename DestQrkT>
    static auto const& cipher_quark(SrcQrkT const& src, DestQrkT const& dest)
    {
        if constexpr (DecryptV) return src; else return dest;
    }

    static constexpr const char* short_unit_error = "xts: a data unit must be at least 16 bytes";

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename SrcQrkT, typename DestQrkT>
    xts_converter(SrcQrkT const& src, DestQrkT const& dest)
        : generic_pusher<ErrorHandlerT>{ cipher_quark(src, dest) }
    {
        auto const& q = cipher_quark(src, dest);
        xts_mode const& m = q.mode;
        if (m.tweak_size != 16) throw std::invalid_argument("xts: wrong tweak size, 16 bytes expected");
        if (m.key2.size() != q.key.size()) throw std::invalid_argument("xts: the two keys must be of the same size");
        // Key1 and Key2 must differ (IEEE 1619-2018; the FIPS 140 implementation guidance for SP 800-38E)
        if (std::equal(q.key.begin(), q.key.end(), m.key2.begin())) throw std::invalid_argument("xts: the two keys must differ");
        if (m.sector_size && m.sector_size < 16) throw std::invalid_argument("xts: the sector size must be at least 16 bytes");
        data_cipher_.reset(instance_t::create(q, q.key, "xts"), destroyer{});
        tweak_cipher_.reset(instance_t::create(q, m.key2, "xts"), destroyer{});
        std::memcpy(tweak0_, m.tweak.data(), 16);
        sector_size_ = m.sector_size;
        reset();
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT&& cons)
    {
        auto data = span_cast<const unsigned char>(ivals);
        while (!data.empty()) {
            const size_t k = (std::min)(data.size(), size_t{ 16 });
            feed(data.first(k));
            data = data.subspan(k);
            if (on_) {
                cons(std::span<const unsigned char>{ out_, on_ });
                on_ = 0;
            }
        }
    }

    template <Integral<8> LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT&& cons)
    {
        push(std::span{ &ival, 1 }, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    void finish(ConsumerT&& cons)
    {
        const bool ok = end_unit();
        if (ok && on_) cons(std::span<const unsigned char>{ out_, on_ });
        reset();
        if (!ok) this->on_error(short_unit_error, *this);
    }

    template <typename ProviderT>
    std::span<const output_element_type> pull(std::span<const input_element_type>& input, ProviderT p)
    {
        on_ = 0;
        while (!done_) {
            if (input.empty()) {
                input = span_cast<const input_element_type>(p());
                if (input.empty()) {
                    done_ = true;
                    if (!end_unit()) this->on_error(short_unit_error, *this);
                    return { out_, on_ };
                }
            }
            const size_t k = (std::min)(input.size(), size_t{ 16 });
            feed(input.first(k));
            input = input.subspan(k);
            if (on_) return { out_, on_ };
        }
        return {};
    }

    void reset() noexcept
    {
        std::memcpy(tweak_, tweak0_, 16);
        pn_ = 0;
        unit_pos_ = 0;
        on_ = 0;
        unit_started_ = false;
        done_ = false;
    }

private:
    // at most 16 bytes: produces at most 48 bytes of output into out_
    void feed(std::span<const unsigned char> data)
    {
        while (!data.empty()) {
            if (!unit_started_) start_unit();
            size_t k = data.size();
            if (sector_size_) k = (std::min)(k, sector_size_ - unit_pos_);
            for (size_t i = 0; i < k; ++i) {
                if (pn_ == 32) { // the first held block is not among the last two of the unit
                    process(pend_, out_ + on_, t_);
                    xts_detail::mul_alpha(t_);
                    on_ += 16;
                    std::memmove(pend_, pend_ + 16, 16);
                    pn_ = 16;
                }
                pend_[pn_++] = data[i];
            }
            unit_pos_ += k;
            data = data.subspan(k);
            if (sector_size_ && unit_pos_ == sector_size_) {
                end_unit(); // a whole sector is at least 16 bytes
                xts_detail::increment(tweak_);
            }
        }
    }

    void start_unit()
    {
        tweak_cipher_->encrypt_bytes(tweak_, t_);
        unit_started_ = true;
        unit_pos_ = 0;
        pn_ = 0;
    }

    // the held bytes of the unit (16 to 32 unless the unit is empty); false if the unit is too short
    bool end_unit()
    {
        if (!unit_started_) return true;
        unit_started_ = false;
        const size_t n = pn_;
        pn_ = 0;
        if (n < 16) return false;
        if (n == 16 || n == 32) {
            for (size_t j = 0; j < n; j += 16) {
                process(pend_ + j, out_ + on_, t_);
                xts_detail::mul_alpha(t_);
                on_ += 16;
            }
            return true;
        }
        // ciphertext stealing: pend_ = X_{m-1} (16 bytes) || X_m (b bytes)
        const size_t b = n - 16;
        unsigned char t_next[16];
        std::memcpy(t_next, t_, 16);
        xts_detail::mul_alpha(t_next);
        unsigned char cc[16], pp[16];
        // encryption: CC = enc_{T_{m-1}}(P_{m-1}); decryption: PP = dec_{T_m}(C_{m-1})
        process(pend_, cc, DecryptV ? t_next : t_);
        std::memcpy(pp, pend_ + 16, b);
        std::memcpy(pp + b, cc + b, 16 - b);
        process(pp, out_ + on_, DecryptV ? t_ : t_next);
        std::memcpy(out_ + on_ + 16, cc, b);
        on_ += n;
        return true;
    }

    void process(const unsigned char* in, unsigned char* out, const unsigned char* t)
    {
        unsigned char x[16];
        std::memcpy(x, in, 16);
        xts_detail::xor16(x, t);
        if constexpr (DecryptV) data_cipher_->decrypt_bytes(x, out);
        else data_cipher_->encrypt_bytes(x, out);
        xts_detail::xor16(out, t);
    }

    std::shared_ptr<instance_t> data_cipher_, tweak_cipher_;
    unsigned char tweak0_[16], tweak_[16]; // the tweak of the first unit, of the current unit
    unsigned char t_[16];                   // T_j of the next block of the unit
    unsigned char pend_[32];                // the held bytes of the unit
    unsigned char out_[64];
    size_t sector_size_ = 0;
    size_t unit_pos_ = 0;                   // bytes of the current unit seen
    size_t pn_ = 0, on_ = 0;
    bool unit_started_ = false;
    bool done_ = false;
};

template <class AlgoFactoryT, typename ErrorHandlerT>
using xts_encrypter = xts_converter<AlgoFactoryT, ErrorHandlerT, false>;

template <class AlgoFactoryT, typename ErrorHandlerT>
using xts_decrypter = xts_converter<AlgoFactoryT, ErrorHandlerT, true>;

}
