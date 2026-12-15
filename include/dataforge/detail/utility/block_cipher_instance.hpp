/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// One instance of a block cipher of basic_block_cipher (its AlgoFactoryT) with its own key,
// one block at a time, bytes in and out. For the constructions that call the cipher directly
// (XTS, CCM, the key wraps, CMAC, the DSTU 7624 modes).

#include <algorithm>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>

#include "dataforge/ciphers/modes.hpp"
#include "concepts.hpp"
#include "data_ops.hpp"

namespace dataforge {

// Allocated with the size the algorithm asks for (some keep the key schedule after the object).
template <class AlgoFactoryT, typename AllocatorT = std::allocator<char>>
class block_cipher_instance
    : public AlgoFactoryT::template apply<block_cipher_instance<AlgoFactoryT, AllocatorT>>::type
    , AllocatorT
{
    using algo_t = typename AlgoFactoryT::template apply<block_cipher_instance>::type;
    using word_type = typename algo_t::word_type;
    static constexpr size_t max_bsz = 128; // up to Threefish-1024
    static constexpr size_t max_wcount = max_bsz * 8 / algo_t::word_size;

    template <typename QrkT>
    block_cipher_instance(QrkT const& q, cbyte_span_t key, size_t bsz, AllocatorT alloc, size_t osz)
        : algo_t{ q }, AllocatorT{ alloc }, object_size_{ osz }, bsz_{ bsz }, wcount_{ bsz * 8 / algo_t::word_size }
    {
        algo_t::expand_key(key);
    }

public:
    // q: the cipher quark (it sets the algorithm parameters), key: the key to expand.
    // The block must be 128 bits, or 64 bits too if allow_64 (CMAC), or any size if any_size (the
    // DSTU 7624 modes of Kalyna: 128, 256, 512 bits).
    template <typename QrkT>
    [[nodiscard]] static block_cipher_instance* create(QrkT const& q, cbyte_span_t key, const char* mode_name,
        bool allow_64 = false, bool any_size = false, AllocatorT alloc = AllocatorT{})
    {
        algo_t zombie{ q };
        const size_t bits = zombie.block_wsize() * algo_t::word_size;
        if (bits > max_bsz * 8) throw std::invalid_argument(std::string{ mode_name } + ": the block is too large");
        if (!any_size && bits != 128 && !(allow_64 && bits == 64)) {
            throw std::invalid_argument(std::string{ mode_name } + (allow_64 ? " requires a 64 or 128-bit block cipher" : " requires a 128-bit block cipher"));
        }
        size_t total_sz = sizeof(block_cipher_instance);
        if constexpr (requires{ zombie.calculate_size(); }) {
            total_sz = (std::max)(total_sz, zombie.calculate_size());
        }
        auto* place = alloc.allocate(total_sz);
        try {
            return new(place) block_cipher_instance{ q, key, bits / 8, std::move(alloc), total_sz };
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
        // the key schedule is not left in the freed memory
        volatile char* p = reinterpret_cast<char*>(this);
        for (size_t i = 0; i < osz; ++i) p[i] = 0;
        alloc.deallocate(reinterpret_cast<char*>(this), osz);
    }

    // the block size in bytes
    size_t block_size() const noexcept { return bsz_; }

    void encrypt_bytes(const unsigned char* in, unsigned char* out)
    {
        word_type win[max_wcount], wout[max_wcount];
        xe_copy<8, algo_t::word_size>(in, bsz_, win);
        algo_t::encrypt_block(win, wout);
        xe_copy<algo_t::word_size, 8>(wout, wcount_, out);
    }

    void decrypt_bytes(const unsigned char* in, unsigned char* out)
    {
        word_type win[max_wcount], wout[max_wcount];
        xe_copy<8, algo_t::word_size>(in, bsz_, win);
        algo_t::decrypt_block(win, wout);
        xe_copy<algo_t::word_size, 8>(wout, wcount_, out);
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
    size_t bsz_;
    size_t wcount_;
};

// shared_ptr to a new instance (destroyed with destroy())
template <class AlgoFactoryT, typename QrkT>
std::shared_ptr<block_cipher_instance<AlgoFactoryT>> make_block_cipher_instance(QrkT const& q, cbyte_span_t key, const char* mode_name,
    bool allow_64 = false, bool any_size = false)
{
    using instance_t = block_cipher_instance<AlgoFactoryT>;
    return std::shared_ptr<instance_t>(instance_t::create(q, key, mode_name, allow_64, any_size), [](instance_t* p) { p->destroy(); });
}

}
