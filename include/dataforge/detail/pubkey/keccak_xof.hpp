/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// SHA3-256, SHA3-512, SHAKE128 and SHAKE256 as the functions of ML-KEM and ML-DSA use them: absorb, then squeeze
// any number of bytes in pieces (the rejection sampling does not know how many it needs).

#include <cstdint>
#include <span>
#include <vector>

#include "../hashes/sha3.hpp"

namespace dataforge::keccak_xof_detail {

class keccak : sha3_detail::keccak_ctx<24>
{
public:
    // SHAKE128: keccak(128, 0x1f); SHAKE256: keccak(256, 0x1f); SHA3-256: keccak(256, 0x06); SHA3-512: keccak(512, 0x06)
    keccak(size_t security_bits, uint_least8_t pad) : keccak_ctx{ security_bits, 0, pad } {}

    keccak& absorb(std::span<const unsigned char> data)
    {
        if (!data.empty()) input(data.data(), data.size());
        return *this;
    }

    keccak& absorb(unsigned char b) { return absorb(std::span<const unsigned char>{ &b, 1 }); }

    void squeeze(unsigned char* out, size_t n)
    {
        if (!squeezing_) {
            finalize(); // the padding; the output is read from the state below
            squeezing_ = true;
            pos_ = 0;
        }
        for (size_t i = 0; i < n; ++i) {
            if (pos_ == block_size_) {
                permute();
                pos_ = 0;
            }
            out[i] = static_cast<unsigned char>(hash_[pos_ / 8] >> (8 * (pos_ % 8)));
            ++pos_;
        }
    }

    std::vector<unsigned char> squeeze(size_t n)
    {
        std::vector<unsigned char> o(n);
        squeeze(o.data(), n);
        return o;
    }

private:
    bool squeezing_ = false;
    size_t pos_ = 0;
};

inline keccak shake128() { return keccak{ 128, 0x1f }; }
inline keccak shake256() { return keccak{ 256, 0x1f }; }
inline keccak sha3_256() { return keccak{ 256, 0x06 }; }
inline keccak sha3_512() { return keccak{ 512, 0x06 }; }

}
