/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// CTR-ACPKM (R 1323565.1.017-2018, RFC 8645 section 6.2.2) as a streaming converter for Kuznyechik and
// Magma (ctr_acpkm_mode, see modes.hpp):
//
//   the counter starts at IV || 0..0 and is incremented (big-endian, the whole block) for every block;
//   gamma block = E_K(counter); after section_size bytes the key becomes E_K(D_1) || ... || E_K(D_J),
//   D = 80 81 ... 9f (two Kuznyechik blocks, four Magma blocks), and the counter runs on.
//
// Constant memory, any chunking: the key changes when the first byte of a new section is processed,
// wherever it falls in the pushed data. The key and the IV are copied when the converter is made; the
// key schedule is replaced in place and the intermediate keys are wiped. Encryption and decryption
// are the same xor. The functionality, not the constant time, is the goal (see the README).

#include <algorithm>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>

#include "dataforge/ciphers/modes.hpp"
#include "concepts.hpp"
#include "data_ops.hpp"
#include "block_cipher_instance.hpp"

namespace dataforge {

namespace ctr_acpkm_mode_detail {

inline constexpr unsigned char d[32] = {
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
};

inline void wipe(void* p, size_t n) noexcept
{
    volatile unsigned char* v = static_cast<volatile unsigned char*>(p);
    for (size_t i = 0; i < n; ++i) v[i] = 0;
}

}

// DecryptV only tells which of the two quarks is the cipher one: the transform is the same.
template <class AlgoFactoryT, typename ErrorHandlerT, bool DecryptV>
class ctr_acpkm_converter : public generic_pusher<ErrorHandlerT>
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

    static constexpr size_t key_size = 32;
    static constexpr size_t out_size = 512;

public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename SrcQrkT, typename DestQrkT>
    ctr_acpkm_converter(SrcQrkT const& src, DestQrkT const& dest)
        : generic_pusher<ErrorHandlerT>{ cipher_quark(src, dest) }
    {
        auto const& q = cipher_quark(src, dest);
        ctr_acpkm_mode const& m = q.mode;
        if (q.key.size() != key_size) throw std::invalid_argument("ctr_acpkm: the key must be 32 bytes");
        cipher_.reset(instance_t::create(q, q.key, "ctr_acpkm", true), destroyer{});
        n_ = cipher_->block_size();
        if (m.iv.size() != n_ / 2) throw std::invalid_argument("ctr_acpkm: wrong IV size, " + std::to_string(n_ / 2) + " bytes expected");
        section_ = m.section_size ? m.section_size : (n_ == 16 ? 4096 : 1024);
        if (section_ % n_) throw std::invalid_argument("ctr_acpkm: the section size must be a multiple of " + std::to_string(n_) + " bytes");
        std::memcpy(key0_, q.key.data(), key_size);
        std::memcpy(iv_, m.iv.data(), n_ / 2);
        reset();
    }

    ctr_acpkm_converter(ctr_acpkm_converter const&) = default;
    ctr_acpkm_converter& operator=(ctr_acpkm_converter const&) = default;

    ~ctr_acpkm_converter()
    {
        ctr_acpkm_mode_detail::wipe(key0_, sizeof key0_);
        ctr_acpkm_mode_detail::wipe(gamma_, sizeof gamma_);
        ctr_acpkm_mode_detail::wipe(out_, sizeof out_);
    }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT&& cons)
    {
        auto data = span_cast<const unsigned char>(ivals);
        while (!data.empty()) {
            const size_t k = (std::min)(data.size(), out_size);
            process(data.first(k));
            data = data.subspan(k);
            cons(std::span<const unsigned char>{ out_, k });
        }
    }

    template <Integral<8> LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT&& cons)
    {
        push(std::span{ &ival, 1 }, std::forward<ConsumerT>(cons));
    }

    template <typename ConsumerT>
    void finish(ConsumerT&&)
    {
        reset();
    }

    template <typename ProviderT>
    std::span<const output_element_type> pull(std::span<const input_element_type>& input, ProviderT p)
    {
        if (done_) return {};
        if (input.empty()) {
            input = span_cast<const input_element_type>(p());
            if (input.empty()) {
                done_ = true;
                return {};
            }
        }
        const size_t k = (std::min)(input.size(), out_size);
        process(input.first(k));
        input = input.subspan(k);
        return { out_, k };
    }

    void reset()
    {
        if (rekeyed_) {
            cipher_->expand_key(std::span<const unsigned char>{ key0_, key_size });
            rekeyed_ = false;
        }
        std::memset(counter_, 0, sizeof counter_);
        std::memcpy(counter_, iv_, n_ / 2);
        gpos_ = n_;
        spos_ = 0;
        done_ = false;
    }

private:
    // at most out_size bytes into out_
    void process(std::span<const unsigned char> data)
    {
        for (size_t i = 0; i < data.size(); ++i) {
            if (gpos_ == n_) next_gamma();
            out_[i] = static_cast<unsigned char>(data[i] ^ gamma_[gpos_++]);
        }
    }

    void next_gamma()
    {
        if (spos_ == section_) {
            next_key();
            spos_ = 0;
        }
        cipher_->encrypt_bytes(counter_, gamma_);
        for (size_t i = n_; i > 0 && ++counter_[i - 1] == 0; --i);
        gpos_ = 0;
        spos_ += n_;
    }

    // K' = E_K(D_1) || ... || E_K(D_J)
    void next_key()
    {
        unsigned char k[key_size];
        for (size_t j = 0; j < key_size; j += n_) cipher_->encrypt_bytes(ctr_acpkm_mode_detail::d + j, k + j);
        cipher_->expand_key(std::span<const unsigned char>{ k, key_size });
        ctr_acpkm_mode_detail::wipe(k, sizeof k);
        rekeyed_ = true;
    }

    std::shared_ptr<instance_t> cipher_;
    unsigned char key0_[key_size];      // the key of the first section (for reset)
    unsigned char iv_[8];
    unsigned char counter_[16];
    unsigned char gamma_[16];
    unsigned char out_[out_size];
    size_t n_ = 16;                     // the block size
    size_t section_ = 0;
    size_t gpos_ = 0;                   // the used bytes of gamma_
    size_t spos_ = 0;                   // the bytes of gamma made in the current section
    bool rekeyed_ = false;
    bool done_ = false;
};

template <class AlgoFactoryT, typename ErrorHandlerT>
using ctr_acpkm_encrypter = ctr_acpkm_converter<AlgoFactoryT, ErrorHandlerT, false>;

template <class AlgoFactoryT, typename ErrorHandlerT>
using ctr_acpkm_decrypter = ctr_acpkm_converter<AlgoFactoryT, ErrorHandlerT, true>;

}
