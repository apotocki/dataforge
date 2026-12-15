/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <vector>

#include "../quarks.hpp"
#include "../progress.hpp"
#include "hmac.hpp"

namespace dataforge::kdf_detail {

template <typename HashQrkT>
using prf_t = hmac_detail::hmac_impl<HashQrkT>;

// the digest size of the hash (hLen, HashLen)
template <typename HashQrkT>
size_t digest_size(HashQrkT const& hash)
{
    using impl_t = typename hmac_detail::hash_traits<HashQrkT>::impl_type;
    return static_cast<size_t>(hmac_detail::make_hash<impl_t>(hash).digest_length());
}

inline void secure_zero(void* p, size_t n) noexcept
{
    volatile unsigned char* v = static_cast<volatile unsigned char*>(p);
    while (n--) *v++ = 0;
}

// PBKDF2 (RFC 8018 section 5.2) with HMAC over the hash as the PRF
template <typename HashQrkT>
void pbkdf2_check(HashQrkT const& hash, uint_least64_t iterations, size_t size)
{
    if (!iterations) throw std::invalid_argument("pbkdf2: the iteration count must be at least 1");
    if (!size) throw std::invalid_argument("pbkdf2: the key size must be positive");
    // dkLen <= (2^32 - 1) * hLen
    if (size / digest_size(hash) >= 0xffffffffull) throw std::invalid_argument("pbkdf2: the key is too long");
}

// progress: a step per iteration (the HMAC calls), total = the blocks of the key * iterations
template <typename HashQrkT>
std::vector<unsigned char> pbkdf2(HashQrkT const& hash, cbyte_span_t password, cbyte_span_t salt, uint_least64_t iterations, size_t size,
    progress_callback const& progress = {})
{
    pbkdf2_check(hash, iterations, size);
    prf_t<HashQrkT> prf{ hmac_qrk<HashQrkT>{ hash, password } };
    const size_t hlen = prf.digest_length();

    std::vector<unsigned char> result(size);
    unsigned char u[128], t[128];
    progress_detail::reporter pr{ progress, static_cast<uint_least64_t>((size + hlen - 1) / hlen) * iterations };
    try {
        unsigned char* out = result.data();
        for (uint_least32_t block = 1; size; ++block) {
            // U_1 = PRF(P, S || INT(i))
            const unsigned char be[4] = {
                static_cast<unsigned char>(block >> 24), static_cast<unsigned char>(block >> 16),
                static_cast<unsigned char>(block >> 8), static_cast<unsigned char>(block) };
            prf.reset();
            prf.input(salt.data(), salt.size());
            prf.input(be, 4);
            prf.finalize();
            std::memcpy(u, prf.digest_span().data(), hlen);
            std::memcpy(t, u, hlen);
            pr.advance();
            // U_j = PRF(P, U_{j-1}), T_i = U_1 ^ ... ^ U_c
            for (uint_least64_t j = 1; j < iterations; ++j) {
                prf.reset();
                prf.input(u, hlen);
                prf.finalize();
                std::memcpy(u, prf.digest_span().data(), hlen);
                for (size_t k = 0; k < hlen; ++k) t[k] ^= u[k];
                pr.advance();
            }
            const size_t n = (std::min)(size, hlen);
            std::memcpy(out, t, n);
            out += n;
            size -= n;
        }
    } catch (...) {
        secure_zero(u, sizeof u);
        secure_zero(t, sizeof t);
        secure_zero(result.data(), result.size());
        throw;
    }
    secure_zero(u, sizeof u);
    secure_zero(t, sizeof t);
    return result;
}

// HKDF (RFC 5869) with HMAC over the hash
template <typename HashQrkT>
void hkdf_check(HashQrkT const& hash, size_t size)
{
    if (!size) throw std::invalid_argument("hkdf: the key size must be positive");
    if (size > 255 * digest_size(hash)) throw std::invalid_argument("hkdf: the key is too long, 255 digests at most");
}

// PRK = HMAC(salt, IKM); an empty salt is HashLen zeros, the same HMAC key as an empty one
template <typename HashQrkT>
std::vector<unsigned char> hkdf_extract(HashQrkT const& hash, cbyte_span_t ikm, cbyte_span_t salt)
{
    prf_t<HashQrkT> prf{ hmac_qrk<HashQrkT>{ hash, salt } };
    prf.input(ikm.data(), ikm.size());
    prf.finalize();
    auto d = prf.digest_span();
    return std::vector<unsigned char>(d.begin(), d.end());
}

// OKM = T(1) || T(2) || ..., T(i) = HMAC(PRK, T(i-1) || info || i), first `size` bytes
template <typename HashQrkT>
std::vector<unsigned char> hkdf_expand(HashQrkT const& hash, cbyte_span_t prk, cbyte_span_t info, size_t size)
{
    hkdf_check(hash, size);
    prf_t<HashQrkT> prf{ hmac_qrk<HashQrkT>{ hash, prk } };
    const size_t hlen = prf.digest_length();
    std::vector<unsigned char> result(size);
    unsigned char* out = result.data();
    for (unsigned int i = 1; size; ++i) {
        prf.reset();
        if (i > 1) prf.input(out - hlen, hlen);
        prf.input(info.data(), info.size());
        const unsigned char c = static_cast<unsigned char>(i);
        prf.input(&c, 1);
        prf.finalize();
        const size_t n = (std::min)(size, hlen);
        std::memcpy(out, prf.digest_span().data(), n);
        out += n;
        size -= n;
    }
    return result;
}

template <typename HashQrkT>
std::vector<unsigned char> hkdf(HashQrkT const& hash, cbyte_span_t ikm, cbyte_span_t salt, cbyte_span_t info, size_t size)
{
    hkdf_check(hash, size);
    auto prk = hkdf_extract(hash, ikm, salt);
    auto r = hkdf_expand(hash, prk, info, size);
    secure_zero(prk.data(), prk.size());
    return r;
}

// KDF2 and KDF3 of ANSI X9.44 (KDF2 is also the KDF of ANSI X9.63, ISO 18033-2 and SEC 1):
// T = Hash(Z || counter || info) (KDF2) or Hash(counter || Z || info) (KDF3), the counter a 32-bit big-endian
// number from 1, the outputs concatenated and cut to the size
template <typename HashQrkT>
std::vector<unsigned char> x9_kdf(HashQrkT const& hash, cbyte_span_t z, cbyte_span_t info, size_t size, bool counter_first)
{
    using impl_t = typename hmac_detail::hash_traits<HashQrkT>::impl_type;
    if (!size) throw std::invalid_argument("kdf: the key size must be positive");
    const size_t hlen = digest_size(hash);
    if ((size + hlen - 1) / hlen > 0xffffffffull) throw std::invalid_argument("kdf: the key is too long");
    std::vector<unsigned char> result;
    result.reserve(size + hlen);
    unsigned char d[128];
    for (uint_least32_t counter = 1; result.size() < size; ++counter) {
        const unsigned char c[4] = { static_cast<unsigned char>(counter >> 24), static_cast<unsigned char>(counter >> 16),
            static_cast<unsigned char>(counter >> 8), static_cast<unsigned char>(counter) };
        impl_t h = hmac_detail::make_hash<impl_t>(hash);
        if (counter_first) h.input(c, 4);
        if (!z.empty()) h.input(z.data(), z.size());
        if (!counter_first) h.input(c, 4);
        if (!info.empty()) h.input(info.data(), info.size());
        const size_t n = hmac_detail::take_digest(h, d);
        result.insert(result.end(), d, d + n);
    }
    secure_zero(d, sizeof d);
    result.resize(size);
    return result;
}

// The converter of the KDF quarks: the input (the password, IKM or PRK) is collected, the key
// is derived and output by finish(). The parameters are checked when the converter is made, and the
// span parameters (salt, info) are copied then: the caller's buffers needn't outlive the construction.
template <typename QrkT>
class kdf_converter
{
public:
    using input_element_type = unsigned char;
    using output_element_type = unsigned char;

    template <typename SrcQrkT>
    kdf_converter(SrcQrkT const&, QrkT const& q)
        : q_{ q }
    {
        q_.check();
        auto ps = q_.param_spans();
        params_.resize(ps.size());
        for (size_t i = 0; i < ps.size(); ++i) params_[i].assign(ps[i]->begin(), ps[i]->end());
        repoint();
    }

    kdf_converter(kdf_converter const& o)
        : q_{ o.q_ }, params_{ o.params_ }, secret_{ o.secret_ }
    {
        repoint();
    }

    kdf_converter& operator=(kdf_converter const& o)
    {
        if (this != &o) {
            wipe();
            q_ = o.q_;
            params_ = o.params_;
            secret_ = o.secret_;
            repoint();
        }
        return *this;
    }

    kdf_converter(kdf_converter&&) = default; // the moved buffers keep their addresses
    kdf_converter& operator=(kdf_converter&&) = default;

    ~kdf_converter() { wipe(); }

    template <CompatibleSpan<char> SpanT, typename ConsumerT>
    void push(SpanT ivals, ConsumerT&&)
    {
        auto data = span_cast<const unsigned char>(ivals);
        secret_.insert(secret_.end(), data.begin(), data.end());
    }

    template <Integral<8> LEIT, typename ConsumerT>
    void push(const LEIT ival, ConsumerT&&)
    {
        secret_.push_back(static_cast<unsigned char>(ival));
    }

    template <typename ConsumerT>
    void finish(ConsumerT&& cons)
    {
        auto key = q_.derive(secret_);
        wipe();
        cons(std::span<const unsigned char>{ key.data(), key.size() });
        secure_zero(key.data(), key.size());
    }

    void reset() { wipe(); }

private:
    // the quark's spans refer to the own copies
    void repoint() noexcept
    {
        auto ps = q_.param_spans();
        for (size_t i = 0; i < ps.size(); ++i) *ps[i] = cbyte_span_t{ params_[i].data(), params_[i].size() };
    }

    void wipe() noexcept
    {
        if (!secret_.empty()) secure_zero(secret_.data(), secret_.size());
        secret_.clear();
    }

    QrkT q_;
    std::vector<std::vector<unsigned char>> params_;
    std::vector<unsigned char> secret_;
};

}
