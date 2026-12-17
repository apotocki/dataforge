/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

#include <algorithm>
#include <cstring>
#include <span>
#include <type_traits>

#include "../quarks.hpp"
#include "digest_generic_pusher.hpp"

namespace dataforge {

template <typename HashQrkT> struct hmac_qrk;

namespace hmac_detail {

template <typename HashQrkT>
struct hash_traits
{
    using pusher_type = typename cvt_resolver<int_qrk<8, void>, HashQrkT>::type;
    static_assert(requires { typename pusher_type::impl_type; },
        "hmac: this hash is not supported (MD6 has its own converter)");
    using impl_type = typename pusher_type::impl_type;
};

// the hash implementation made from its quark (some take parameters from it: the sizes of
// SHA-3, Streebog and Tiger, the S-boxes of GOST, the salt of BLAKE)
template <typename ImplT, typename HashQrkT>
ImplT make_hash(HashQrkT const& q)
{
    if constexpr (std::is_constructible_v<ImplT, HashQrkT const&>) return ImplT{ q };
    else return ImplT{};
}

// the block size of the hash in bytes (B in RFC 2104); the rate for SHA-3
template <typename ImplT>
size_t block_size(ImplT const& impl)
{
    if constexpr (requires { std::integral_constant<size_t, ImplT::block_size>{}; }) return ImplT::block_size;
    else return impl.rate();
}

// finalize the hash and write its digest as bytes (the order the digest pusher outputs it)
template <typename ImplT>
size_t take_digest(ImplT& impl, unsigned char* out)
{
    impl.finalize();
    constexpr size_t wbits = ImplT::digest_word_bit_count;
    constexpr size_t wbytes = wbits / 8;
    auto words = impl.digest_span();
    const size_t len = static_cast<size_t>(impl.digest_length());
    for (size_t i = 0; i < len; ++i) {
        auto w = words[i / wbytes];
        if constexpr (ImplT::digest_endianness() == std::endian::big) {
            out[i] = static_cast<unsigned char>(w >> (wbits - 8 * (1 + i % wbytes)));
        } else {
            out[i] = static_cast<unsigned char>(w >> (8 * (i % wbytes)));
        }
    }
    return len;
}

// HMAC(K, m) = H((K' ^ opad) || H((K' ^ ipad) || m)), K' = K, or H(K) if K is longer than the
// block, padded with zeros to the block. Has the interface of a hash implementation, so the
// digest pusher wraps it as it wraps the hashes (push, pull, reset).
template <typename HashQrkT>
class hmac_impl
{
    using hash_t = typename hash_traits<HashQrkT>::impl_type;
    static_assert(std::is_copy_constructible_v<hash_t> && std::is_copy_assignable_v<hash_t>);

    static constexpr size_t max_block_size = 200; // SHA3-224: 144; SHA-512, BLAKE-512: 128
    static constexpr size_t max_digest_size = 128;

public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit hmac_impl(hmac_qrk<HashQrkT> const& q)
        : inner_init_{ make_hash<hash_t>(q.hash) }
        , outer_init_{ inner_init_ }
        , inner_{ inner_init_ }
    {
        if constexpr (requires { HashQrkT::is_xof; }) {
            static_assert(!HashQrkT::is_xof, "hmac: an extendable-output function (SHAKE) is not a hash for HMAC");
        }
        const size_t bsize = block_size(inner_init_);
        assert(bsize <= max_block_size);

        unsigned char k[max_block_size] = {};
        if (q.key.size() > bsize) {
            hash_t h{ inner_init_ };
            h.input(q.key.data(), q.key.size());
            take_digest(h, k);
        } else if (!q.key.empty()) {
            std::memcpy(k, q.key.data(), q.key.size());
        }

        unsigned char pad[max_block_size] = {};
        for (size_t i = 0; i < bsize; ++i) pad[i] = k[i] ^ 0x36u;
        inner_init_.input(pad, bsize);
        for (size_t i = 0; i < bsize; ++i) pad[i] = k[i] ^ 0x5cu;
        outer_init_.input(pad, bsize);
        std::fill(std::begin(k), std::end(k), static_cast<unsigned char>(0));
        std::fill(std::begin(pad), std::end(pad), static_cast<unsigned char>(0));

        inner_ = inner_init_;
        digest_size_ = static_cast<size_t>(inner_.digest_length());
        assert(digest_size_ <= max_digest_size);
    }

    size_t digest_length() const noexcept { return digest_size_; }

    std::span<digest_word_type> digest_span() noexcept { return { tag_, digest_size_ }; }

    void input(const void* data, size_t len) { inner_.input(data, len); }

    void finalize()
    {
        unsigned char inner_digest[max_digest_size];
        const size_t n = take_digest(inner_, inner_digest);
        hash_t outer{ outer_init_ };
        outer.input(inner_digest, n);
        take_digest(outer, tag_);
    }

    void reset() { inner_ = inner_init_; }

private:
    hash_t inner_init_; // the hash after K' ^ ipad
    hash_t outer_init_; // the hash after K' ^ opad
    hash_t inner_;      // the running inner hash
    size_t digest_size_;
    unsigned char tag_[max_digest_size];
};

}}
