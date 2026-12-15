/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The integers of numetron for the public-key algorithms of variable size (RSA, DSA, DH; C++23): bytes to
// integers and back, the digest of a hash quark, pubkey_random as a uniform random bit generator.

#include <cstdint>
#include <limits>
#include <span>
#include <utility>
#include <vector>

#include <numetron/modular.hpp>

#include "../quarks.hpp"
#include "../../hashes/hmac.hpp" // hash_traits, make_hash, take_digest
#include "random.hpp"
#include "../progress.hpp"

namespace dataforge::bigint_detail {

using bigint = numetron::integer;
using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;

inline bigint to_int(cspan b) { return numetron::from_bytes_be<bigint>(b); }

// x as len big-endian bytes (x < 256^len)
inline bytes to_bytes(bigint const& x, size_t len)
{
    bytes o(len);
    numetron::to_bytes_be(x, std::span<unsigned char>{ o });
    return o;
}

inline bytes to_bytes(bigint const& x) { return numetron::to_bytes_be(x); }

inline size_t bytes_of(bigint const& x) { return (numetron::bit_width(x) + 7) / 8; }

// the digest of the hash quark as bytes
template <typename HashQrkT>
class hasher
{
public:
    using impl_t = typename hmac_detail::hash_traits<HashQrkT>::impl_type;

    explicit hasher(HashQrkT const& q) : h_{ hmac_detail::make_hash<impl_t>(q) }, init_{ h_ }
    {
        if constexpr (requires { HashQrkT::is_xof; }) {
            static_assert(!HashQrkT::is_xof, "an extendable-output function (SHAKE) is not a hash here");
        }
    }

    void input(const void* p, size_t n) { if (n) h_.input(p, n); }
    void reset() { h_ = init_; }
    bytes digest()
    {
        bytes d(128);
        d.resize(hmac_detail::take_digest(h_, d.data()));
        reset();
        return d;
    }

    bytes of(cspan m)
    {
        reset();
        input(m.data(), m.size());
        return digest();
    }

private:
    impl_t h_, init_;
};

// the random numbers of pubkey_random as a uniform random bit generator
struct random_generator
{
    using result_type = uint64_t;
    pubkey_random const& rng;
    static constexpr result_type min() { return 0; }
    static constexpr result_type max() { return (std::numeric_limits<result_type>::max)(); }
    result_type operator()()
    {
        unsigned char b[8];
        pubkey_detail::fill_random(rng, b, 8);
        result_type v = 0;
        for (unsigned char c : b) v = (v << 8) | c;
        return v;
    }
};

// the Jacobi symbol (a / n) of n odd and positive, 0 <= a: 1, -1 or 0 (binary algorithm, quadratic in the size). For a
// prime n it is the Legendre symbol: a^((n - 1) / 2) mod n by Euler's criterion, in a fraction of the time.
inline int jacobi(bigint a, bigint n)
{
    a = a % n;
    int t = 1;
    while (a != 0) {
        size_t s = 0;
        while (!numetron::test_bit(a, s)) ++s;
        if (s) {
            a = a >> static_cast<unsigned>(s);
            const bool n1 = numetron::test_bit(n, 1), n2 = numetron::test_bit(n, 2); // n mod 8 = 1 + 2 n1 + 4 n2
            if ((s & 1) && (n1 != n2)) t = -t;  // (2 / n) = -1 for n mod 8 = 3, 5
        }
        if (numetron::test_bit(a, 1) && numetron::test_bit(n, 1)) t = -t; // both 3 mod 4
        std::swap(a, n);
        a = a % n;
    }
    return n == 1 ? t : 0;
}

// numetron::is_probable_prime with a progress step per Miller-Rabin round. With a callback the rounds are
// run one by one: the trial division is repeated, the random bases are the same, so is the result.
template <typename GeneratorT>
bool probable_prime(bigint const& n, int rounds, GeneratorT& g, progress_detail::reporter& pr)
{
    if (!pr.active()) return numetron::is_probable_prime(n, rounds, g);
    for (int i = 0; i < rounds; ++i) {
        if (!numetron::is_probable_prime(n, 1, g)) return false;
        pr.advance();
    }
    return true;
}

}
