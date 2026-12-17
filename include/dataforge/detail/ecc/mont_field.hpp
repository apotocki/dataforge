/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// Arithmetic modulo an odd m < 2^(wN) in the Montgomery form (x R mod m, R = 2^(wN)): the prime
// field of a curve and the field of its scalars (modulo the group order). Elements are reduced
// (below m). Multiplication by CIOS (coarsely integrated operand scanning), inversion by
// Fermat's little theorem (the modulus must be prime), the square root for m = 3 (mod 4).

#include <cassert>

#include "limbs.hpp"

namespace dataforge::ecc_detail {

template <typename LimbT, size_t N>
class mont_field
{
public:
    using limb_type = LimbT;
    using elem = uintn<LimbT, N>;
    static constexpr size_t limb_count = N;
    static constexpr size_t byte_size = elem::byte_size;

    explicit mont_field(elem const& m) noexcept
        : m_{ m }
    {
        assert(m.v[0] & 1);
        // n0 = -m^-1 mod 2^w by Newton's iteration (each step doubles the correct bits)
        LimbT inv = 1;
        for (int i = 0; i < 7; ++i) inv *= LimbT(2) - m.v[0] * inv;
        n0_ = LimbT(0) - inv;
        // R mod m and R^2 mod m by doubling
        elem x = elem::from_limb(1);
        for (size_t i = 0; i < 2 * N * elem::limb_bits; ++i) {
            if (i == N * elem::limb_bits) one_ = x;
            dbl_mod(x);
        }
        r2_ = x;
        bits_ = m.bit_length();
    }

    elem const& modulus() const noexcept { return m_; }
    size_t bit_length() const noexcept { return bits_; }

    // 1 and 0 in the Montgomery form
    elem const& one() const noexcept { return one_; }
    static elem zero() noexcept { return elem::zero(); }

    void add(elem& r, elem const& a, elem const& b) const noexcept
    {
        const LimbT c = ecc_detail::add(r, a, b);
        if (c || compare(r, m_) >= 0) ecc_detail::sub(r, r, m_);
    }

    void sub(elem& r, elem const& a, elem const& b) const noexcept
    {
        if (ecc_detail::sub(r, a, b)) ecc_detail::add(r, r, m_);
    }

    void neg(elem& r, elem const& a) const noexcept
    {
        if (a.is_zero()) r = a;
        else ecc_detail::sub(r, m_, a);
    }

    // r = a b R^-1 mod m; a < 2^(wN) and b < m (then the result is reduced); r may alias a or b
    void mul(elem& r, elem const& a, elem const& b) const noexcept
    {
        LimbT t[N + 2] = {};
        for (size_t i = 0; i < N; ++i) {
            LimbT c = 0;
            for (size_t j = 0; j < N; ++j) t[j] = mul_add(a.v[j], b.v[i], t[j], c);
            LimbT c2 = 0;
            t[N] = addc(t[N], c, c2);
            t[N + 1] = c2;

            const LimbT u = t[0] * n0_;
            c = 0;
            (void)mul_add(u, m_.v[0], t[0], c);
            for (size_t j = 1; j < N; ++j) t[j - 1] = mul_add(u, m_.v[j], t[j], c);
            c2 = 0;
            t[N - 1] = addc(t[N], c, c2);
            t[N] = t[N + 1] + c2;
        }
        elem res;
        std::memcpy(res.v, t, sizeof(res.v));
        if (t[N] || compare(res, m_) >= 0) ecc_detail::sub(res, res, m_);
        r = res;
    }

    void sqr(elem& r, elem const& a) const noexcept { mul(r, a, a); }

    // the Montgomery form of any x < 2^(wN) (reduced modulo m)
    elem to_mont(elem const& x) const noexcept
    {
        elem r;
        mul(r, x, r2_);
        return r;
    }

    // the plain value of a
    elem from_mont(elem const& a) const noexcept
    {
        elem r;
        mul(r, a, elem::from_limb(1));
        return r;
    }

    // r = a^e (e a plain integer)
    void pow(elem& r, elem const& a, elem const& e) const noexcept
    {
        elem acc = one_;
        for (size_t i = e.bit_length(); i-- > 0;) {
            sqr(acc, acc);
            if (e.bit(i)) mul(acc, acc, a);
        }
        r = acc;
    }

    // r = a^-1 (a != 0)
    void inv(elem& r, elem const& a) const noexcept
    {
        elem e;
        ecc_detail::sub(e, m_, elem::from_limb(2));
        pow(r, a, e);
    }

    // a square root of a; false if there is none. m = 3 (mod 4): a^((m + 1) / 4); otherwise Tonelli-Shanks
    bool sqrt(elem& r, elem const& a) const noexcept
    {
        if ((m_.v[0] & 3) != 3) return sqrt_ts(r, a);
        elem e;
        const LimbT c = ecc_detail::add(e, m_, elem::from_limb(1));
        shr1(e, e, c);
        shr1(e, e);
        elem x, x2;
        pow(x, a, e);
        sqr(x2, x);
        if (!(x2 == a)) return false;
        r = x;
        return true;
    }

    // Tonelli-Shanks (any odd prime m): m - 1 = q 2^s with q odd, z a non-residue
    bool sqrt_ts(elem& r, elem const& a) const noexcept
    {
        if (a == elem::zero()) { r = a; return true; }
        elem q;
        ecc_detail::sub(q, m_, elem::from_limb(1));
        elem half; // (m - 1) / 2: Euler's criterion
        shr1(half, q);
        unsigned s = 0;
        while (!(q.v[0] & 1)) { shr1(q, q); ++s; }
        elem minus_one;
        sub(minus_one, elem::zero(), one_);
        elem t;
        pow(t, a, half);
        if (!(t == one_)) return false; // not a square
        elem z = one_, zz;
        for (;;) {
            add(z, z, one_);
            pow(zz, z, half);
            if (zz == minus_one) break;
        }
        elem c, x, b;
        pow(c, z, q);
        pow(t, a, q);
        elem q1;
        const LimbT carry = ecc_detail::add(q1, q, elem::from_limb(1));
        shr1(q1, q1, carry);
        pow(x, a, q1); // a^((q + 1) / 2)
        unsigned mm = s;
        while (!(t == one_)) {
            unsigned i = 0;
            elem t2 = t;
            while (!(t2 == one_)) { sqr(t2, t2); ++i; }
            b = c;
            for (unsigned j = 0; j + i + 1 < mm; ++j) sqr(b, b);
            mm = i;
            sqr(c, b);
            mul(t, t, c);
            mul(x, x, b);
        }
        r = x;
        return true;
    }

    // the Montgomery form of big-endian bytes (at most byte_size); false if the value is not below m
    bool from_bytes(elem& r, const unsigned char* p, size_t n) const noexcept
    {
        if (n > byte_size) return false;
        const elem x = elem::from_be(p, n);
        if (compare(x, m_) >= 0) return false;
        r = to_mont(x);
        return true;
    }

    // n (byte_size by default) big-endian bytes of the plain value of a
    void to_bytes(unsigned char* p, elem const& a, size_t n = byte_size) const noexcept { from_mont(a).to_be(p, n); }

private:
    // x = 2x mod m (x < m)
    void dbl_mod(elem& x) const noexcept
    {
        const LimbT c = ecc_detail::add(x, x, x);
        if (c || compare(x, m_) >= 0) ecc_detail::sub(x, x, m_);
    }

    elem m_, one_{}, r2_;
    LimbT n0_;
    size_t bits_;
};

}
