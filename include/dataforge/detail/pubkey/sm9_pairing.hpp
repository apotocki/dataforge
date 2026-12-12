/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The pairing of SM9 (GM/T 0044-2016, GB/T 38635-2020): the BN curve with t = 0x600000000058F98A,
// E: y^2 = x^3 + 5 over Fp (G1), the twist E': y^2 = x^3 + 5u over Fp2 (G2), the R-ate pairing
// into Fp12. The tower and the byte order of GmSSL and the standard:
//
//   Fp2 = Fp[u] / (u^2 + 2),  Fp4 = Fp2[v] / (v^2 - u),  Fp12 = Fp4[w] / (w^3 - v)
//
// An element of Fp12 is written as its 12 coefficients from the highest: c2 (of w^2), c1, c0, each
// of Fp4 as (its v coefficient, its constant), each of Fp2 as (u coefficient, constant), 32 bytes
// each. A G2 point is 04 || x || y with x, y of Fp2 in that order (128 bytes).
//
// Straightforward, not fast: the Miller loop keeps T in affine coordinates (an Fp2 inversion per
// step) and multiplies full Fp12 elements; the hard part of the final exponentiation follows GmSSL.
// Not constant-time.

#include <array>
#include <span>

#include "../ecc/weierstrass.hpp"

namespace dataforge::sm9_detail {

inline constexpr ecc_detail::curve_params sm9_g1_params = {
    "B6400000 02A3A6F1 D603AB4F F58EC745 21F2934B 1A7AEEDB E56F9B27 E351457D",
    "0",
    "5",
    "93DE051D 62BF718F F5ED0704 487D01D6 E1E40869 09DC3280 E8C4E481 7C66DDDD",
    "21FE8DDA 4F21E607 63106512 5C395BBC 1C1C00CB FA602435 0C464CD7 0A3EA616",
    "B6400000 02A3A6F1 D603AB4F F58EC744 49F2934B 18EA8BEE E56EE19C D69ECF25"
};

// P2: x = x1 u + x0, y = y1 u + y0
inline constexpr const char* sm9_p2_hex[4] = {
    "85AEF3D0 78640C98 597B6027 B441A01F F1DD2C19 0F5E93C4 54806C11 D8806141", // x1
    "37227552 92130B08 D2AAB97F D34EC120 EE265948 D19C17AB F9B7213B AF82D65B", // x0
    "17509B09 2E845C12 66BA0D26 2CBEE6ED 0736A96F A347C8BD 856DC76B 84EBEB96", // y1
    "A7CF28D5 19BE3DA6 5F317015 3D278FF2 47EFBA98 A71A0811 6215BBA5 C999A7C7"  // y0
};

template <typename LimbT>
class pairing_engine
{
public:
    static constexpr size_t N = 32 / sizeof(LimbT);
    using curve_t = ecc_detail::weierstrass_curve<LimbT, N>;
    using field = typename curve_t::field;
    using elem = typename curve_t::elem;

    struct fp2 { elem c0, c1; };      // c0 + c1 u
    struct fp4 { fp2 c0, c1; };       // c0 + c1 v
    struct fp12 { fp4 c0, c1, c2; };  // c0 + c1 w + c2 w^2

    struct g2_affine { fp2 x, y; bool infinity; };
    struct g2_jacobian { fp2 x, y, z; };

    static constexpr size_t fp12_bytes = 12 * 32;
    static constexpr size_t g2_bytes = 129;

    pairing_engine()
        : g1_{ sm9_g1_params }
    {
        auto const& f = g1_.fp();
        auto load = [&](const char* h) { return f.to_mont(elem::from_hex(h)); };
        p2_ = { { load(sm9_p2_hex[1]), load(sm9_p2_hex[0]) }, { load(sm9_p2_hex[3]), load(sm9_p2_hex[2]) }, false };
        b2_ = { elem::zero(), f.to_mont(elem::from_limb(5)) };    // 5u
        // gamma_i = u^(i (p - 1) / 6): w^(ip) = gamma_i w^i
        elem e;
        ecc_detail::sub(e, f.modulus(), elem::from_limb(1));
        e = div_small(e, 6);
        const fp2 u{ elem::zero(), f.one() };
        gamma_[0] = fp2_one();
        gamma_[1] = fp2_pow(u, e);
        for (int i = 2; i < 6; ++i) gamma_[i] = fp2_mul(gamma_[i - 1], gamma_[1]);
        gamma2_inv_ = fp2_inv(gamma_[2]);
        gamma3_inv_ = fp2_inv(gamma_[3]);
        // the Miller loop parameter 6t + 2 and the exponents of the hard part
        const elem t = elem::from_hex("600000000058F98A");
        elem t6 = t;
        for (int i = 0; i < 5; ++i) ecc_detail::add(t6, t6, t);
        ecc_detail::add(loop_, t6, elem::from_limb(2));
        ecc_detail::add(a3_, t6, elem::from_limb(5));
        a2_ = elem::from_hex("d8000000019062ed0000b98b0cb27659");
    }

    curve_t const& g1() const noexcept { return g1_; }
    field const& fp() const noexcept { return g1_.fp(); }
    field const& fn() const noexcept { return g1_.fn(); }
    g2_affine const& p2() const noexcept { return p2_; }

    // Fp2

    fp2 fp2_zero() const noexcept { return { elem::zero(), elem::zero() }; }
    fp2 fp2_one() const noexcept { return { fp().one(), elem::zero() }; }
    static bool fp2_is_zero(fp2 const& a) noexcept { return a.c0.is_zero() && a.c1.is_zero(); }
    static bool fp2_eq(fp2 const& a, fp2 const& b) noexcept { return a.c0 == b.c0 && a.c1 == b.c1; }

    fp2 fp2_add(fp2 const& a, fp2 const& b) const noexcept
    {
        fp2 r;
        fp().add(r.c0, a.c0, b.c0);
        fp().add(r.c1, a.c1, b.c1);
        return r;
    }

    fp2 fp2_sub(fp2 const& a, fp2 const& b) const noexcept
    {
        fp2 r;
        fp().sub(r.c0, a.c0, b.c0);
        fp().sub(r.c1, a.c1, b.c1);
        return r;
    }

    fp2 fp2_neg(fp2 const& a) const noexcept
    {
        fp2 r;
        fp().neg(r.c0, a.c0);
        fp().neg(r.c1, a.c1);
        return r;
    }

    fp2 fp2_conj(fp2 const& a) const noexcept
    {
        fp2 r{ a.c0, {} };
        fp().neg(r.c1, a.c1);
        return r;
    }

    // (a0 + a1 u)(b0 + b1 u) = a0 b0 - 2 a1 b1 + (a0 b1 + a1 b0) u
    fp2 fp2_mul(fp2 const& a, fp2 const& b) const noexcept
    {
        auto const& f = fp();
        elem t0, t1, t2, s0, s1;
        f.mul(t0, a.c0, b.c0);
        f.mul(t1, a.c1, b.c1);
        f.add(s0, a.c0, a.c1);
        f.add(s1, b.c0, b.c1);
        f.mul(t2, s0, s1);
        fp2 r;
        f.sub(t2, t2, t0);
        f.sub(r.c1, t2, t1);
        f.add(t1, t1, t1);
        f.sub(r.c0, t0, t1);
        return r;
    }

    fp2 fp2_sqr(fp2 const& a) const noexcept { return fp2_mul(a, a); }

    fp2 fp2_mul_fp(fp2 const& a, elem const& k) const noexcept
    {
        fp2 r;
        fp().mul(r.c0, a.c0, k);
        fp().mul(r.c1, a.c1, k);
        return r;
    }

    // a u = -2 a1 + a0 u
    fp2 fp2_mul_u(fp2 const& a) const noexcept
    {
        fp2 r;
        elem t;
        fp().add(t, a.c1, a.c1);
        fp().neg(r.c0, t);
        r.c1 = a.c0;
        return r;
    }

    // (a0 - a1 u) / (a0^2 + 2 a1^2)
    fp2 fp2_inv(fp2 const& a) const noexcept
    {
        auto const& f = fp();
        elem t0, t1;
        f.sqr(t0, a.c0);
        f.sqr(t1, a.c1);
        f.add(t0, t0, t1);
        f.add(t0, t0, t1);
        f.inv(t0, t0);
        fp2 r;
        f.mul(r.c0, a.c0, t0);
        f.mul(r.c1, a.c1, t0);
        f.neg(r.c1, r.c1);
        return r;
    }

    fp2 fp2_pow(fp2 const& a, elem const& e) const noexcept
    {
        fp2 r = fp2_one();
        for (size_t i = e.bit_length(); i-- > 0;) {
            r = fp2_sqr(r);
            if (e.bit(i)) r = fp2_mul(r, a);
        }
        return r;
    }

    // Fp4

    fp4 fp4_add(fp4 const& a, fp4 const& b) const noexcept { return { fp2_add(a.c0, b.c0), fp2_add(a.c1, b.c1) }; }
    fp4 fp4_sub(fp4 const& a, fp4 const& b) const noexcept { return { fp2_sub(a.c0, b.c0), fp2_sub(a.c1, b.c1) }; }
    fp4 fp4_neg(fp4 const& a) const noexcept { return { fp2_neg(a.c0), fp2_neg(a.c1) }; }

    // (a0 + a1 v)(b0 + b1 v) = a0 b0 + a1 b1 u + (a0 b1 + a1 b0) v
    fp4 fp4_mul(fp4 const& a, fp4 const& b) const noexcept
    {
        const fp2 t0 = fp2_mul(a.c0, b.c0), t1 = fp2_mul(a.c1, b.c1);
        const fp2 t2 = fp2_mul(fp2_add(a.c0, a.c1), fp2_add(b.c0, b.c1));
        return { fp2_add(t0, fp2_mul_u(t1)), fp2_sub(fp2_sub(t2, t0), t1) };
    }

    // a v = a1 u + a0 v
    fp4 fp4_mul_v(fp4 const& a) const noexcept { return { fp2_mul_u(a.c1), a.c0 }; }

    // (a0 - a1 v) / (a0^2 - a1^2 u)
    fp4 fp4_inv(fp4 const& a) const noexcept
    {
        const fp2 d = fp2_inv(fp2_sub(fp2_sqr(a.c0), fp2_mul_u(fp2_sqr(a.c1))));
        return { fp2_mul(a.c0, d), fp2_neg(fp2_mul(a.c1, d)) };
    }

    // Fp12

    fp12 fp12_one() const noexcept { return { { fp2_one(), fp2_zero() }, { fp2_zero(), fp2_zero() }, { fp2_zero(), fp2_zero() } }; }

    static bool fp12_eq(fp12 const& a, fp12 const& b) noexcept
    {
        auto e4 = [](fp4 const& x, fp4 const& y) { return fp2_eq(x.c0, y.c0) && fp2_eq(x.c1, y.c1); };
        return e4(a.c0, b.c0) && e4(a.c1, b.c1) && e4(a.c2, b.c2);
    }

    // w^3 = v
    fp12 fp12_mul(fp12 const& a, fp12 const& b) const noexcept
    {
        const fp4 m0 = fp4_mul(a.c0, b.c0), m1 = fp4_mul(a.c1, b.c1), m2 = fp4_mul(a.c2, b.c2);
        const fp4 k12 = fp4_sub(fp4_sub(fp4_mul(fp4_add(a.c1, a.c2), fp4_add(b.c1, b.c2)), m1), m2); // a1 b2 + a2 b1
        const fp4 k01 = fp4_sub(fp4_sub(fp4_mul(fp4_add(a.c0, a.c1), fp4_add(b.c0, b.c1)), m0), m1); // a0 b1 + a1 b0
        const fp4 k02 = fp4_sub(fp4_sub(fp4_mul(fp4_add(a.c0, a.c2), fp4_add(b.c0, b.c2)), m0), m2); // a0 b2 + a2 b0
        return { fp4_add(m0, fp4_mul_v(k12)), fp4_add(k01, fp4_mul_v(m2)), fp4_add(k02, m1) };
    }

    fp12 fp12_sqr(fp12 const& a) const noexcept { return fp12_mul(a, a); }

    fp12 fp12_inv(fp12 const& a) const noexcept
    {
        const fp4 c0 = fp4_sub(fp4_mul(a.c0, a.c0), fp4_mul_v(fp4_mul(a.c1, a.c2)));
        const fp4 c1 = fp4_sub(fp4_mul_v(fp4_mul(a.c2, a.c2)), fp4_mul(a.c0, a.c1));
        const fp4 c2 = fp4_sub(fp4_mul(a.c1, a.c1), fp4_mul(a.c0, a.c2));
        const fp4 t = fp4_inv(fp4_add(fp4_mul(a.c0, c0), fp4_mul_v(fp4_add(fp4_mul(a.c2, c1), fp4_mul(a.c1, c2)))));
        return { fp4_mul(c0, t), fp4_mul(c1, t), fp4_mul(c2, t) };
    }

    // a^e, e a plain integer
    fp12 fp12_pow(fp12 const& a, elem const& e) const noexcept
    {
        fp12 r = fp12_one();
        for (size_t i = e.bit_length(); i-- > 0;) {
            r = fp12_sqr(r);
            if (e.bit(i)) r = fp12_mul(r, a);
        }
        return r;
    }

    // a^p: in the basis 1, w, ..., w^5 over Fp2 each coefficient d_i becomes conj(d_i) gamma_i
    fp12 fp12_frobenius(fp12 const& a) const noexcept
    {
        // d_j = c_j.c0, d_(j+3) = c_j.c1
        fp4 const* c[3] = { &a.c0, &a.c1, &a.c2 };
        fp12 r;
        fp4* rc[3] = { &r.c0, &r.c1, &r.c2 };
        for (int j = 0; j < 3; ++j) {
            rc[j]->c0 = fp2_mul(fp2_conj(c[j]->c0), gamma_[j]);
            rc[j]->c1 = fp2_mul(fp2_conj(c[j]->c1), gamma_[j + 3]);
        }
        return r;
    }

    fp12 fp12_frobenius(fp12 const& a, int k) const noexcept
    {
        fp12 r = a;
        for (int i = 0; i < k; ++i) r = fp12_frobenius(r);
        return r;
    }

    void fp12_to_bytes(unsigned char* out, fp12 const& a) const noexcept
    {
        for (fp4 const* c : { &a.c2, &a.c1, &a.c0 }) {
            for (fp2 const* d : { &c->c1, &c->c0 }) {
                fp().to_bytes(out, d->c1);
                fp().to_bytes(out + 32, d->c0);
                out += 64;
            }
        }
    }

    // G2 (the twist): Jacobian coordinates, a = 0

    g2_jacobian g2_infinity() const noexcept { return { fp2_one(), fp2_one(), fp2_zero() }; }
    static bool g2_is_infinity(g2_jacobian const& p) noexcept { return fp2_is_zero(p.z); }

    g2_jacobian g2_to_jacobian(g2_affine const& p) const noexcept
    {
        if (p.infinity) return g2_infinity();
        return { p.x, p.y, fp2_one() };
    }

    g2_affine g2_to_affine(g2_jacobian const& p) const noexcept
    {
        if (g2_is_infinity(p)) return { fp2_zero(), fp2_zero(), true };
        const fp2 zi = fp2_inv(p.z), zi2 = fp2_sqr(zi);
        return { fp2_mul(p.x, zi2), fp2_mul(p.y, fp2_mul(zi2, zi)), false };
    }

    bool g2_on_curve(g2_affine const& p) const noexcept
    {
        if (p.infinity) return false;
        return fp2_eq(fp2_sqr(p.y), fp2_add(fp2_mul(fp2_sqr(p.x), p.x), b2_));
    }

    // dbl-2009-l
    g2_jacobian g2_dbl(g2_jacobian const& p) const noexcept
    {
        if (g2_is_infinity(p) || fp2_is_zero(p.y)) return g2_infinity();
        const fp2 a = fp2_sqr(p.x), b = fp2_sqr(p.y), c = fp2_sqr(b);
        fp2 d = fp2_sub(fp2_sub(fp2_sqr(fp2_add(p.x, b)), a), c);
        d = fp2_add(d, d);
        const fp2 e = fp2_add(fp2_add(a, a), a), f = fp2_sqr(e);
        g2_jacobian r;
        r.x = fp2_sub(fp2_sub(f, d), d);
        fp2 c8 = fp2_add(c, c);
        c8 = fp2_add(c8, c8);
        c8 = fp2_add(c8, c8);
        r.y = fp2_sub(fp2_mul(e, fp2_sub(d, r.x)), c8);
        const fp2 yz = fp2_mul(p.y, p.z);
        r.z = fp2_add(yz, yz);
        return r;
    }

    // add-2007-bl
    g2_jacobian g2_add(g2_jacobian const& p, g2_jacobian const& q) const noexcept
    {
        if (g2_is_infinity(p)) return q;
        if (g2_is_infinity(q)) return p;
        const fp2 z1z1 = fp2_sqr(p.z), z2z2 = fp2_sqr(q.z);
        const fp2 u1 = fp2_mul(p.x, z2z2), u2 = fp2_mul(q.x, z1z1);
        const fp2 s1 = fp2_mul(fp2_mul(p.y, q.z), z2z2), s2 = fp2_mul(fp2_mul(q.y, p.z), z1z1);
        const fp2 h = fp2_sub(u2, u1);
        fp2 rr = fp2_sub(s2, s1);
        if (fp2_is_zero(h)) {
            if (fp2_is_zero(rr)) return g2_dbl(p);
            return g2_infinity();
        }
        const fp2 h2 = fp2_add(h, h), i = fp2_sqr(h2), j = fp2_mul(h, i);
        rr = fp2_add(rr, rr);
        const fp2 v = fp2_mul(u1, i);
        g2_jacobian r;
        r.x = fp2_sub(fp2_sub(fp2_sub(fp2_sqr(rr), j), v), v);
        const fp2 s1j = fp2_mul(s1, j);
        r.y = fp2_sub(fp2_mul(rr, fp2_sub(v, r.x)), fp2_add(s1j, s1j));
        r.z = fp2_mul(fp2_sub(fp2_sub(fp2_sqr(fp2_add(p.z, q.z)), z1z1), z2z2), h);
        return r;
    }

    g2_jacobian g2_mul(elem const& k, g2_jacobian const& p) const noexcept
    {
        g2_jacobian table[16];
        table[0] = g2_infinity();
        table[1] = p;
        for (int i = 2; i < 16; ++i) table[i] = (i % 2) ? g2_add(table[i - 1], p) : g2_dbl(table[i / 2]);
        g2_jacobian r = g2_infinity();
        for (size_t w = (k.bit_length() + 3) / 4; w-- > 0;) {
            r = g2_dbl(g2_dbl(g2_dbl(g2_dbl(r))));
            unsigned d = 0;
            for (int b = 3; b >= 0; --b) d = (d << 1) | (k.bit(4 * w + b) ? 1u : 0u);
            if (d) r = g2_add(r, table[d]);
        }
        return r;
    }

    g2_affine g2_mul_affine(elem const& k, g2_affine const& p) const noexcept { return g2_to_affine(g2_mul(k, g2_to_jacobian(p))); }

    // 04 || x1 || x0 || y1 || y0
    void g2_encode(unsigned char* out, g2_affine const& p) const noexcept
    {
        out[0] = 4;
        fp().to_bytes(out + 1, p.x.c1);
        fp().to_bytes(out + 33, p.x.c0);
        fp().to_bytes(out + 65, p.y.c1);
        fp().to_bytes(out + 97, p.y.c0);
    }

    // 04 || x || y (129 bytes) or x || y (128 bytes); false if wrong or not on the curve
    bool g2_decode(g2_affine& r, std::span<const unsigned char> s) const noexcept
    {
        const unsigned char* p;
        if (s.size() == 129 && s[0] == 4) p = s.data() + 1;
        else if (s.size() == 128) p = s.data();
        else return false;
        r.infinity = false;
        return fp().from_bytes(r.x.c1, p, 32) && fp().from_bytes(r.x.c0, p + 32, 32)
            && fp().from_bytes(r.y.c1, p + 64, 32) && fp().from_bytes(r.y.c0, p + 96, 32) && g2_on_curve(r);
    }

    // the pairing e(P, Q), P in G1, Q in G2 (the R-ate pairing of the standard)
    fp12 pairing(typename curve_t::affine const& p, g2_affine const& q) const
    {
        if (p.infinity || q.infinity) return fp12_one();
        fp12 f = fp12_one();
        g2_affine t = q;
        for (size_t i = loop_.bit_length() - 1; i-- > 0;) {
            f = fp12_sqr(f);
            step(f, t, t, p);
            if (loop_.bit(i)) step(f, t, q, p);
        }
        // Q1 = pi(Q), Q2 = pi^2(Q): x' -> conj(x') / gamma_2, y' -> conj(y') / gamma_3
        const g2_affine q1{ fp2_mul(fp2_conj(q.x), gamma2_inv_), fp2_mul(fp2_conj(q.y), gamma3_inv_), false };
        g2_affine q2{ fp2_mul(fp2_conj(q1.x), gamma2_inv_), fp2_mul(fp2_conj(q1.y), gamma3_inv_), false };
        q2.y = fp2_neg(q2.y);
        step(f, t, q1, p);
        step(f, t, q2, p);
        return final_exponentiation(f);
    }

    fp12 final_exponentiation(fp12 const& f) const noexcept
    {
        // the easy part: f^((p^6 - 1)(p^2 + 1))
        fp12 t = fp12_mul(fp12_frobenius(f, 6), fp12_inv(f));
        t = fp12_mul(fp12_frobenius(t, 2), t);
        // the hard part: (p^4 - p^2 + 1) / n (GmSSL)
        fp12 t0 = fp12_inv(fp12_pow(t, a3_));
        fp12 t1 = fp12_mul(t0, fp12_frobenius(t0));
        t0 = fp12_mul(t0, t1);
        fp12 t2 = fp12_frobenius(t);
        fp12 t3 = fp12_pow(fp12_mul(t2, t), elem::from_limb(9));
        t0 = fp12_mul(t0, t3);
        t3 = fp12_sqr(fp12_sqr(t));
        t0 = fp12_mul(t0, t3);
        t2 = fp12_mul(fp12_sqr(t2), t1);
        t1 = fp12_mul(fp12_frobenius(t, 2), t2);
        t2 = fp12_pow(t1, a2_);
        t0 = fp12_mul(t2, t0);
        return fp12_mul(fp12_frobenius(t, 3), t0);
    }

private:
    // f *= the line through t and r (the tangent if equal) at p, t = t + r. The line is scaled by
    // w^3 = v (an element of Fp4, removed by the final exponentiation); vertical lines lie in Fp6
    // and are skipped for the same reason.
    void step(fp12& f, g2_affine& t, g2_affine const& r, typename curve_t::affine const& p) const noexcept
    {
        if (t.infinity) { t = r; return; }
        if (r.infinity) return;
        fp2 lambda;
        if (fp2_eq(t.x, r.x)) {
            if (!fp2_eq(t.y, r.y) || fp2_is_zero(t.y)) { t.infinity = true; return; } // vertical
            const fp2 x2 = fp2_sqr(t.x);
            lambda = fp2_mul(fp2_add(fp2_add(x2, x2), x2), fp2_inv(fp2_add(t.y, t.y)));
        } else {
            lambda = fp2_mul(fp2_sub(r.y, t.y), fp2_inv(fp2_sub(r.x, t.x)));
        }
        // the line (y_P - y_T) - lambda (x_P - x_T) times w^3:
        // (lambda x_T' - y_T') + y_P v + (-lambda x_P) w^2
        fp12 l;
        l.c0.c0 = fp2_sub(fp2_mul(lambda, t.x), t.y);
        l.c0.c1 = { p.y, elem::zero() };
        l.c1 = { fp2_zero(), fp2_zero() };
        l.c2.c0 = fp2_neg(fp2_mul_fp(lambda, p.x));
        l.c2.c1 = fp2_zero();
        f = fp12_mul(f, l);
        const fp2 x3 = fp2_sub(fp2_sub(fp2_sqr(lambda), t.x), r.x);
        t.y = fp2_sub(fp2_mul(lambda, fp2_sub(t.x, x3)), t.y);
        t.x = x3;
    }

    // x / d for a small d
    static elem div_small(elem const& x, unsigned d) noexcept
    {
        elem q = elem::zero();
        unsigned rem = 0;
        for (size_t i = x.bit_length(); i-- > 0;) {
            rem = (rem << 1) | (x.bit(i) ? 1u : 0u);
            if (rem >= d) {
                rem -= d;
                q.v[i / elem::limb_bits] |= LimbT(1) << (i % elem::limb_bits);
            }
        }
        return q;
    }

    curve_t g1_;
    g2_affine p2_;
    fp2 b2_;
    fp2 gamma_[6];
    fp2 gamma2_inv_, gamma3_inv_;
    elem loop_, a2_, a3_;
};

template <typename LimbT = ecc_detail::default_limb_t>
pairing_engine<LimbT> const& engine()
{
    static const pairing_engine<LimbT> e;
    return e;
}

}
