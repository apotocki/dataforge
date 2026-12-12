/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// A (twisted) Edwards curve a x^2 + y^2 = 1 + d x^2 y^2 over a prime field, a = -1 (edwards25519)
// or a = 1 (edwards448), with a base point B of prime order L and a cofactor: points in extended
// coordinates (X, Y, Z, T) ~ (X / Z, Y / Z), T = XY / Z (Hisil, Wong, Carter, Dawson 2008; the
// formulas are complete for these curves); the encoding of RFC 8032 (y little-endian, the sign of x
// in the top bit). Also the x-only Montgomery ladder of RFC 7748 (X25519, X448). The coordinates
// are in the Montgomery form of the field. Not constant-time.

#include <algorithm>
#include <cstring>
#include <utility>

#include "mont_field.hpp"

namespace dataforge::ecc_detail {

// the parameters as hexadecimal strings
struct edwards_params
{
    const char* p;
    int a;              // -1 or 1
    const char* d;
    const char* gx;
    const char* gy;
    const char* l;      // the order of B
    unsigned cofactor;  // 8 or 4
    size_t enc_size;    // the bytes of an encoded point: 32 or 57
};

template <typename LimbT, size_t N>
class edwards_curve
{
public:
    using field = mont_field<LimbT, N>;
    using elem = typename field::elem;

    struct point
    {
        elem x, y, z, t;
    };

    explicit edwards_curve(edwards_params const& pr) noexcept
        : fp_{ elem::from_hex(pr.p) }, fl_{ elem::from_hex(pr.l) }
        , a_minus_one_{ pr.a < 0 }, cofactor_{ pr.cofactor }, enc_size_{ pr.enc_size }
    {
        d_ = fp_.to_mont(elem::from_hex(pr.d));
        g_.x = fp_.to_mont(elem::from_hex(pr.gx));
        g_.y = fp_.to_mont(elem::from_hex(pr.gy));
        g_.z = fp_.one();
        fp_.mul(g_.t, g_.x, g_.y);
        // sqrt(-1) = 2^((p - 1) / 4) for p = 5 (mod 8)
        if ((fp_.modulus().v[0] & 7) == 5) {
            elem e = fp_.modulus();
            shr1(e, e);
            shr1(e, e);
            elem two;
            fp_.add(two, fp_.one(), fp_.one());
            fp_.pow(sqrtm1_, two, e);
        }
    }

    field const& fp() const noexcept { return fp_; }
    field const& fl() const noexcept { return fl_; }    // the scalars (modulo L)
    point const& base() const noexcept { return g_; }
    unsigned cofactor() const noexcept { return cofactor_; }
    size_t encoded_size() const noexcept { return enc_size_; }

    point identity() const noexcept { return { field::zero(), fp_.one(), fp_.one(), field::zero() }; }

    bool is_identity(point const& p) const noexcept { return p.x.is_zero() && p.y == p.z; }

    // add-2008-hwcd: A = X1 X2, B = Y1 Y2, C = d T1 T2, D = Z1 Z2, E = (X1 + Y1)(X2 + Y2) - A - B,
    // F = D - C, G = D + C, H = B - aA; X3 = EF, Y3 = GH, T3 = EH, Z3 = FG
    point add(point const& p, point const& q) const noexcept
    {
        elem a, b, c, d, e, f, g, h, t;
        fp_.mul(a, p.x, q.x);
        fp_.mul(b, p.y, q.y);
        fp_.mul(c, p.t, q.t);
        fp_.mul(c, c, d_);
        fp_.mul(d, p.z, q.z);
        fp_.add(e, p.x, p.y);
        fp_.add(t, q.x, q.y);
        fp_.mul(e, e, t);
        fp_.sub(e, e, a);
        fp_.sub(e, e, b);
        fp_.sub(f, d, c);
        fp_.add(g, d, c);
        if (a_minus_one_) fp_.add(h, b, a);
        else fp_.sub(h, b, a);
        point r;
        fp_.mul(r.x, e, f);
        fp_.mul(r.y, g, h);
        fp_.mul(r.t, e, h);
        fp_.mul(r.z, f, g);
        return r;
    }

    // dbl-2008-hwcd: A = X1^2, B = Y1^2, C = 2 Z1^2, D = aA, E = (X1 + Y1)^2 - A - B, G = D + B,
    // F = G - C, H = D - B; X3 = EF, Y3 = GH, T3 = EH, Z3 = FG
    point dbl(point const& p) const noexcept
    {
        elem a, b, c, d, e, f, g, h;
        fp_.sqr(a, p.x);
        fp_.sqr(b, p.y);
        fp_.sqr(c, p.z);
        fp_.add(c, c, c);
        if (a_minus_one_) fp_.neg(d, a);
        else d = a;
        fp_.add(e, p.x, p.y);
        fp_.sqr(e, e);
        fp_.sub(e, e, a);
        fp_.sub(e, e, b);
        fp_.add(g, d, b);
        fp_.sub(f, g, c);
        fp_.sub(h, d, b);
        point r;
        fp_.mul(r.x, e, f);
        fp_.mul(r.y, g, h);
        fp_.mul(r.t, e, h);
        fp_.mul(r.z, f, g);
        return r;
    }

    point neg(point const& p) const noexcept
    {
        point r = p;
        fp_.neg(r.x, p.x);
        fp_.neg(r.t, p.t);
        return r;
    }

    // kP, k a plain integer; a fixed 4-bit window
    point mul(elem const& k, point const& p) const noexcept
    {
        point table[16];
        table[0] = identity();
        table[1] = p;
        for (int i = 2; i < 16; ++i) table[i] = (i % 2) ? add(table[i - 1], p) : dbl(table[i / 2]);
        point r = identity();
        const size_t bits = k.bit_length();
        for (size_t w = (bits + 3) / 4; w-- > 0;) {
            r = dbl(dbl(dbl(dbl(r))));
            unsigned dg = 0;
            for (int b = 3; b >= 0; --b) dg = (dg << 1) | (k.bit(4 * w + b) ? 1u : 0u);
            if (dg) r = add(r, table[dg]);
        }
        return r;
    }

    point mul_base(elem const& k) const noexcept { return mul(k, g_); }

    // the cofactor times p
    point mul_cofactor(point const& p) const noexcept
    {
        point r = p;
        for (unsigned c = cofactor_; c > 1; c >>= 1) r = dbl(r);
        return r;
    }

    // enc_size bytes: y little-endian, the low bit of x in the top bit of the last byte
    void encode(unsigned char* out, point const& p) const noexcept
    {
        elem zi, x, y;
        fp_.inv(zi, p.z);
        fp_.mul(x, p.x, zi);
        fp_.mul(y, p.y, zi);
        x = fp_.from_mont(x);
        y = fp_.from_mont(y);
        std::memset(out, 0, enc_size_);
        y.to_le(out, (std::min)(enc_size_, elem::byte_size));
        if (x.v[0] & 1) out[enc_size_ - 1] |= 0x80;
    }

    // RFC 8032 5.1.3 / 5.2.3; false for a non-canonical y, a point not on the curve or x = 0 with the
    // sign bit set
    bool decode(point& r, const unsigned char* in) const noexcept
    {
        const unsigned sign = in[enc_size_ - 1] >> 7;
        unsigned char buf[elem::byte_size] = {};
        const size_t ylen = (std::min)(enc_size_, elem::byte_size);
        std::memcpy(buf, in, ylen);
        if (enc_size_ > elem::byte_size) {
            // edwards448: the last byte holds only the sign
            if (in[enc_size_ - 1] & 0x7f) return false;
        } else {
            buf[enc_size_ - 1] &= 0x7f;
        }
        const elem yp = elem::from_le(buf, elem::byte_size);
        if (compare(yp, fp_.modulus()) >= 0) return false;
        const elem y = fp_.to_mont(yp);
        // x^2 = (y^2 - 1) / (d y^2 - a)
        elem u, v, y2;
        fp_.sqr(y2, y);
        fp_.sub(u, y2, fp_.one());
        fp_.mul(v, y2, d_);
        if (a_minus_one_) fp_.add(v, v, fp_.one());
        else fp_.sub(v, v, fp_.one());
        elem x;
        if (!sqrt_ratio(x, u, v)) return false;
        const elem xp = fp_.from_mont(x);
        if (xp.is_zero() && sign) return false;
        if ((xp.v[0] & 1) != sign) fp_.neg(x, x);
        r.x = x;
        r.y = y;
        r.z = fp_.one();
        fp_.mul(r.t, x, y);
        return true;
    }

    // projective equality
    bool equal(point const& p, point const& q) const noexcept
    {
        elem a, b;
        fp_.mul(a, p.x, q.z);
        fp_.mul(b, q.x, p.z);
        if (!(a == b)) return false;
        fp_.mul(a, p.y, q.z);
        fp_.mul(b, q.y, p.z);
        return a == b;
    }

private:
    // x = sqrt(u / v); false if there is none (v = 0 gives x = 0 only for u = 0)
    bool sqrt_ratio(elem& x, elem const& u, elem const& v) const noexcept
    {
        elem vi, w;
        fp_.inv(vi, v);
        fp_.mul(w, u, vi);
        if ((fp_.modulus().v[0] & 3) == 3) return fp_.sqrt(x, w);
        // p = 5 (mod 8): x = w^((p + 3) / 8); if x^2 = -w then x sqrt(-1)
        elem e;
        const LimbT c = ecc_detail::add(e, fp_.modulus(), elem::from_limb(3));
        shr1(e, e, c);
        shr1(e, e);
        shr1(e, e);
        fp_.pow(x, w, e);
        elem x2, nw;
        fp_.sqr(x2, x);
        if (x2 == w) return true;
        fp_.neg(nw, w);
        if (!(x2 == nw)) return false;
        fp_.mul(x, x, sqrtm1_);
        return true;
    }

    field fp_, fl_;
    elem d_;
    elem sqrtm1_ = elem::zero();
    point g_;
    bool a_minus_one_;
    unsigned cofactor_;
    size_t enc_size_;
};

// the u-coordinate of kP on the Montgomery curve with (A - 2) / 4 = a24 (RFC 7748 5): k plain
// (bits bits), u and a24 in the Montgomery form; the result in the Montgomery form (0 for the
// point at infinity)
template <typename FieldT>
typename FieldT::elem x_ladder(FieldT const& f, typename FieldT::elem const& k, size_t bits,
    typename FieldT::elem const& u, typename FieldT::elem const& a24) noexcept
{
    using elem = typename FieldT::elem;
    const elem x1 = u;
    elem x2 = f.one(), z2 = FieldT::zero(), x3 = u, z3 = f.one();
    bool swap = false;
    for (size_t t = bits; t-- > 0;) {
        const bool kt = k.bit(t);
        if (swap != kt) {
            std::swap(x2, x3);
            std::swap(z2, z3);
        }
        swap = kt;
        elem a, aa, b, bb, e, c, d, da, cb, tmp;
        f.add(a, x2, z2);
        f.sqr(aa, a);
        f.sub(b, x2, z2);
        f.sqr(bb, b);
        f.sub(e, aa, bb);
        f.add(c, x3, z3);
        f.sub(d, x3, z3);
        f.mul(da, d, a);
        f.mul(cb, c, b);
        f.add(tmp, da, cb);
        f.sqr(x3, tmp);
        f.sub(tmp, da, cb);
        f.sqr(tmp, tmp);
        f.mul(z3, x1, tmp);
        f.mul(x2, aa, bb);
        f.mul(tmp, a24, e);
        f.add(tmp, aa, tmp);
        f.mul(z2, e, tmp);
    }
    if (swap) {
        std::swap(x2, x3);
        std::swap(z2, z3);
    }
    elem zi, r;
    f.inv(zi, z2);
    f.mul(r, x2, zi);
    return r;
}

}
