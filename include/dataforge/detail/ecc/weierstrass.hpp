/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// A short Weierstrass curve y^2 = x^3 + ax + b over a prime field with a base point G of prime
// order n (cofactor 1): points in Jacobian coordinates (X, Y, Z) ~ (X / Z^2, Y / Z^3), Z = 0 for the
// point at infinity; scalar multiplication by a fixed 4-bit window. The coordinates are in the
// Montgomery form of the field. Not constant-time.

#include <cstring>
#include <span>

#include "mont_field.hpp"

namespace dataforge::ecc_detail {

// the parameters as hexadecimal strings
struct curve_params
{
    const char* p;
    const char* a;
    const char* b;
    const char* gx;
    const char* gy;
    const char* n;
};

template <typename LimbT, size_t N>
class weierstrass_curve
{
public:
    using field = mont_field<LimbT, N>;
    using elem = typename field::elem;
    static constexpr size_t byte_size = field::byte_size;

    struct affine
    {
        elem x, y;
        bool infinity;
    };

    struct jacobian
    {
        elem x, y, z;
        bool is_infinity() const noexcept { return z.is_zero(); }
    };

    explicit weierstrass_curve(curve_params const& cp) noexcept
        : fp_{ elem::from_hex(cp.p) }
        , fn_{ elem::from_hex(cp.n) }
    {
        a_ = fp_.to_mont(elem::from_hex(cp.a));
        b_ = fp_.to_mont(elem::from_hex(cp.b));
        g_.x = fp_.to_mont(elem::from_hex(cp.gx));
        g_.y = fp_.to_mont(elem::from_hex(cp.gy));
        g_.infinity = false;
        elem m3; // a == -3: the faster doubling
        fp_.neg(m3, fp_.one());
        fp_.sub(m3, m3, fp_.one());
        fp_.sub(m3, m3, fp_.one());
        a_is_m3_ = a_ == m3;
        coord_size_ = (fp_.bit_length() + 7) / 8;
        scalar_size_ = (fn_.bit_length() + 7) / 8;
    }

    // the bytes of a coordinate (of p) and of a scalar (of n): 66 for P-521, byte_size for SM2
    size_t coord_size() const noexcept { return coord_size_; }
    size_t scalar_size() const noexcept { return scalar_size_; }

    field const& fp() const noexcept { return fp_; }   // the coordinates
    field const& fn() const noexcept { return fn_; }   // the scalars (modulo n)
    elem const& a() const noexcept { return a_; }
    elem const& b() const noexcept { return b_; }
    affine const& g() const noexcept { return g_; }

    jacobian infinity() const noexcept { return { fp_.one(), fp_.one(), elem::zero() }; }

    jacobian to_jacobian(affine const& p) const noexcept
    {
        if (p.infinity) return infinity();
        return { p.x, p.y, fp_.one() };
    }

    affine to_affine(jacobian const& p) const noexcept
    {
        if (p.is_infinity()) return { elem::zero(), elem::zero(), true };
        elem zi, zi2, zi3;
        fp_.inv(zi, p.z);
        fp_.sqr(zi2, zi);
        fp_.mul(zi3, zi2, zi);
        affine r;
        fp_.mul(r.x, p.x, zi2);
        fp_.mul(r.y, p.y, zi3);
        r.infinity = false;
        return r;
    }

    // y^2 == x^3 + ax + b
    bool on_curve(affine const& p) const noexcept
    {
        if (p.infinity) return false;
        elem l, r;
        fp_.sqr(l, p.y);
        fp_.sqr(r, p.x);
        fp_.add(r, r, a_);
        fp_.mul(r, r, p.x);
        fp_.add(r, r, b_);
        return l == r;
    }

    // 2P (dbl-2007-bl; dbl-2001-b for a = -3)
    jacobian dbl(jacobian const& p) const noexcept
    {
        if (p.is_infinity() || p.y.is_zero()) return infinity();
        jacobian r;
        if (a_is_m3_) {
            elem delta, gamma, beta, alpha, t, u;
            fp_.sqr(delta, p.z);
            fp_.sqr(gamma, p.y);
            fp_.mul(beta, p.x, gamma);
            fp_.sub(t, p.x, delta);
            fp_.add(u, p.x, delta);
            fp_.mul(alpha, t, u);
            fp_.add(t, alpha, alpha);
            fp_.add(alpha, alpha, t);              // alpha = 3 (X - delta)(X + delta)
            fp_.add(t, beta, beta);
            fp_.add(t, t, t);                      // 4 beta
            fp_.sqr(r.x, alpha);
            fp_.sub(r.x, r.x, t);
            fp_.sub(r.x, r.x, t);                  // X3 = alpha^2 - 8 beta
            fp_.add(u, p.y, p.z);
            fp_.sqr(u, u);
            fp_.sub(u, u, gamma);
            fp_.sub(r.z, u, delta);                // Z3 = (Y + Z)^2 - gamma - delta
            fp_.sub(t, t, r.x);
            fp_.mul(t, alpha, t);
            fp_.sqr(u, gamma);
            fp_.add(u, u, u);
            fp_.add(u, u, u);
            fp_.add(u, u, u);                      // 8 gamma^2
            fp_.sub(r.y, t, u);                    // Y3 = alpha (4 beta - X3) - 8 gamma^2
        } else {
            elem xx, yy, yyyy, zz, s, m, t;
            fp_.sqr(xx, p.x);
            fp_.sqr(yy, p.y);
            fp_.sqr(yyyy, yy);
            fp_.sqr(zz, p.z);
            fp_.add(s, p.x, yy);
            fp_.sqr(s, s);
            fp_.sub(s, s, xx);
            fp_.sub(s, s, yyyy);
            fp_.add(s, s, s);                      // S = 2 ((X + YY)^2 - XX - YYYY)
            fp_.sqr(t, zz);
            fp_.mul(t, t, a_);
            fp_.add(m, xx, xx);
            fp_.add(m, m, xx);
            fp_.add(m, m, t);                      // M = 3 XX + a ZZ^2
            fp_.sqr(r.x, m);
            fp_.sub(r.x, r.x, s);
            fp_.sub(r.x, r.x, s);                  // X3 = M^2 - 2S
            fp_.add(t, p.y, p.z);
            fp_.sqr(t, t);
            fp_.sub(t, t, yy);
            fp_.sub(r.z, t, zz);                   // Z3 = (Y + Z)^2 - YY - ZZ
            fp_.sub(t, s, r.x);
            fp_.mul(t, m, t);
            fp_.add(yyyy, yyyy, yyyy);
            fp_.add(yyyy, yyyy, yyyy);
            fp_.add(yyyy, yyyy, yyyy);
            fp_.sub(r.y, t, yyyy);                 // Y3 = M (S - X3) - 8 YYYY
        }
        return r;
    }

    // P + Q (add-2007-bl), any of them may be the infinity or equal
    jacobian add(jacobian const& p, jacobian const& q) const noexcept
    {
        if (p.is_infinity()) return q;
        if (q.is_infinity()) return p;
        elem z1z1, z2z2, u1, u2, s1, s2, h, i, j, rr, v, t;
        fp_.sqr(z1z1, p.z);
        fp_.sqr(z2z2, q.z);
        fp_.mul(u1, p.x, z2z2);
        fp_.mul(u2, q.x, z1z1);
        fp_.mul(s1, p.y, q.z);
        fp_.mul(s1, s1, z2z2);
        fp_.mul(s2, q.y, p.z);
        fp_.mul(s2, s2, z1z1);
        fp_.sub(h, u2, u1);
        fp_.sub(rr, s2, s1);
        if (h.is_zero()) {
            if (rr.is_zero()) return dbl(p);
            return infinity();
        }
        fp_.add(i, h, h);
        fp_.sqr(i, i);                             // I = (2H)^2
        fp_.mul(j, h, i);                          // J = H I
        fp_.add(rr, rr, rr);                       // r = 2 (S2 - S1)
        fp_.mul(v, u1, i);                         // V = U1 I
        jacobian r;
        fp_.sqr(r.x, rr);
        fp_.sub(r.x, r.x, j);
        fp_.sub(r.x, r.x, v);
        fp_.sub(r.x, r.x, v);                      // X3 = r^2 - J - 2V
        fp_.sub(t, v, r.x);
        fp_.mul(t, rr, t);
        fp_.mul(s1, s1, j);
        fp_.add(s1, s1, s1);
        fp_.sub(r.y, t, s1);                       // Y3 = r (V - X3) - 2 S1 J
        fp_.add(t, p.z, q.z);
        fp_.sqr(t, t);
        fp_.sub(t, t, z1z1);
        fp_.sub(t, t, z2z2);
        fp_.mul(r.z, t, h);                        // Z3 = ((Z1 + Z2)^2 - Z1Z1 - Z2Z2) H
        return r;
    }

    jacobian negate(jacobian const& p) const noexcept
    {
        jacobian r = p;
        fp_.neg(r.y, p.y);
        return r;
    }

    // kP, k a plain integer (any value below 2^(wN))
    jacobian mul(elem const& k, jacobian const& p) const noexcept
    {
        jacobian table[16];
        table[0] = infinity();
        table[1] = p;
        for (int i = 2; i < 16; ++i) table[i] = (i % 2) ? add(table[i - 1], p) : dbl(table[i / 2]);
        jacobian r = infinity();
        const size_t bits = k.bit_length();
        for (size_t w = (bits + 3) / 4; w-- > 0;) {
            r = dbl(dbl(dbl(dbl(r))));
            unsigned d = 0;
            for (int b = 3; b >= 0; --b) d = (d << 1) | (k.bit(4 * w + b) ? 1u : 0u);
            if (d) r = add(r, table[d]);
        }
        return r;
    }

    jacobian mul(elem const& k, affine const& p) const noexcept { return mul(k, to_jacobian(p)); }

    // kG
    jacobian mul_base(elem const& k) const noexcept { return mul(k, g_); }

    // the point from bytes: 04 || x || y, 02 / 03 || x (compressed, m = 3 mod 4 only), or x || y
    // (coord_size bytes each); false if the encoding is wrong or the point is not on the curve
    bool decode(affine& r, std::span<const unsigned char> s) const noexcept
    {
        const size_t n = coord_size_;
        const unsigned char* px;
        const unsigned char* py = nullptr;
        unsigned odd = 0;
        if (s.size() == 2 * n + 1 && s[0] == 4) {
            px = s.data() + 1;
            py = px + n;
        } else if (s.size() == 2 * n) {
            px = s.data();
            py = px + n;
        } else if (s.size() == n + 1 && (s[0] == 2 || s[0] == 3) && (fp_.modulus().v[0] & 3) == 3) {
            px = s.data() + 1;
            odd = s[0] & 1;
        } else {
            return false;
        }
        if (!fp_.from_bytes(r.x, px, n)) return false;
        r.infinity = false;
        if (py) {
            if (!fp_.from_bytes(r.y, py, n)) return false;
        } else {
            elem rhs;
            fp_.sqr(rhs, r.x);
            fp_.add(rhs, rhs, a_);
            fp_.mul(rhs, rhs, r.x);
            fp_.add(rhs, rhs, b_);
            if (!fp_.sqrt(r.y, rhs)) return false;
            if ((fp_.from_mont(r.y).v[0] & 1) != odd) fp_.neg(r.y, r.y);
        }
        return on_curve(r);
    }

    // 04 || x || y (2 coord_size + 1 bytes)
    void encode(unsigned char* out, affine const& p) const noexcept
    {
        out[0] = 4;
        fp_.to_bytes(out + 1, p.x, coord_size_);
        fp_.to_bytes(out + 1 + coord_size_, p.y, coord_size_);
    }

    // 02 / 03 || x (coord_size + 1 bytes)
    void encode_compressed(unsigned char* out, affine const& p) const noexcept
    {
        out[0] = static_cast<unsigned char>(2 | (fp_.from_mont(p.y).v[0] & 1));
        fp_.to_bytes(out + 1, p.x, coord_size_);
    }

private:
    field fp_, fn_;
    elem a_, b_;
    affine g_;
    bool a_is_m3_;
    size_t coord_size_, scalar_size_;
};

}
