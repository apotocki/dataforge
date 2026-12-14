/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// ML-DSA (FIPS 204): the algorithms of its sections 6 and 7 as written there (the NTT over Z_8380417, the
// encodings, the sampling, ML-DSA.KeyGen_internal, Sign_internal, Verify_internal). Not constant-time.

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "keccak_xof.hpp"
#include "random.hpp"

namespace dataforge {

template <unsigned K, unsigned L, unsigned Eta, unsigned Tau, unsigned Lambda, unsigned Gamma1Bits, uint32_t Gamma2, unsigned Omega>
struct ml_dsa_params
{
    static constexpr unsigned k = K, l = L, eta = Eta, tau = Tau, lambda = Lambda, omega = Omega;
    static constexpr int32_t gamma1 = int32_t{ 1 } << Gamma1Bits;
    static constexpr int32_t gamma2 = static_cast<int32_t>(Gamma2);
    static constexpr int32_t beta = static_cast<int32_t>(Tau * Eta);
    static constexpr unsigned gamma1_bits = Gamma1Bits;
    static constexpr unsigned eta_bits = Eta == 2 ? 3 : 4;                       // bitlen(2 eta)
    static constexpr unsigned w1_bits = Gamma2 == (8380417 - 1) / 88 ? 6 : 4;    // bitlen((q - 1) / (2 gamma2) - 1)
    static constexpr size_t ctilde_size = Lambda / 4;
    static constexpr size_t seed_size = 32;                                       // xi
    static constexpr size_t public_key_size = 32 + 320 * K;
    static constexpr size_t expanded_private_key_size = 128 + 32 * ((K + L) * eta_bits + 13 * K);
    static constexpr size_t signature_size = Lambda / 4 + 32 * L * (1 + Gamma1Bits) + Omega + K;
};

struct ml_dsa_44_t : ml_dsa_params<4, 4, 2, 39, 128, 17, (8380417 - 1) / 88, 80> { static constexpr const char* name = "ml-dsa-44"; };
struct ml_dsa_65_t : ml_dsa_params<6, 5, 4, 49, 192, 19, (8380417 - 1) / 32, 55> { static constexpr const char* name = "ml-dsa-65"; };
struct ml_dsa_87_t : ml_dsa_params<8, 7, 2, 60, 256, 19, (8380417 - 1) / 32, 75> { static constexpr const char* name = "ml-dsa-87"; };

inline constexpr ml_dsa_44_t ml_dsa_44{};
inline constexpr ml_dsa_65_t ml_dsa_65{};
inline constexpr ml_dsa_87_t ml_dsa_87{};

namespace ml_dsa_detail {

using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;
using keccak_xof_detail::keccak;

inline constexpr int32_t q = 8380417;
inline constexpr unsigned n = 256;
inline constexpr unsigned d = 13;

using poly = std::array<int32_t, n>; // in [0, q) unless said otherwise

constexpr int32_t pow_mod(int64_t b, uint32_t e)
{
    int64_t r = 1;
    for (; e; e >>= 1, b = b * b % q) if (e & 1) r = r * b % q;
    return static_cast<int32_t>(r);
}

constexpr unsigned bitrev8(unsigned i)
{
    unsigned r = 0;
    for (int b = 0; b < 8; ++b) r |= ((i >> b) & 1u) << (7 - b);
    return r;
}

// zeta^BitRev8(k), zeta = 1753 (FIPS 204 appendix B)
inline constexpr auto zetas = [] {
    std::array<int32_t, 256> z{};
    for (unsigned k = 0; k < 256; ++k) z[k] = pow_mod(1753, bitrev8(k));
    return z;
}();

inline int32_t modq(int64_t a) { int64_t r = a % q; return static_cast<int32_t>(r < 0 ? r + q : r); }
inline int32_t mulq(int32_t a, int32_t b) { return modq(int64_t{ a } * b); }

// algorithm 41
inline void ntt(poly& w)
{
    unsigned m = 0;
    for (unsigned len = 128; len >= 1; len /= 2) {
        for (unsigned start = 0; start < n; start += 2 * len) {
            const int32_t z = zetas[++m];
            for (unsigned j = start; j < start + len; ++j) {
                const int32_t t = mulq(z, w[j + len]);
                w[j + len] = modq(int64_t{ w[j] } - t);
                w[j] = modq(int64_t{ w[j] } + t);
            }
        }
    }
}

// algorithm 42
inline void inv_ntt(poly& w)
{
    unsigned m = 256;
    for (unsigned len = 1; len < n; len *= 2) {
        for (unsigned start = 0; start < n; start += 2 * len) {
            const int32_t z = q - zetas[--m];
            for (unsigned j = start; j < start + len; ++j) {
                const int32_t t = w[j];
                w[j] = modq(int64_t{ t } + w[j + len]);
                w[j + len] = mulq(z, modq(int64_t{ t } - w[j + len]));
            }
        }
    }
    for (auto& c : w) c = mulq(c, 8347681); // 256^-1 mod q
}

inline void multiply_add(poly& h, poly const& a, poly const& b)
{
    for (unsigned i = 0; i < n; ++i) h[i] = modq(int64_t{ h[i] } + int64_t{ a[i] } * b[i]);
}

inline poly pointwise(poly const& a, poly const& b)
{
    poly r;
    for (unsigned i = 0; i < n; ++i) r[i] = mulq(a[i], b[i]);
    return r;
}

// r mod+- alpha: in (-alpha/2, alpha/2]
inline int32_t mod_pm(int32_t r, int32_t alpha)
{
    int32_t r0 = r % alpha;
    if (r0 < 0) r0 += alpha;
    if (r0 > alpha / 2) r0 -= alpha;
    return r0;
}

// the centered value of a coefficient in [0, q)
inline int32_t centered(int32_t a) { return a > (q - 1) / 2 ? a - q : a; }

// ||w||_inf of the centered coefficients
inline int32_t inf_norm(poly const& w)
{
    int32_t m = 0;
    for (int32_t c : w) m = (std::max)(m, std::abs(centered(c)));
    return m;
}

// algorithm 35
inline void power2round(int32_t r, int32_t& r1, int32_t& r0)
{
    r0 = mod_pm(r, 1 << d);
    r1 = (r - r0) >> d;
}

// algorithm 36
template <typename P>
void decompose(int32_t r, int32_t& r1, int32_t& r0)
{
    r0 = mod_pm(r, 2 * P::gamma2);
    if (r - r0 == q - 1) { r1 = 0; r0 -= 1; }
    else r1 = (r - r0) / (2 * P::gamma2);
}

template <typename P> int32_t high_bits(int32_t r) { int32_t r1, r0; decompose<P>(r, r1, r0); return r1; }
template <typename P> int32_t low_bits(int32_t r) { int32_t r1, r0; decompose<P>(r, r1, r0); return r0; }

// algorithm 40
template <typename P>
int32_t use_hint(bool h, int32_t r)
{
    const int32_t m = (q - 1) / (2 * P::gamma2);
    int32_t r1, r0;
    decompose<P>(r, r1, r0);
    if (h && r0 > 0) return (r1 + 1) % m;
    if (h && r0 <= 0) return (r1 - 1 + m) % m;
    return r1;
}

// the bits, least significant first (algorithms 16 to 19)
struct bit_writer
{
    bytes& out;
    size_t bit = 0;
    void put(uint32_t v, unsigned bits)
    {
        for (unsigned j = 0; j < bits; ++j, ++bit) {
            if (bit / 8 >= out.size()) out.push_back(0);
            out[bit / 8] |= static_cast<unsigned char>(((v >> j) & 1u) << (bit % 8));
        }
    }
};

struct bit_reader
{
    cspan in;
    size_t bit = 0;
    uint32_t get(unsigned bits)
    {
        uint32_t v = 0;
        for (unsigned j = 0; j < bits; ++j, ++bit) v |= static_cast<uint32_t>((in[bit / 8] >> (bit % 8)) & 1u) << j;
        return v;
    }
};

// SimpleBitPack: the values in [0, 2^bits)
inline void simple_pack(bytes& out, poly const& w, unsigned bits)
{
    bit_writer b{ out, out.size() * 8 };
    for (int32_t c : w) b.put(static_cast<uint32_t>(c), bits);
}

// BitPack(w, a, b): b - w_i in bits bits (w centered)
inline void pack(bytes& out, poly const& w, int32_t b, unsigned bits)
{
    bit_writer wr{ out, out.size() * 8 };
    for (int32_t c : w) wr.put(static_cast<uint32_t>(b - centered(c)), bits);
}

inline poly simple_unpack(bit_reader& r, unsigned bits)
{
    poly w;
    for (auto& c : w) c = static_cast<int32_t>(r.get(bits));
    return w;
}

// BitUnpack: w_i = b - z_i, back in [0, q)
inline poly unpack(bit_reader& r, int32_t b, unsigned bits)
{
    poly w;
    for (auto& c : w) c = modq(int64_t{ b } - r.get(bits));
    return w;
}

template <typename P> using vec_k = std::array<poly, P::k>;
template <typename P> using vec_l = std::array<poly, P::l>;
template <typename P> using matrix = std::array<vec_l<P>, P::k>;
template <typename P> using hints = std::array<std::array<bool, n>, P::k>;

// algorithm 20: HintBitPack
template <typename P>
void hint_pack(bytes& out, hints<P> const& h)
{
    const size_t base = out.size();
    out.resize(base + P::omega + P::k, 0);
    size_t index = 0;
    for (unsigned i = 0; i < P::k; ++i) {
        for (unsigned j = 0; j < n; ++j) if (h[i][j]) out[base + index++] = static_cast<unsigned char>(j);
        out[base + P::omega + i] = static_cast<unsigned char>(index);
    }
}

// algorithm 21: HintBitUnpack; false if malformed
template <typename P>
bool hint_unpack(cspan y, hints<P>& h)
{
    for (auto& r : h) r.fill(false);
    size_t index = 0;
    for (unsigned i = 0; i < P::k; ++i) {
        const size_t end = y[P::omega + i];
        if (end < index || end > P::omega) return false;
        const size_t first = index;
        while (index < end) {
            if (index > first && y[index - 1] >= y[index]) return false;
            h[i][y[index]] = true;
            ++index;
        }
    }
    for (size_t i = index; i < P::omega; ++i) if (y[i] != 0) return false;
    return true;
}

inline bytes shake256(std::initializer_list<cspan> parts, size_t len)
{
    keccak x = keccak_xof_detail::shake256();
    for (auto p : parts) x.absorb(p);
    return x.squeeze(len);
}

// algorithm 29: SampleInBall(rho)
template <typename P>
poly sample_in_ball(cspan rho)
{
    keccak x = keccak_xof_detail::shake256();
    x.absorb(rho);
    unsigned char s[8];
    x.squeeze(s, 8);
    poly c{};
    for (unsigned i = n - P::tau; i < n; ++i) {
        unsigned char j;
        do x.squeeze(&j, 1); while (j > i);
        c[i] = c[j];
        const unsigned bit = i + P::tau - n;
        c[j] = ((s[bit / 8] >> (bit % 8)) & 1u) ? q - 1 : 1;
    }
    return c;
}

// algorithm 30: RejNTTPoly(rho || s || r)
inline poly rej_ntt_poly(cspan rho, unsigned char s, unsigned char r)
{
    keccak x = keccak_xof_detail::shake128();
    x.absorb(rho).absorb(s).absorb(r);
    poly a{};
    for (unsigned j = 0; j < n;) {
        unsigned char b[3];
        x.squeeze(b, 3);
        const int32_t z = (int32_t{ b[2] & 127 } << 16) | (int32_t{ b[1] } << 8) | b[0];
        if (z < q) a[j++] = z;
    }
    return a;
}

// algorithm 31: RejBoundedPoly(rho' || IntegerToBytes(r, 2))
template <typename P>
poly rej_bounded_poly(cspan rho, uint16_t r)
{
    keccak x = keccak_xof_detail::shake256();
    const unsigned char rb[2] = { static_cast<unsigned char>(r), static_cast<unsigned char>(r >> 8) };
    x.absorb(rho).absorb(cspan{ rb, 2 });
    auto coeff = [](unsigned b, int32_t& v) { // algorithm 15: CoeffFromHalfByte
        if (P::eta == 2 && b < 15) { v = 2 - static_cast<int32_t>(b % 5); return true; }
        if (P::eta == 4 && b < 9) { v = 4 - static_cast<int32_t>(b); return true; }
        return false;
    };
    poly a{};
    for (unsigned j = 0; j < n;) {
        unsigned char z;
        x.squeeze(&z, 1);
        int32_t v;
        if (coeff(z & 15u, v)) a[j++] = modq(v);
        if (j < n && coeff(z >> 4, v)) a[j++] = modq(v);
    }
    return a;
}

// algorithm 32: ExpandA, A_hat[r][s] = RejNTTPoly(rho || s || r)
template <typename P>
matrix<P> expand_a(cspan rho)
{
    matrix<P> a;
    for (unsigned r = 0; r < P::k; ++r)
        for (unsigned s = 0; s < P::l; ++s) a[r][s] = rej_ntt_poly(rho, static_cast<unsigned char>(s), static_cast<unsigned char>(r));
    return a;
}

// algorithm 34: ExpandMask(rho'', mu)
template <typename P>
vec_l<P> expand_mask(cspan rho, unsigned kappa)
{
    vec_l<P> y;
    const unsigned c = 1 + P::gamma1_bits;
    for (unsigned r = 0; r < P::l; ++r) {
        const unsigned v = kappa + r;
        const unsigned char nb[2] = { static_cast<unsigned char>(v), static_cast<unsigned char>(v >> 8) };
        const bytes b = shake256({ rho, cspan{ nb, 2 } }, 32 * c);
        bit_reader rd{ b };
        y[r] = unpack(rd, P::gamma1, c);
    }
    return y;
}

template <typename P>
vec_k<P> mat_mul(matrix<P> const& a, vec_l<P> const& v_hat)
{
    vec_k<P> w;
    for (unsigned i = 0; i < P::k; ++i) {
        w[i].fill(0);
        for (unsigned j = 0; j < P::l; ++j) multiply_add(w[i], a[i][j], v_hat[j]);
        inv_ntt(w[i]);
    }
    return w;
}

// the parts of an expanded private key (algorithm 25)
template <typename P>
struct private_key
{
    bytes rho, key, tr;
    vec_l<P> s1;
    vec_k<P> s2, t0;
};

template <typename P>
[[noreturn]] void fail(std::string const& what) { throw std::invalid_argument(std::string(P::name) + ": " + what); }

// algorithm 6: ML-DSA.KeyGen_internal(xi) -> (pk, sk)
template <typename P>
void keygen(cspan xi, bytes& pk, bytes& sk)
{
    const unsigned char kl[2] = { static_cast<unsigned char>(P::k), static_cast<unsigned char>(P::l) };
    const bytes h = shake256({ xi, cspan{ kl, 2 } }, 128);
    const cspan rho{ h.data(), 32 }, rho1{ h.data() + 32, 64 }, key{ h.data() + 96, 32 };
    const matrix<P> a = expand_a<P>(rho);
    vec_l<P> s1, s1_hat;
    vec_k<P> s2;
    for (unsigned r = 0; r < P::l; ++r) { s1[r] = rej_bounded_poly<P>(rho1, static_cast<uint16_t>(r)); s1_hat[r] = s1[r]; ntt(s1_hat[r]); }
    for (unsigned r = 0; r < P::k; ++r) s2[r] = rej_bounded_poly<P>(rho1, static_cast<uint16_t>(r + P::l));
    vec_k<P> t = mat_mul<P>(a, s1_hat), t1, t0;
    for (unsigned i = 0; i < P::k; ++i) {
        for (unsigned j = 0; j < n; ++j) {
            int32_t r1, r0;
            power2round(modq(int64_t{ t[i][j] } + s2[i][j]), r1, r0);
            t1[i][j] = r1;
            t0[i][j] = modq(r0);
        }
    }
    pk.assign(rho.begin(), rho.end());
    for (auto const& p : t1) simple_pack(pk, p, 10);
    const bytes tr = shake256({ pk }, 64);
    sk.assign(rho.begin(), rho.end());
    sk.insert(sk.end(), key.begin(), key.end());
    sk.insert(sk.end(), tr.begin(), tr.end());
    for (auto const& p : s1) pack(sk, p, P::eta, P::eta_bits);
    for (auto const& p : s2) pack(sk, p, P::eta, P::eta_bits);
    for (auto const& p : t0) pack(sk, p, 1 << (d - 1), d);
}

// algorithm 25: skDecode (the coefficients of s1, s2 must be in [-eta, eta]); false if not
template <typename P>
bool decode_private(cspan sk, private_key<P>& k)
{
    if (sk.size() != P::expanded_private_key_size) return false;
    k.rho.assign(sk.begin(), sk.begin() + 32);
    k.key.assign(sk.begin() + 32, sk.begin() + 64);
    k.tr.assign(sk.begin() + 64, sk.begin() + 128);
    bit_reader r{ sk.subspan(128) };
    auto bounded = [&](poly& p) {
        for (auto& c : p) {
            const int32_t z = static_cast<int32_t>(r.get(P::eta_bits));
            if (z > 2 * static_cast<int32_t>(P::eta)) return false;
            c = modq(int64_t{ P::eta } - z);
        }
        return true;
    };
    for (auto& p : k.s1) if (!bounded(p)) return false;
    for (auto& p : k.s2) if (!bounded(p)) return false;
    for (auto& p : k.t0) p = unpack(r, 1 << (d - 1), d);
    return true;
}

// the public key rho || t1 of the parts of a private key (t = A s1 + s2, t1 its high bits)
template <typename P>
bytes public_of(private_key<P> const& k)
{
    const matrix<P> a = expand_a<P>(k.rho);
    vec_l<P> s1_hat = k.s1;
    for (auto& p : s1_hat) ntt(p);
    const vec_k<P> t = mat_mul<P>(a, s1_hat);
    bytes pk(k.rho.begin(), k.rho.end());
    for (unsigned i = 0; i < P::k; ++i) {
        poly t1;
        for (unsigned j = 0; j < n; ++j) {
            int32_t r1, r0;
            power2round(modq(int64_t{ t[i][j] } + k.s2[i][j]), r1, r0);
            t1[j] = r1;
        }
        simple_pack(pk, t1, 10);
    }
    return pk;
}

template <typename P>
bytes w1_encode(vec_k<P> const& w1)
{
    bytes o;
    for (auto const& p : w1) simple_pack(o, p, P::w1_bits);
    return o;
}

// algorithm 7: ML-DSA.Sign_internal with mu = H(tr || M', 64) given (the external mu of FIPS 204 6.2)
template <typename P>
bytes sign_mu(private_key<P> const& k, cspan mu, cspan rnd)
{
    vec_l<P> s1_hat = k.s1;
    vec_k<P> s2_hat = k.s2, t0_hat = k.t0;
    for (auto& p : s1_hat) ntt(p);
    for (auto& p : s2_hat) ntt(p);
    for (auto& p : t0_hat) ntt(p);
    const matrix<P> a = expand_a<P>(k.rho);
    const bytes rho2 = shake256({ k.key, rnd, mu }, 64);
    for (unsigned kappa = 0;; kappa += P::l) {
        const vec_l<P> y = expand_mask<P>(rho2, kappa);
        vec_l<P> y_hat = y;
        for (auto& p : y_hat) ntt(p);
        const vec_k<P> w = mat_mul<P>(a, y_hat);
        vec_k<P> w1;
        for (unsigned i = 0; i < P::k; ++i) for (unsigned j = 0; j < n; ++j) w1[i][j] = high_bits<P>(w[i][j]);
        const bytes ctilde = shake256({ mu, w1_encode<P>(w1) }, P::ctilde_size);
        poly c_hat = sample_in_ball<P>(ctilde);
        ntt(c_hat);
        vec_l<P> z;
        bool reject = false;
        for (unsigned i = 0; i < P::l && !reject; ++i) {
            poly cs1 = pointwise(c_hat, s1_hat[i]);
            inv_ntt(cs1);
            for (unsigned j = 0; j < n; ++j) z[i][j] = modq(int64_t{ y[i][j] } + cs1[j]);
            reject = inf_norm(z[i]) >= P::gamma1 - P::beta;
        }
        if (reject) continue;
        vec_k<P> wcs2;
        for (unsigned i = 0; i < P::k && !reject; ++i) {
            poly cs2 = pointwise(c_hat, s2_hat[i]);
            inv_ntt(cs2);
            for (unsigned j = 0; j < n; ++j) {
                wcs2[i][j] = modq(int64_t{ w[i][j] } - cs2[j]);
                if (std::abs(low_bits<P>(wcs2[i][j])) >= P::gamma2 - P::beta) { reject = true; break; }
            }
        }
        if (reject) continue;
        hints<P> h;
        unsigned ones = 0;
        for (unsigned i = 0; i < P::k && !reject; ++i) {
            poly ct0 = pointwise(c_hat, t0_hat[i]);
            inv_ntt(ct0);
            if (inf_norm(ct0) >= P::gamma2) { reject = true; break; }
            for (unsigned j = 0; j < n; ++j) {
                // MakeHint(-ct0, w - cs2 + ct0): HighBits(w - cs2 + ct0) != HighBits(w - cs2)
                const int32_t r = modq(int64_t{ wcs2[i][j] } + ct0[j]);
                h[i][j] = high_bits<P>(r) != high_bits<P>(wcs2[i][j]);
                ones += h[i][j];
            }
        }
        if (reject || ones > P::omega) continue;
        bytes sig(ctilde.begin(), ctilde.end());
        for (auto const& p : z) pack(sig, p, P::gamma1, 1 + P::gamma1_bits);
        hint_pack<P>(sig, h);
        return sig;
    }
}

// algorithm 8: ML-DSA.Verify_internal with mu given
template <typename P>
bool verify_mu(cspan pk, cspan mu, cspan sig)
{
    if (pk.size() != P::public_key_size || sig.size() != P::signature_size) return false;
    const cspan rho = pk.first(32);
    bit_reader pr{ pk.subspan(32) };
    vec_k<P> t1;
    for (auto& p : t1) p = simple_unpack(pr, 10);
    const cspan ctilde = sig.first(P::ctilde_size);
    bit_reader sr{ sig.subspan(P::ctilde_size) };
    vec_l<P> z;
    for (auto& p : z) p = unpack(sr, P::gamma1, 1 + P::gamma1_bits);
    hints<P> h;
    if (!hint_unpack<P>(sig.subspan(P::ctilde_size + 32 * P::l * (1 + P::gamma1_bits)), h)) return false;
    for (auto const& p : z) if (inf_norm(p) >= P::gamma1 - P::beta) return false;
    const matrix<P> a = expand_a<P>(rho);
    poly c_hat = sample_in_ball<P>(ctilde);
    ntt(c_hat);
    vec_l<P> z_hat = z;
    for (auto& p : z_hat) ntt(p);
    vec_k<P> w1;
    for (unsigned i = 0; i < P::k; ++i) {
        poly t = t1[i];
        for (auto& c : t) c = modq(int64_t{ c } << d);
        ntt(t);
        poly w{};
        for (unsigned j = 0; j < P::l; ++j) multiply_add(w, a[i][j], z_hat[j]);
        for (unsigned j = 0; j < n; ++j) w[j] = modq(int64_t{ w[j] } - int64_t{ c_hat[j] } * t[j]);
        inv_ntt(w);
        for (unsigned j = 0; j < n; ++j) w1[i][j] = use_hint<P>(h[i][j], w[j]);
    }
    const bytes c2 = shake256({ mu, w1_encode<P>(w1) }, P::ctilde_size);
    return std::equal(c2.begin(), c2.end(), ctilde.begin(), ctilde.end());
}

// mu = H(tr || M', 64) as a stream: tr, then the parts of M' (ML-DSA: 0, |ctx|, ctx, M; HashML-DSA: 1, |ctx|, ctx,
// the OID, PH(M))
class mu_hasher
{
public:
    explicit mu_hasher(cspan tr) : x_{ keccak_xof_detail::shake256() } { x_.absorb(tr); }
    mu_hasher& absorb(cspan p) { x_.absorb(p); return *this; }
    bytes finish() { return x_.squeeze(64); }

private:
    keccak x_;
};

// the expanded key of a private key given as the seed xi or as the expanded key itself
template <typename P>
bytes expanded(cspan priv)
{
    if (priv.size() == P::seed_size) {
        bytes pk, sk;
        keygen<P>(priv, pk, sk);
        return sk;
    }
    if (priv.size() != P::expanded_private_key_size) fail<P>("wrong private key size, 32 (seed) or " + std::to_string(P::expanded_private_key_size) + " bytes expected");
    return bytes(priv.begin(), priv.end());
}

}

}
