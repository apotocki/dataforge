/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// ML-KEM (FIPS 203): the algorithms of its sections 4 to 7 as written there (the NTT over Z_3329, the sampling,
// K-PKE, the internal KEM). Not constant-time.

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "keccak_xof.hpp"
#include "random.hpp"

namespace dataforge {

template <unsigned K, unsigned Eta1, unsigned Du, unsigned Dv>
struct ml_kem_params
{
    static constexpr unsigned k = K, eta1 = Eta1, eta2 = 2, du = Du, dv = Dv;
    static constexpr size_t public_key_size = 384 * K + 32;          // ek
    static constexpr size_t expanded_private_key_size = 768 * K + 96; // dk
    static constexpr size_t seed_size = 64;                           // d || z
    static constexpr size_t ciphertext_size = 32 * (Du * K + Dv);
    static constexpr size_t shared_secret_size = 32;
};

struct ml_kem_512_t : ml_kem_params<2, 3, 10, 4> { static constexpr const char* name = "ml-kem-512"; };
struct ml_kem_768_t : ml_kem_params<3, 2, 10, 4> { static constexpr const char* name = "ml-kem-768"; };
struct ml_kem_1024_t : ml_kem_params<4, 2, 11, 5> { static constexpr const char* name = "ml-kem-1024"; };

inline constexpr ml_kem_512_t ml_kem_512{};
inline constexpr ml_kem_768_t ml_kem_768{};
inline constexpr ml_kem_1024_t ml_kem_1024{};

namespace ml_kem_detail {

using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;
using keccak_xof_detail::keccak;

inline constexpr uint32_t q = 3329;
inline constexpr unsigned n = 256;

using poly = std::array<uint32_t, n>; // coefficients in [0, q)

constexpr uint32_t pow_mod(uint32_t b, uint32_t e)
{
    uint64_t r = 1, x = b;
    for (; e; e >>= 1, x = x * x % q) if (e & 1) r = r * x % q;
    return static_cast<uint32_t>(r);
}

constexpr unsigned bitrev7(unsigned i)
{
    unsigned r = 0;
    for (int b = 0; b < 7; ++b) r |= ((i >> b) & 1u) << (6 - b);
    return r;
}

// zeta^BitRev7(i) and the gammas zeta^(2 BitRev7(i) + 1), zeta = 17 (FIPS 203 appendix A)
inline constexpr auto zetas = [] {
    std::array<uint32_t, 128> z{};
    for (unsigned i = 0; i < 128; ++i) z[i] = pow_mod(17, bitrev7(i));
    return z;
}();

inline constexpr auto gammas = [] {
    std::array<uint32_t, 128> g{};
    for (unsigned i = 0; i < 128; ++i) g[i] = pow_mod(17, 2 * bitrev7(i) + 1);
    return g;
}();

inline uint32_t mulq(uint32_t a, uint32_t b) { return static_cast<uint32_t>(uint64_t{ a } * b % q); }
inline uint32_t addq(uint32_t a, uint32_t b) { const uint32_t r = a + b; return r >= q ? r - q : r; }
inline uint32_t subq(uint32_t a, uint32_t b) { return a >= b ? a - b : a + q - b; }

// algorithm 9
inline void ntt(poly& f)
{
    unsigned i = 1;
    for (unsigned len = 128; len >= 2; len /= 2) {
        for (unsigned start = 0; start < n; start += 2 * len) {
            const uint32_t zeta = zetas[i++];
            for (unsigned j = start; j < start + len; ++j) {
                const uint32_t t = mulq(zeta, f[j + len]);
                f[j + len] = subq(f[j], t);
                f[j] = addq(f[j], t);
            }
        }
    }
}

// algorithm 10
inline void inv_ntt(poly& f)
{
    unsigned i = 127;
    for (unsigned len = 2; len <= 128; len *= 2) {
        for (unsigned start = 0; start < n; start += 2 * len) {
            const uint32_t zeta = zetas[i--];
            for (unsigned j = start; j < start + len; ++j) {
                const uint32_t t = f[j];
                f[j] = addq(t, f[j + len]);
                f[j + len] = mulq(zeta, subq(f[j + len], t));
            }
        }
    }
    for (auto& c : f) c = mulq(c, 3303); // 128^-1 mod q
}

// algorithms 11, 12: the product in the NTT domain, added to h
inline void multiply_add(poly& h, poly const& f, poly const& g)
{
    for (unsigned i = 0; i < 128; ++i) {
        const uint32_t a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g[2 * i], b1 = g[2 * i + 1];
        const uint32_t c0 = addq(mulq(a0, b0), mulq(mulq(a1, b1), gammas[i]));
        const uint32_t c1 = addq(mulq(a0, b1), mulq(a1, b0));
        h[2 * i] = addq(h[2 * i], c0);
        h[2 * i + 1] = addq(h[2 * i + 1], c1);
    }
}

inline void add(poly& f, poly const& g) { for (unsigned i = 0; i < n; ++i) f[i] = addq(f[i], g[i]); }

// algorithms 5, 6: ByteEncode_d, ByteDecode_d (d = 12: the values mod q)
inline void byte_encode(unsigned char* out, poly const& f, unsigned d)
{
    std::fill(out, out + 32 * d, static_cast<unsigned char>(0));
    for (unsigned i = 0; i < n; ++i) {
        for (unsigned j = 0; j < d; ++j) {
            const unsigned bit = i * d + j;
            out[bit / 8] |= static_cast<unsigned char>(((f[i] >> j) & 1u) << (bit % 8));
        }
    }
}

inline poly byte_decode(const unsigned char* in, unsigned d)
{
    poly f{};
    for (unsigned i = 0; i < n; ++i) {
        uint32_t v = 0;
        for (unsigned j = 0; j < d; ++j) {
            const unsigned bit = i * d + j;
            v |= static_cast<uint32_t>((in[bit / 8] >> (bit % 8)) & 1u) << j;
        }
        f[i] = d == 12 ? v % q : v;
    }
    return f;
}

// Compress_d, Decompress_d (4.7, 4.8)
inline uint32_t compress(uint32_t x, unsigned d) { return static_cast<uint32_t>(((uint64_t{ x } << d) + q / 2) / q) & ((1u << d) - 1); }
inline uint32_t decompress(uint32_t y, unsigned d) { return static_cast<uint32_t>((uint64_t{ y } * q + (uint64_t{ 1 } << (d - 1))) >> d); }

inline poly compressed(poly f, unsigned d) { for (auto& c : f) c = compress(c, d); return f; }
inline poly decompressed(poly f, unsigned d) { for (auto& c : f) c = decompress(c, d); return f; }

// algorithm 7: SampleNTT(rho || j || i)
inline poly sample_ntt(cspan rho, unsigned char j, unsigned char i)
{
    keccak x = keccak_xof_detail::shake128();
    x.absorb(rho).absorb(j).absorb(i);
    poly a{};
    unsigned k = 0;
    while (k < n) {
        unsigned char c[3];
        x.squeeze(c, 3);
        const uint32_t d1 = c[0] + 256u * (c[1] & 15u), d2 = (c[1] >> 4) + 16u * c[2];
        if (d1 < q) a[k++] = d1;
        if (d2 < q && k < n) a[k++] = d2;
    }
    return a;
}

// algorithm 8: SamplePolyCBD_eta(PRF_eta(s, N)), PRF = SHAKE256(s || N, 64 eta)
inline poly sample_cbd(cspan s, unsigned char nonce, unsigned eta)
{
    keccak x = keccak_xof_detail::shake256();
    x.absorb(s).absorb(nonce);
    const bytes b = x.squeeze(64 * eta);
    auto bit = [&](unsigned k) { return (b[k / 8] >> (k % 8)) & 1u; };
    poly f{};
    for (unsigned i = 0; i < n; ++i) {
        uint32_t xs = 0, ys = 0;
        for (unsigned j = 0; j < eta; ++j) {
            xs += bit(2 * i * eta + j);
            ys += bit(2 * i * eta + eta + j);
        }
        f[i] = subq(xs, ys);
    }
    return f;
}

template <typename P>
using matrix = std::array<std::array<poly, P::k>, P::k>;

template <typename P>
using vec = std::array<poly, P::k>;

// A_hat[i][j] = SampleNTT(rho || j || i)
template <typename P>
matrix<P> expand_a(cspan rho)
{
    matrix<P> a;
    for (unsigned i = 0; i < P::k; ++i)
        for (unsigned j = 0; j < P::k; ++j) a[i][j] = sample_ntt(rho, static_cast<unsigned char>(j), static_cast<unsigned char>(i));
    return a;
}

inline bytes hash_g(cspan a, cspan b = {}) // SHA3-512
{
    keccak x = keccak_xof_detail::sha3_512();
    x.absorb(a).absorb(b);
    return x.squeeze(64);
}

inline bytes hash_h(cspan a) // SHA3-256
{
    keccak x = keccak_xof_detail::sha3_256();
    x.absorb(a);
    return x.squeeze(32);
}

// algorithm 13: K-PKE.KeyGen(d) -> (ek, dk_pke)
template <typename P>
void pke_keygen(cspan d, bytes& ek, bytes& dk)
{
    const unsigned char kb = static_cast<unsigned char>(P::k);
    const bytes g = hash_g(d, cspan{ &kb, 1 });
    const cspan rho{ g.data(), 32 }, sigma{ g.data() + 32, 32 };
    const matrix<P> a = expand_a<P>(rho);
    unsigned char nonce = 0;
    vec<P> s, e;
    for (auto& p : s) { p = sample_cbd(sigma, nonce++, P::eta1); ntt(p); }
    for (auto& p : e) { p = sample_cbd(sigma, nonce++, P::eta1); ntt(p); }
    ek.assign(P::public_key_size, 0);
    dk.assign(384 * P::k, 0);
    for (unsigned i = 0; i < P::k; ++i) {
        poly t = e[i];
        for (unsigned j = 0; j < P::k; ++j) multiply_add(t, a[i][j], s[j]);
        byte_encode(ek.data() + 384 * i, t, 12);
        byte_encode(dk.data() + 384 * i, s[i], 12);
    }
    std::copy(rho.begin(), rho.end(), ek.begin() + 384 * P::k);
}

// algorithm 14: K-PKE.Encrypt(ek, m, r)
template <typename P>
bytes pke_encrypt(cspan ek, cspan m, cspan r)
{
    vec<P> t;
    for (unsigned i = 0; i < P::k; ++i) t[i] = byte_decode(ek.data() + 384 * i, 12);
    const cspan rho = ek.subspan(384 * P::k, 32);
    const matrix<P> a = expand_a<P>(rho);
    unsigned char nonce = 0;
    vec<P> y, e1;
    for (auto& p : y) { p = sample_cbd(r, nonce++, P::eta1); ntt(p); }
    for (auto& p : e1) p = sample_cbd(r, nonce++, P::eta2);
    const poly e2 = sample_cbd(r, nonce++, P::eta2);
    bytes c(P::ciphertext_size);
    for (unsigned i = 0; i < P::k; ++i) {
        poly u{};
        for (unsigned j = 0; j < P::k; ++j) multiply_add(u, a[j][i], y[j]); // A_hat transposed
        inv_ntt(u);
        add(u, e1[i]);
        byte_encode(c.data() + 32 * P::du * i, compressed(u, P::du), P::du);
    }
    poly v{};
    for (unsigned i = 0; i < P::k; ++i) multiply_add(v, t[i], y[i]);
    inv_ntt(v);
    add(v, e2);
    add(v, decompressed(byte_decode(m.data(), 1), 1));
    byte_encode(c.data() + 32 * P::du * P::k, compressed(v, P::dv), P::dv);
    return c;
}

// algorithm 15: K-PKE.Decrypt(dk_pke, c)
template <typename P>
bytes pke_decrypt(cspan dk, cspan c)
{
    poly w = decompressed(byte_decode(c.data() + 32 * P::du * P::k, P::dv), P::dv);
    poly su{};
    for (unsigned i = 0; i < P::k; ++i) {
        poly u = decompressed(byte_decode(c.data() + 32 * P::du * i, P::du), P::du);
        ntt(u);
        multiply_add(su, byte_decode(dk.data() + 384 * i, 12), u);
    }
    inv_ntt(su);
    for (unsigned i = 0; i < n; ++i) w[i] = subq(w[i], su[i]);
    bytes m(32);
    byte_encode(m.data(), compressed(w, 1), 1);
    return m;
}

template <typename P>
[[noreturn]] void fail(std::string const& what) { throw std::invalid_argument(std::string(P::name) + ": " + what); }

// algorithm 16: ML-KEM.KeyGen_internal(d, z) -> (ek, dk)
template <typename P>
void keygen(cspan seed, bytes& ek, bytes& dk)
{
    bytes dk_pke;
    pke_keygen<P>(seed.first(32), ek, dk_pke);
    dk = std::move(dk_pke);
    dk.insert(dk.end(), ek.begin(), ek.end());
    const bytes h = hash_h(ek);
    dk.insert(dk.end(), h.begin(), h.end());
    dk.insert(dk.end(), seed.begin() + 32, seed.end());
}

// the modulus check of 7.2: the 12-bit values are below q
template <typename P>
bool check_public(cspan ek)
{
    if (ek.size() != P::public_key_size) return false;
    for (unsigned i = 0; i < P::k; ++i) {
        unsigned char back[384];
        byte_encode(back, byte_decode(ek.data() + 384 * i, 12), 12);
        if (!std::equal(back, back + 384, ek.begin() + 384 * i)) return false;
    }
    return true;
}

// the hash check of 7.3: H(ek) inside dk is the hash of the ek inside it
template <typename P>
bool check_private(cspan dk)
{
    if (dk.size() != P::expanded_private_key_size) return false;
    const cspan ek = dk.subspan(384 * P::k, P::public_key_size);
    const bytes h = hash_h(ek);
    return std::equal(h.begin(), h.end(), dk.begin() + 768 * P::k + 32);
}

// the expanded key of a private key given as the seed d || z or as the expanded key itself
template <typename P>
bytes expanded(cspan priv)
{
    if (priv.size() == P::seed_size) {
        bytes ek, dk;
        keygen<P>(priv, ek, dk);
        return dk;
    }
    if (priv.size() != P::expanded_private_key_size) fail<P>("wrong private key size, 64 (seed) or " + std::to_string(P::expanded_private_key_size) + " bytes expected");
    if (!check_private<P>(priv)) fail<P>("wrong private key (the hash of its encapsulation key does not match)");
    return bytes(priv.begin(), priv.end());
}

// algorithm 17: ML-KEM.Encaps_internal(ek, m) -> (K, c)
template <typename P>
void encaps(cspan ek, cspan m, bytes& key, bytes& c)
{
    const bytes g = hash_g(m, hash_h(ek));
    key.assign(g.begin(), g.begin() + 32);
    c = pke_encrypt<P>(ek, m, cspan{ g.data() + 32, 32 });
}

// algorithm 18: ML-KEM.Decaps_internal(dk, c) -> K (the implicit rejection: J(z || c) if c is not re-encrypted)
template <typename P>
bytes decaps(cspan dk, cspan c)
{
    const cspan dk_pke = dk.first(384 * P::k), ek = dk.subspan(384 * P::k, P::public_key_size),
        h = dk.subspan(768 * P::k + 32, 32), z = dk.subspan(768 * P::k + 64, 32);
    const bytes m = pke_decrypt<P>(dk_pke, c);
    const bytes g = hash_g(m, h);
    keccak j = keccak_xof_detail::shake256();
    j.absorb(z).absorb(c);
    const bytes reject = j.squeeze(32);
    const bytes c2 = pke_encrypt<P>(ek, m, cspan{ g.data() + 32, 32 });
    if (std::equal(c2.begin(), c2.end(), c.begin(), c.end())) return bytes(g.begin(), g.begin() + 32);
    return reject;
}

}

}
