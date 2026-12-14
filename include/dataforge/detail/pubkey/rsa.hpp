/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// RSA (RFC 8017) on the integers of numetron: the keys of PKCS#1, RSAEP / RSADP (with the CRT), MGF1,
// EMSA-PSS, EMSA-PKCS1-v1_5, RSAES-OAEP, RSAES-PKCS1-v1_5 and the key generation (FIPS 186-5 A.1.3: random
// probable primes). Not constant-time.

#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include <numetron/modular.hpp>

#include "../quarks.hpp"
#include "../../ciphers/modes.hpp" // cipher_detail::as_byte_span
#include "../../hashes/hmac.hpp"   // hash_traits, make_hash, take_digest
#include "../../hashes/md5.hpp"
#include "../../hashes/sha1.hpp"
#include "../../hashes/sha2.hpp"
#include "../../hashes/sha3.hpp"
#include "../hashes/digest_generic_pusher.hpp"
#include "random.hpp"
#include "keys.hpp"

namespace dataforge {

enum class rsa_signature_scheme { pkcs1_v15, pss };

// the salt length of PSS: the length of the digest when signing and any when verifying (the default), the
// largest the key allows, or a number of bytes
inline constexpr size_t rsa_pss_salt_default = static_cast<size_t>(-1);
inline constexpr size_t rsa_pss_salt_max = static_cast<size_t>(-2);

struct rsa_signature_options
{
    rsa_signature_scheme scheme = rsa_signature_scheme::pkcs1_v15;
    size_t salt_length = rsa_pss_salt_default; // PSS; its MGF1 takes the hash of the signature
};

// the parts of an RSA private key, big-endian without leading zeros; d mod (p - 1), d mod (q - 1) and
// q^-1 mod p are the CRT values
struct rsa_key_components
{
    std::vector<unsigned char> n, e, d, p, q, dp, dq, qinv;

    rsa_key_components() = default;
    rsa_key_components(rsa_key_components const&) = default;
    rsa_key_components(rsa_key_components&&) = default;
    rsa_key_components& operator=(rsa_key_components const&) = default;
    rsa_key_components& operator=(rsa_key_components&&) = default;
    ~rsa_key_components()
    {
        for (auto* v : { &d, &p, &q, &dp, &dq, &qinv }) ecdsa_detail::wipe(v->data(), v->size());
    }
};

namespace rsa_detail {

using bigint = numetron::integer;
using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;
using ecdsa_detail::wipe;

[[noreturn]] inline void fail(std::string const& what) { throw std::invalid_argument("rsa: " + what); }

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
            static_assert(!HashQrkT::is_xof, "rsa: an extendable-output function (SHAKE) is not a hash for RSA");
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

// the OID of the hash in the DigestInfo of EMSA-PKCS1-v1_5 (RFC 8017 9.2, note 1); none: PSS only
template <typename HashQrkT> struct digest_oid { static constexpr const char* value = nullptr; };
template <> struct digest_oid<md5_qrk> { static constexpr const char* value = "1.2.840.113549.2.5"; };
template <> struct digest_oid<sha1_qrk> { static constexpr const char* value = "1.3.14.3.2.26"; };
template <sha2_type T> struct digest_oid<sha_qrk<sha2_type, T>>
{
    static constexpr const char* value =
        T == sha2_type::sha224 ? "2.16.840.1.101.3.4.2.4" : T == sha2_type::sha256 ? "2.16.840.1.101.3.4.2.1" :
        T == sha2_type::sha384 ? "2.16.840.1.101.3.4.2.2" : T == sha2_type::sha512 ? "2.16.840.1.101.3.4.2.3" :
        T == sha2_type::sha512_224 ? "2.16.840.1.101.3.4.2.5" : "2.16.840.1.101.3.4.2.6";
};
template <sha3_type T> struct digest_oid<sha_qrk<sha3_type, T>>
{
    static constexpr const char* value =
        T == sha3_type::sha3_224 ? "2.16.840.1.101.3.4.2.7" : T == sha3_type::sha3_256 ? "2.16.840.1.101.3.4.2.8" :
        T == sha3_type::sha3_384 ? "2.16.840.1.101.3.4.2.9" : T == sha3_type::sha3_512 ? "2.16.840.1.101.3.4.2.10" : nullptr;
};

// DigestInfo ::= SEQUENCE { SEQUENCE { the OID, NULL (or nothing) }, OCTET STRING digest }
inline bytes digest_info(const char* oid, cspan digest, bool with_null = true)
{
    bytes alg = der_detail::der_oid(oid);
    if (with_null) { alg.push_back(0x05); alg.push_back(0); }
    bytes c = der_detail::der_sequence(alg);
    der_detail::der_octets(c, digest.data(), digest.size());
    return der_detail::der_sequence(c);
}

// keys

struct public_key
{
    bigint n, e;
    size_t bits = 0; // of n
    size_t k = 0;    // the size of n in bytes
};

struct private_key : public_key
{
    bigint d, p, q, dp, dq, qinv;
};

inline void set_size(public_key& k)
{
    k.bits = numetron::bit_width(k.n);
    k.k = (k.bits + 7) / 8;
    if (k.bits < 512) fail("the modulus is shorter than 512 bits");
}

inline public_key load_public(cspan der)
{
    cspan n, e;
    if (!keys_detail::parse_rsa_public(der, n, e)) fail("wrong RSAPublicKey");
    public_key k;
    k.n = to_int(n);
    k.e = to_int(e);
    set_size(k);
    if (k.e >= k.n) fail("wrong RSAPublicKey (e >= n)");
    return k;
}

// the RSAPrivateKey, its values checked against each other
inline private_key load_private(cspan der)
{
    const keys_detail::rsa_private_view v = keys_detail::key_traits<rsa_key_t>::view(der);
    private_key k;
    k.n = to_int(v.n); k.e = to_int(v.e); k.d = to_int(v.d);
    k.p = to_int(v.p); k.q = to_int(v.q);
    k.dp = to_int(v.dp); k.dq = to_int(v.dq); k.qinv = to_int(v.qinv);
    set_size(k);
    const bigint p1 = k.p - 1, q1 = k.q - 1;
    const bool consistent = k.p > 1 && k.q > 1 && k.p * k.q == k.n && k.e < k.n && k.d < k.n
        && k.dp == k.d % p1 && k.dq == k.d % q1 && k.qinv < k.p && (k.qinv * k.q) % k.p == 1
        && (k.e * k.dp) % p1 == 1 && (k.e * k.dq) % q1 == 1;
    if (!consistent) fail("inconsistent RSAPrivateKey");
    return k;
}

inline bytes private_der(private_key const& k)
{
    bytes c;
    der_detail::der_small_integer(c, 0);
    for (bigint const* x : { &k.n, &k.e, &k.d, &k.p, &k.q, &k.dp, &k.dq, &k.qinv }) {
        bytes b = to_bytes(*x);
        der_detail::der_integer(c, b.data(), b.size());
        wipe(b.data(), b.size());
    }
    bytes r = der_detail::der_sequence(c);
    wipe(c.data(), c.size());
    return r;
}

// the CRT values from n, e, d, p, q
inline void complete(private_key& k)
{
    if (k.p < k.q) std::swap(k.p, k.q); // p > q, as the generation makes them
    k.dp = k.d % (k.p - 1);
    k.dq = k.d % (k.q - 1);
    auto qinv = numetron::invert(k.q, k.p);
    if (!qinv) fail("p and q are not coprime");
    k.qinv = std::move(*qinv);
}

// p and q from n, e, d (SP 800-56B C.2: k = d e - 1 = 2^t r; a random g with g^(2^i r) a nontrivial square root of 1)
template <typename GeneratorT>
inline void factor(private_key& k, GeneratorT& g)
{
    const bigint de1 = k.d * k.e - 1;
    if (de1 <= 0 || numetron::test_bit(de1, 0)) fail("d and e are not of this n");
    size_t t = 0;
    while (!numetron::test_bit(de1, t)) ++t;
    const bigint r = de1 >> static_cast<unsigned>(t);
    const bigint n1 = k.n - 1;
    for (int attempt = 0; attempt < 100; ++attempt) {
        const bigint base = numetron::random_below(k.n - 3, g) + 2;
        bigint y = numetron::powm(base, r, k.n);
        if (y == 1 || y == n1) continue;
        for (size_t i = 1; i <= t; ++i) {
            bigint x = (y * y) % k.n;
            if (x == 1) {
                k.p = numetron::gcd(y - 1, k.n);
                k.q = k.n / k.p;
                if (k.p * k.q != k.n || k.p == 1 || k.q == 1) fail("d and e are not of this n");
                return;
            }
            if (x == n1) break;
            y = std::move(x);
        }
    }
    fail("d and e are not of this n");
}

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

// RSAEP: m^e mod n, m < n
inline bigint encrypt_primitive(public_key const& k, bigint const& m)
{
    if (m >= k.n) fail("the message representative is out of range");
    return numetron::powm(m, k.e, k.n);
}

// RSADP / RSASP1 with the CRT, the result checked by the public operation (a fault would give a
// signature that tells the factors)
inline bigint decrypt_primitive(private_key const& k, bigint const& c)
{
    if (c >= k.n) fail("the representative is out of range");
    const bigint m1 = numetron::powm(c % k.p, k.dp, k.p);
    const bigint m2 = numetron::powm(c % k.q, k.dq, k.q);
    const bigint h = numetron::mod(k.qinv * (m1 - m2), k.p);
    bigint m = m2 + h * k.q;
    if (numetron::powm(m, k.e, k.n) != c) throw std::runtime_error("rsa: the private key operation failed its check");
    return m;
}

// MGF1 (RFC 8017 B.2.1)
template <typename HashQrkT>
bytes mgf1(hasher<HashQrkT>& h, cspan seed, size_t len)
{
    bytes out;
    out.reserve(len + 64);
    for (uint32_t counter = 0; out.size() < len; ++counter) {
        const unsigned char c[4] = { static_cast<unsigned char>(counter >> 24), static_cast<unsigned char>(counter >> 16),
            static_cast<unsigned char>(counter >> 8), static_cast<unsigned char>(counter) };
        h.reset();
        h.input(seed.data(), seed.size());
        h.input(c, 4);
        bytes d = h.digest();
        out.insert(out.end(), d.begin(), d.end());
    }
    out.resize(len);
    return out;
}

// EMSA-PSS-ENCODE (RFC 8017 9.1.1): emBits = modBits - 1
template <typename HashQrkT>
bytes pss_encode(HashQrkT const& hash, cspan m_hash, size_t em_bits, size_t salt_len, pubkey_random const& rng)
{
    hasher<HashQrkT> h{ hash };
    const size_t h_len = m_hash.size();
    const size_t em_len = (em_bits + 7) / 8;
    if (salt_len == rsa_pss_salt_default) salt_len = h_len;
    else if (salt_len == rsa_pss_salt_max) {
        if (em_len < h_len + 2) fail("the key is too short for the hash");
        salt_len = em_len - h_len - 2;
    }
    if (em_len < h_len + salt_len + 2) fail("the key is too short for the hash and the salt");
    bytes salt(salt_len);
    if (salt_len) pubkey_detail::fill_random(rng, salt.data(), salt_len);
    const unsigned char zeros[8] = {};
    h.reset();
    h.input(zeros, 8);
    h.input(m_hash.data(), h_len);
    h.input(salt.data(), salt_len);
    const bytes hh = h.digest();
    const size_t db_len = em_len - h_len - 1;
    bytes db(db_len);
    db[db_len - salt_len - 1] = 0x01;
    std::copy(salt.begin(), salt.end(), db.end() - salt_len);
    const bytes mask = mgf1(h, hh, db_len);
    for (size_t i = 0; i < db_len; ++i) db[i] ^= mask[i];
    db[0] &= static_cast<unsigned char>(0xff >> (8 * em_len - em_bits));
    bytes em = std::move(db);
    em.insert(em.end(), hh.begin(), hh.end());
    em.push_back(0xbc);
    return em;
}

// EMSA-PSS-VERIFY (RFC 8017 9.1.2); salt_len rsa_pss_salt_default: any
template <typename HashQrkT>
bool pss_verify(HashQrkT const& hash, cspan m_hash, cspan em, size_t em_bits, size_t salt_len)
{
    hasher<HashQrkT> h{ hash };
    const size_t h_len = m_hash.size();
    const size_t em_len = (em_bits + 7) / 8;
    if (em.size() != em_len || em_len < h_len + 2 || em.back() != 0xbc) return false;
    if (salt_len == rsa_pss_salt_max) salt_len = em_len - h_len - 2;
    if (salt_len != rsa_pss_salt_default && em_len < h_len + salt_len + 2) return false;
    const size_t db_len = em_len - h_len - 1;
    const cspan masked = em.first(db_len), hh = em.subspan(db_len, h_len);
    const unsigned char top_mask = static_cast<unsigned char>(0xff << (8 - (8 * em_len - em_bits)));
    if ((8 * em_len - em_bits) && (masked[0] & top_mask)) return false;
    bytes db = mgf1(h, hh, db_len);
    for (size_t i = 0; i < db_len; ++i) db[i] ^= masked[i];
    db[0] &= static_cast<unsigned char>(0xff >> (8 * em_len - em_bits));
    size_t i = 0;
    while (i < db_len && db[i] == 0) ++i;
    if (i == db_len || db[i] != 0x01) return false;
    const size_t found = db_len - i - 1; // the salt length the encoding has
    if (salt_len != rsa_pss_salt_default && found != salt_len) return false;
    const unsigned char zeros[8] = {};
    h.reset();
    h.input(zeros, 8);
    h.input(m_hash.data(), h_len);
    h.input(db.data() + i + 1, found);
    const bytes h2 = h.digest();
    return std::equal(h2.begin(), h2.end(), hh.begin(), hh.end());
}

// EMSA-PKCS1-v1_5-ENCODE (RFC 8017 9.2): 00 01 FF..FF 00 DigestInfo
inline bytes pkcs1_v15_encode(cspan t, size_t em_len)
{
    if (em_len < t.size() + 11) fail("the key is too short for the hash");
    bytes em(em_len, 0xff);
    em[0] = 0x00;
    em[1] = 0x01;
    em[em_len - t.size() - 1] = 0x00;
    std::copy(t.begin(), t.end(), em.end() - t.size());
    return em;
}

template <typename HashQrkT>
bytes sign_digest(private_key const& k, HashQrkT const& hash, cspan digest, rsa_signature_options const& o, pubkey_random const& rng)
{
    bytes em;
    if (o.scheme == rsa_signature_scheme::pss) {
        em = pss_encode(hash, digest, k.bits - 1, o.salt_length, rng);
    } else {
        constexpr const char* oid = digest_oid<HashQrkT>::value;
        if constexpr (oid == nullptr) {
            fail("PKCS#1 v1.5 has no DigestInfo for this hash; use PSS");
        } else {
            em = pkcs1_v15_encode(digest_info(oid, digest), k.k);
        }
    }
    return to_bytes(decrypt_primitive(k, to_int(em)), k.k);
}

template <typename HashQrkT>
bool verify_digest(public_key const& k, HashQrkT const& hash, cspan digest, cspan signature, rsa_signature_options const& o)
{
    if (signature.size() != k.k) return false;
    const bigint s = to_int(signature);
    if (s >= k.n) return false;
    const bigint m = numetron::powm(s, k.e, k.n);
    if (o.scheme == rsa_signature_scheme::pss) {
        const size_t em_bits = k.bits - 1, em_len = (em_bits + 7) / 8;
        if (bytes_of(m) > em_len) return false;
        const bytes em = to_bytes(m, em_len);
        return pss_verify(hash, digest, em, em_bits, o.salt_length);
    }
    constexpr const char* oid = digest_oid<HashQrkT>::value;
    if constexpr (oid == nullptr) {
        fail("PKCS#1 v1.5 has no DigestInfo for this hash; use PSS");
    } else {
        const bytes em = to_bytes(m, k.k);
        for (bool with_null : { true, false }) { // RFC 8017 9.2 note 2: the parameters absent too
            const bytes t = digest_info(oid, digest, with_null);
            if (k.k >= t.size() + 11 && em == pkcs1_v15_encode(t, k.k)) return true;
        }
        return false;
    }
}

// RSAES-OAEP (RFC 8017 7.1)
template <typename HashQrkT, typename MgfQrkT>
bytes oaep_encrypt(public_key const& k, HashQrkT const& hash, MgfQrkT const& mgf_hash, cspan label, cspan m, pubkey_random const& rng)
{
    hasher<HashQrkT> h{ hash };
    hasher<MgfQrkT> mh{ mgf_hash };
    const bytes l_hash = h.of(label);
    const size_t h_len = l_hash.size();
    if (k.k < 2 * h_len + 2 || m.size() > k.k - 2 * h_len - 2) fail("the message is too long for the key");
    const size_t db_len = k.k - h_len - 1;
    bytes db(db_len);
    std::copy(l_hash.begin(), l_hash.end(), db.begin());
    db[db_len - m.size() - 1] = 0x01;
    std::copy(m.begin(), m.end(), db.end() - m.size());
    bytes seed(h_len);
    pubkey_detail::fill_random(rng, seed.data(), h_len);
    const bytes db_mask = mgf1(mh, seed, db_len);
    for (size_t i = 0; i < db_len; ++i) db[i] ^= db_mask[i];
    const bytes seed_mask = mgf1(mh, db, h_len);
    for (size_t i = 0; i < h_len; ++i) seed[i] ^= seed_mask[i];
    bytes em(1, 0x00);
    em.insert(em.end(), seed.begin(), seed.end());
    em.insert(em.end(), db.begin(), db.end());
    const bytes c = to_bytes(encrypt_primitive(k, to_int(em)), k.k);
    wipe(em.data(), em.size());
    wipe(db.data(), db.size());
    return c;
}

[[noreturn]] inline void decryption_error() { throw std::runtime_error("rsa: decryption error"); }

template <typename HashQrkT, typename MgfQrkT>
bytes oaep_decrypt(private_key const& k, HashQrkT const& hash, MgfQrkT const& mgf_hash, cspan label, cspan c)
{
    hasher<HashQrkT> h{ hash };
    hasher<MgfQrkT> mh{ mgf_hash };
    const bytes l_hash = h.of(label);
    const size_t h_len = l_hash.size();
    if (c.size() != k.k || k.k < 2 * h_len + 2) decryption_error();
    const bigint ci = to_int(c);
    if (ci >= k.n) decryption_error();
    bytes em = to_bytes(decrypt_primitive(k, ci), k.k);
    bytes seed(em.begin() + 1, em.begin() + 1 + h_len);
    bytes db(em.begin() + 1 + h_len, em.end());
    const bytes seed_mask = mgf1(mh, db, h_len);
    for (size_t i = 0; i < h_len; ++i) seed[i] ^= seed_mask[i];
    const bytes db_mask = mgf1(mh, seed, db.size());
    for (size_t i = 0; i < db.size(); ++i) db[i] ^= db_mask[i];
    bool good = em[0] == 0 && std::equal(l_hash.begin(), l_hash.end(), db.begin());
    size_t i = h_len;
    while (i < db.size() && db[i] == 0) ++i;
    good = good && i < db.size() && db[i] == 0x01;
    bytes m;
    if (good) m.assign(db.begin() + i + 1, db.end());
    wipe(em.data(), em.size());
    wipe(db.data(), db.size());
    if (!good) decryption_error();
    return m;
}

// RSAES-PKCS1-v1_5 (RFC 8017 7.2): 00 02 PS (nonzero, at least 8) 00 M
inline bytes pkcs1_v15_encrypt(public_key const& k, cspan m, pubkey_random const& rng)
{
    if (m.size() + 11 > k.k) fail("the message is too long for the key");
    bytes em(k.k);
    em[0] = 0x00;
    em[1] = 0x02;
    const size_t ps_len = k.k - m.size() - 3;
    for (size_t i = 0; i < ps_len; ++i) {
        unsigned char b = 0;
        while (!b) pubkey_detail::fill_random(rng, &b, 1);
        em[2 + i] = b;
    }
    em[2 + ps_len] = 0x00;
    std::copy(m.begin(), m.end(), em.begin() + 3 + ps_len);
    const bytes c = to_bytes(encrypt_primitive(k, to_int(em)), k.k);
    wipe(em.data(), em.size());
    return c;
}

inline bytes pkcs1_v15_decrypt(private_key const& k, cspan c)
{
    if (c.size() != k.k || k.k < 11) decryption_error();
    const bigint ci = to_int(c);
    if (ci >= k.n) decryption_error();
    bytes em = to_bytes(decrypt_primitive(k, ci), k.k);
    size_t i = 2;
    while (i < em.size() && em[i] != 0) ++i;
    const bool good = em[0] == 0 && em[1] == 2 && i < em.size() && i >= 10;
    bytes m;
    if (good) m.assign(em.begin() + i + 1, em.end());
    wipe(em.data(), em.size());
    if (!good) decryption_error();
    return m;
}

// the Miller-Rabin rounds for a random candidate of the size (FIPS 186-4 C.3, table C.2: error below 2^-100)
inline int prime_rounds(size_t bits) { return bits >= 1536 ? 4 : bits >= 1024 ? 5 : bits >= 512 ? 7 : 40; }

// a random probable prime of exactly bits bits, its two top bits set, with gcd(e, p - 1) = 1
template <typename GeneratorT>
bigint generate_prime(size_t bits, bigint const& e, GeneratorT& g)
{
    const bigint top = bigint{ 3 } << static_cast<unsigned>(bits - 2);
    const bigint range = bigint{ 1 } << static_cast<unsigned>(bits - 2);
    for (;;) {
        bigint c = numetron::random_below(range, g) + top;
        if (!numetron::test_bit(c, 0)) c += 1;
        if (numetron::gcd(e, c - 1) != 1) continue;
        if (numetron::is_probable_prime(c, prime_rounds(bits), g)) return c;
    }
}

inline bytes generate(size_t bits, unsigned long e_value, pubkey_random const& rng)
{
    if (bits < 512) fail("the key must have at least 512 bits");
    if (e_value < 3 || !(e_value & 1)) fail("e must be odd and at least 3");
    random_generator g{ rng };
    private_key k;
    k.e = bigint{ e_value };
    const size_t pbits = (bits + 1) / 2, qbits = bits - pbits;
    // |p - q| > 2^(bits/2 - 100) (FIPS 186-5 A.1.3)
    const bigint min_gap = bigint{ 1 } << static_cast<unsigned>(bits / 2 - 100);
    for (;;) {
        k.p = generate_prime(pbits, k.e, g);
        k.q = generate_prime(qbits, k.e, g);
        const bigint gap = k.p > k.q ? k.p - k.q : k.q - k.p;
        if (gap <= min_gap) continue;
        k.n = k.p * k.q;
        if (numetron::bit_width(k.n) != bits) continue;
        const bigint p1 = k.p - 1, q1 = k.q - 1;
        const bigint lambda = (p1 / numetron::gcd(p1, q1)) * q1;
        auto d = numetron::invert(k.e, lambda);
        if (!d || numetron::bit_width(*d) <= bits / 2) continue; // d > 2^(bits/2)
        k.d = std::move(*d);
        complete(k);
        set_size(k);
        return private_der(k);
    }
}

// the signature quarks: they hash the message as a stream
template <typename HashQrkT>
class sign_impl;
template <typename HashQrkT>
class verify_impl;

}

template <typename HashQrkT>
struct rsa_sign_qrk : cvt_qrk<void>
{
    HashQrkT hash;
    cbyte_span_t key;
    rsa_signature_options options;
    pubkey_random rng;
};

template <typename HashQrkT>
struct rsa_verify_qrk : cvt_qrk<void>
{
    HashQrkT hash;
    cbyte_span_t key;
    cbyte_span_t signature;
    rsa_signature_options options;
};

namespace rsa_detail {

template <typename HashQrkT>
class sign_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit sign_impl(rsa_sign_qrk<HashQrkT> const& q)
        : hash_{ q.hash }, h_{ q.hash }, key_{ load_private(q.key) }, options_{ q.options }, rng_{ q.rng }
    {}

    size_t digest_length() const noexcept { return sig_.size(); }
    std::span<digest_word_type> digest_span() noexcept { return { sig_.data(), sig_.size() }; }
    void input(const void* data, size_t len) { h_.input(data, len); }
    void reset() { h_.reset(); }
    void finalize() { sig_ = sign_digest(key_, hash_, h_.digest(), options_, rng_); }

private:
    HashQrkT hash_;
    hasher<HashQrkT> h_;
    private_key key_;
    rsa_signature_options options_;
    pubkey_random rng_;
    bytes sig_;
};

template <typename HashQrkT>
class verify_impl
{
public:
    static constexpr std::endian digest_endianness() { return std::endian::native; }
    using digest_word_type = unsigned char;
    static constexpr size_t digest_word_bit_count = 8;

    explicit verify_impl(rsa_verify_qrk<HashQrkT> const& q)
        : hash_{ q.hash }, h_{ q.hash }, key_{ load_public(q.key) }, signature_(q.signature.begin(), q.signature.end()), options_{ q.options }
    {}

    size_t digest_length() const noexcept { return 0; }
    std::span<digest_word_type> digest_span() noexcept { return { dummy_, 0 }; }
    void input(const void* data, size_t len) { h_.input(data, len); }
    void reset() { h_.reset(); done_ = false; }

    // once per message (a pull may ask again for the empty output)
    void finalize()
    {
        if (done_) return;
        done_ = true;
        if (!verify_digest(key_, hash_, h_.digest(), signature_, options_)) throw std::runtime_error("rsa: signature verification failed");
    }

private:
    HashQrkT hash_;
    hasher<HashQrkT> h_;
    public_key key_;
    bytes signature_;
    rsa_signature_options options_;
    bool done_ = false;
    unsigned char dummy_[1] = {};
};

}

template <IntegralBasedQuark<8> FromQuarkT, typename HashQrkT>
struct cvt_resolver<FromQuarkT, rsa_sign_qrk<HashQrkT>>
{
    using type = digest_generic_pusher<rsa_detail::sign_impl<HashQrkT>>;
};

template <IntegralBasedQuark<8> FromQuarkT, typename HashQrkT>
struct cvt_resolver<FromQuarkT, rsa_verify_qrk<HashQrkT>>
{
    using type = digest_generic_pusher<rsa_detail::verify_impl<HashQrkT>>;
};

}
