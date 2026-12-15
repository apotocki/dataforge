/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// DH (PKCS#3, SP 800-56A FFC) on the integers of numetron: the groups of RFC 7919 (ffdhe2048 ... ffdhe8192), other
// domain parameters, the keys, the shared secret. Not constant-time.

#include <array>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "bigint.hpp"
#include "ffc.hpp"

namespace dataforge {

// the groups of RFC 7919 (safe primes, g = 2)
enum class dh_group { ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 };

// domain parameters, big-endian: p, g, and q (the order of g; empty if unknown, then the groups of RFC 7919 are
// recognized by p); length: the privateValueLength of PKCS#3, the size of the private keys in bits (0: none)
struct dh_params
{
    std::vector<unsigned char> p, g, q;
    unsigned long length = 0;
};

// a key read from DER: its parameters, the private key (empty for a public key) and the public key (the size of p)
struct dh_key
{
    dh_params params;
    std::vector<unsigned char> private_key, public_key;

    dh_key() = default;
    dh_key(dh_key const&) = default;
    dh_key(dh_key&&) = default;
    dh_key& operator=(dh_key const&) = default;
    dh_key& operator=(dh_key&&) = default;
    ~dh_key() { std::fill(private_key.begin(), private_key.end(), static_cast<unsigned char>(0)); }
};

namespace dh_detail {

using bigint_detail::bigint;
using bigint_detail::bytes;
using bigint_detail::cspan;
using bigint_detail::to_int;
using bigint_detail::to_bytes;
using bigint_detail::random_generator;

[[noreturn]] inline void fail(std::string const& what) { throw std::invalid_argument("dh: " + what); }

// RFC 7919 appendix A
inline constexpr std::string_view ffdhe2048_p =
    "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9"
    "7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935"
    "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB"
    "B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61"
    "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA"
    "886B423861285C97FFFFFFFFFFFFFFFF";
inline constexpr std::string_view ffdhe3072_p =
    "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9"
    "7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935"
    "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB"
    "B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61"
    "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA"
    "886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C"
    "AEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0D"
    "ABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B66C62E37FFFFFFFFFFFFFFFF";
inline constexpr std::string_view ffdhe4096_p =
    "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9"
    "7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935"
    "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB"
    "B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61"
    "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA"
    "886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C"
    "AEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0D"
    "ABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB"
    "7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A7135C886EFB4318AED6A1E012D9E6832"
    "A907600A918130C46DC778F971AD0038092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF"
    "8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E655F6AFFFFFFFFFFFFFFFF";
inline constexpr std::string_view ffdhe6144_p =
    "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9"
    "7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935"
    "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB"
    "B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61"
    "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA"
    "886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C"
    "AEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0D"
    "ABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB"
    "7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A7135C886EFB4318AED6A1E012D9E6832"
    "A907600A918130C46DC778F971AD0038092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF"
    "8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E0DD9020BFD64B645036C7A4E677D2C38532A3A23BA4442CAF53EA6"
    "3BB454329B7624C8917BDD64B1C0FD4CB38E8C334C701C3ACDAD0657FCCFEC719B1F5C3E4E46041F388147FB4CFDB477"
    "A52471F7A9A96910B855322EDB6340D8A00EF092350511E30ABEC1FFF9E3A26E7FB29F8C183023C3587E38DA0077D9B4"
    "763E4E4B94B2BBC194C6651E77CAF992EEAAC0232A281BF6B3A739C1226116820AE8DB5847A67CBEF9C9091B462D538C"
    "D72B03746AE77F5E62292C311562A846505DC82DB854338AE49F5235C95B91178CCF2DD5CACEF403EC9D1810C6272B04"
    "5B3B71F9DC6B80D63FDD4A8E9ADB1E6962A69526D43161C1A41D570D7938DAD4A40E329CD0E40E65FFFFFFFFFFFFFFFF";
inline constexpr std::string_view ffdhe8192_p =
    "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9"
    "7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935"
    "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB"
    "B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61"
    "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA"
    "886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C023861B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C"
    "AEFE130985139270B4130C93BC437944F4FD4452E2D74DD364F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0D"
    "ABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF3C1B20EE3FD59D7C25E41D2B669E1EF16E6F52C3164DF4FB"
    "7930E9E4E58857B6AC7D5F42D69F6D187763CF1D5503400487F55BA57E31CC7A7135C886EFB4318AED6A1E012D9E6832"
    "A907600A918130C46DC778F971AD0038092999A333CB8B7A1A1DB93D7140003C2A4ECEA9F98D0ACC0A8291CDCEC97DCF"
    "8EC9B55A7F88A46B4DB5A851F44182E1C68A007E5E0DD9020BFD64B645036C7A4E677D2C38532A3A23BA4442CAF53EA6"
    "3BB454329B7624C8917BDD64B1C0FD4CB38E8C334C701C3ACDAD0657FCCFEC719B1F5C3E4E46041F388147FB4CFDB477"
    "A52471F7A9A96910B855322EDB6340D8A00EF092350511E30ABEC1FFF9E3A26E7FB29F8C183023C3587E38DA0077D9B4"
    "763E4E4B94B2BBC194C6651E77CAF992EEAAC0232A281BF6B3A739C1226116820AE8DB5847A67CBEF9C9091B462D538C"
    "D72B03746AE77F5E62292C311562A846505DC82DB854338AE49F5235C95B91178CCF2DD5CACEF403EC9D1810C6272B04"
    "5B3B71F9DC6B80D63FDD4A8E9ADB1E6962A69526D43161C1A41D570D7938DAD4A40E329CCFF46AAA36AD004CF600C838"
    "1E425A31D951AE64FDB23FCEC9509D43687FEB69EDD1CC5E0B8CC3BDF64B10EF86B63142A3AB8829555B2F747C932665"
    "CB2C0F1CC01BD70229388839D2AF05E454504AC78B7582822846C0BA35C35F5C59160CC046FD8251541FC68C9C86B022"
    "BB7099876A460E7451A8A93109703FEE1C217E6C3826E52C51AA691E0E423CFC99E9E31650C1217B624816CDAD9A95F9"
    "D5B8019488D9C0A0A1FE3075A577E23183F81D4A3F2FA4571EFC8CE0BA8A4FE8B6855DFE72B0A66EDED2FBABFBE58A30"
    "FAFABE1C5D71A87E2F741EF8C1FE86FEA6BBFDE530677F0D97D11D49F7A8443D0822E506A9F4614E011E2A94838FF88C"
    "D68C8BB7C5C6424CFFFFFFFFFFFFFFFF";

struct group_info
{
    std::string_view p_hex;
    unsigned long exponent_bits; // RFC 7919 5.2: the short exponents (as OpenSSL)
};

inline constexpr std::array<group_info, 5> groups{ {
    { ffdhe2048_p, 225 }, { ffdhe3072_p, 275 }, { ffdhe4096_p, 325 }, { ffdhe6144_p, 375 }, { ffdhe8192_p, 400 } } };

inline bytes from_hex(std::string_view h)
{
    bytes o(h.size() / 2);
    auto nib = [](char c) { return static_cast<unsigned char>(c <= '9' ? c - '0' : c - 'A' + 10); };
    for (size_t i = 0; i < o.size(); ++i) o[i] = static_cast<unsigned char>((nib(h[2 * i]) << 4) | nib(h[2 * i + 1]));
    return o;
}

// the group of p, -1 if none
inline int group_of(cspan p)
{
    for (size_t i = 0; i < groups.size(); ++i) {
        const bytes gp = from_hex(groups[i].p_hex);
        if (gp.size() == p.size() && std::equal(gp.begin(), gp.end(), p.begin())) return static_cast<int>(i);
    }
    return -1;
}

struct domain
{
    bigint p, g, q; // q = 0: unknown
    size_t pbits = 0, pbytes = 0;
    unsigned long length = 0;
    int group = -1;
    bool safe_group = false; // a group of RFC 7919 with q = (p - 1) / 2: p is a known safe prime
};

// the parameters checked: p odd of at least 512 bits, 1 < g < p - 1; q (given, or (p - 1) / 2 of a group of RFC 7919)
// divides p - 1 and g^q = 1 (the primality of p and q is not tested)
inline domain load(dh_params const& d)
{
    domain m;
    const cspan p = ffc_detail::trimmed(d.p);
    m.p = to_int(p); m.g = to_int(d.g); m.q = to_int(d.q);
    m.pbits = numetron::bit_width(m.p);
    m.pbytes = (m.pbits + 7) / 8;
    m.length = d.length;
    m.group = group_of(p);
    const bool known = m.group >= 0 && m.g == 2 && (m.q == 0 || m.q == ((m.p - 1) >> 1u)); // a group of RFC 7919 as it is
    if (m.q == 0 && m.group >= 0) m.q = (m.p - 1) >> 1u;
    m.safe_group = m.group >= 0 && m.q == ((m.p - 1) >> 1u);
    bool ok = m.pbits >= 512 && numetron::test_bit(m.p, 0) && m.g > 1 && m.g < m.p - 1 && m.length < m.pbits;
    if (ok && m.q != 0 && !known) ok = m.q < m.p && (m.p - 1) % m.q == 0 && numetron::powm(m.g, m.q, m.p) == 1;
    if (!ok) fail("wrong domain parameters");
    return m;
}

inline bigint private_value(domain const& m, cspan x)
{
    bigint v = to_int(x);
    if (v <= 0 || v >= (m.q != 0 ? m.q : m.p - 1)) fail("wrong private key");
    return v;
}

// y^q = 1 (SP 800-56A 5.6.2.3.1); in a group of RFC 7919 (p a known safe prime, q = (p - 1) / 2) by Euler's
// criterion it is the Legendre symbol (y / p) = 1, quadratic in the size instead of an exponentiation
inline bool in_subgroup(domain const& m, bigint const& v)
{
    if (m.safe_group) return bigint_detail::jacobi(v, m.p) == 1;
    return numetron::powm(v, m.q, m.p) == 1;
}

// 2 <= y <= p - 2 and, with q, y^q = 1
inline bigint public_value(domain const& m, cspan y)
{
    bigint v = to_int(y);
    if (v < 2 || v > m.p - 2 || (m.q != 0 && !in_subgroup(m, v))) fail("wrong public key");
    return v;
}

// a random private key: of the privateValueLength, or the short exponent of the group of RFC 7919, or in
// [1, q - 1], or of the bits of p - 1
inline bigint generate(domain const& m, pubkey_random const& rng)
{
    random_generator g{ rng };
    unsigned long bits = m.length ? m.length : m.group >= 0 ? groups[static_cast<size_t>(m.group)].exponent_bits : 0;
    if (!bits && m.q != 0) return numetron::random_below(m.q - 1, g) + 1;
    if (!bits) bits = static_cast<unsigned long>(m.pbits - 1);
    const bigint top = bigint{ 1 } << static_cast<unsigned>(bits - 1); // exactly `bits` bits, as OpenSSL
    return numetron::random_below(top, g) + top;
}

// the shared secret y^x mod p, the size of p (SP 800-56A, RFC 7919: the leading zeros kept)
inline bytes shared(domain const& m, bigint const& x, bigint const& y)
{
    const bigint z = numetron::powm(y, x, m.p);
    if (z <= 1 || z == m.p - 1) fail("wrong public key");
    return to_bytes(z, m.pbytes);
}

inline ffc_detail::params_view view(dh_params const& d)
{
    ffc_detail::params_view v;
    v.p = ffc_detail::trimmed(d.p);
    v.g = ffc_detail::trimmed(d.g);
    v.q = ffc_detail::trimmed(d.q);
    v.length = d.length;
    return v;
}

inline dh_params from_view(ffc_detail::params_view const& v)
{
    dh_params d;
    d.p.assign(v.p.begin(), v.p.end());
    d.g.assign(v.g.begin(), v.g.end());
    d.q.assign(v.q.begin(), v.q.end());
    d.length = v.length;
    return d;
}

// the kind the parameters are written as: PKCS#3 without q or with the q of a safe prime (as OpenSSL writes the
// groups of RFC 7919), X9.42 with another q
inline ffc_detail::kind kind_of(dh_params const& d)
{
    if (ffc_detail::trimmed(d.q).empty()) return ffc_detail::kind::dh;
    const domain m = load(d);
    return m.q == ((m.p - 1) >> 1u) ? ffc_detail::kind::dh : ffc_detail::kind::dhx;
}

// the view to write: PKCS#3 without q
inline ffc_detail::params_view written(dh_params const& d, ffc_detail::kind k)
{
    ffc_detail::params_view v = view(d);
    if (k == ffc_detail::kind::dh) v.q = {};
    else v.length = 0;
    return v;
}

}

}
