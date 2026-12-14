/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The DER of finite field cryptography (DSA, DH), without arithmetic (C++20): the domain parameters of DSA
// (Dss-Parms, RFC 3279), of PKCS#3 DH (DHParameter) and of X9.42 DH (DomainParameters, RFC 3279), the keys as
// INTEGERs in PKCS#8 and SubjectPublicKeyInfo, the "DSA PRIVATE KEY" of OpenSSL. keys.hpp reads them; dsa.hpp
// and dh.hpp (C++23) compute with them.

#include <algorithm>
#include <span>
#include <string>
#include <vector>

#include "der.hpp"

namespace dataforge::ffc_detail {

using bytes = std::vector<unsigned char>;
using cspan = std::span<const unsigned char>;

inline constexpr const char* oid_dsa = "1.2.840.10040.4.1";          // id-dsa
inline constexpr const char* oid_dh = "1.2.840.113549.1.3.1";        // dhKeyAgreement (PKCS#3)
inline constexpr const char* oid_dhx = "1.2.840.10046.2.1";          // dhpublicnumber (X9.42)

// the integers of domain parameters, big-endian without leading zeros (q empty: none; length: the
// privateValueLength of PKCS#3, 0: none)
struct params_view
{
    cspan p, q, g;
    unsigned long length = 0;
};

enum class kind { dsa, dh, dhx };

inline const char* oid_of(kind k) { return k == kind::dsa ? oid_dsa : k == kind::dh ? oid_dh : oid_dhx; }
inline const char* name_of(kind k) { return k == kind::dsa ? "dsa" : k == kind::dh ? "dh" : "dhx"; }

// a positive INTEGER
inline bool positive(der_detail::der_reader& r, cspan& v) noexcept
{
    return r.unsigned_integer(v) && !v.empty();
}

// Dss-Parms ::= SEQUENCE { p, q, g }
inline bool parse_dsa_params(cspan seq_content, params_view& v) noexcept
{
    der_detail::der_reader r{ seq_content };
    return positive(r, v.p) && positive(r, v.q) && positive(r, v.g) && r.empty();
}

// DHParameter ::= SEQUENCE { p, g, privateValueLength INTEGER OPTIONAL }
inline bool parse_dh_params(cspan seq_content, params_view& v) noexcept
{
    der_detail::der_reader r{ seq_content };
    if (!positive(r, v.p) || !positive(r, v.g)) return false;
    v.q = {};
    v.length = 0;
    if (!r.empty()) {
        cspan l;
        if (!positive(r, l) || l.size() > sizeof(unsigned long) - 1) return false;
        for (unsigned char c : l) v.length = (v.length << 8) | c;
    }
    return r.empty();
}

// DomainParameters ::= SEQUENCE { p, g, q, j INTEGER OPTIONAL, validationParms SEQUENCE OPTIONAL }
// (j and the validation parameters are read and dropped)
inline bool parse_dhx_params(cspan seq_content, params_view& v) noexcept
{
    der_detail::der_reader r{ seq_content };
    if (!positive(r, v.p) || !positive(r, v.g) || !positive(r, v.q)) return false;
    cspan c;
    if (r.peek() == 0x02 && !r.next(0x02, c)) return false;
    if (r.peek() == 0x30 && !r.next(0x30, c)) return false;
    return r.empty();
}

// the parameters of the kind from the content of their SEQUENCE
inline bool parse_params(kind k, cspan seq_content, params_view& v) noexcept
{
    return k == kind::dsa ? parse_dsa_params(seq_content, v) : k == kind::dh ? parse_dh_params(seq_content, v) : parse_dhx_params(seq_content, v);
}

// the parameters as an element (the whole SEQUENCE); false if it is not one of the kind
inline bool parse_params_der(kind k, cspan der, params_view& v) noexcept
{
    der_detail::der_reader outer{ der };
    cspan seq;
    return outer.next(0x30, seq) && outer.empty() && parse_params(k, seq, v);
}

inline void put_integer(bytes& o, cspan v)
{
    if (v.empty()) { der_detail::der_small_integer(o, 0); return; }
    der_detail::der_integer(o, v.data(), v.size());
}

// the SEQUENCE of the parameters of the kind (DH: with the privateValueLength if it is not 0)
inline bytes params_der(kind k, params_view const& v)
{
    bytes c;
    if (k == kind::dsa) {
        put_integer(c, v.p); put_integer(c, v.q); put_integer(c, v.g);
    } else if (k == kind::dh) {
        put_integer(c, v.p); put_integer(c, v.g);
        if (v.length) {
            unsigned char b[sizeof(unsigned long)];
            size_t n = 0;
            for (unsigned long l = v.length; l; l >>= 8) b[sizeof(b) - ++n] = static_cast<unsigned char>(l);
            put_integer(c, cspan{ b + sizeof(b) - n, n });
        }
    } else {
        put_integer(c, v.p); put_integer(c, v.g); put_integer(c, v.q);
    }
    return der_detail::der_sequence(c);
}

inline bytes algorithm(kind k, params_view const& v)
{
    bytes c = der_detail::der_oid(oid_of(k));
    const bytes p = params_der(k, v);
    c.insert(c.end(), p.begin(), p.end());
    return der_detail::der_sequence(c);
}

// the kind of an AlgorithmIdentifier's OID (the whole element); false if none of them
inline bool kind_of(cspan oid_tlv, kind& k)
{
    for (kind c : { kind::dsa, kind::dh, kind::dhx }) {
        const bytes o = der_detail::der_oid(oid_of(c));
        if (o.size() == oid_tlv.size() && std::equal(o.begin(), o.end(), oid_tlv.begin())) { k = c; return true; }
    }
    return false;
}

// a key in PKCS#8 (the OCTET STRING holds an INTEGER) or SubjectPublicKeyInfo (the BIT STRING holds one)
inline bool parse_key_integer(cspan payload, cspan& v) noexcept
{
    der_detail::der_reader r{ payload };
    return positive(r, v) && r.empty();
}

inline bytes key_integer(cspan v)
{
    bytes o;
    put_integer(o, v);
    return o;
}

inline bytes pkcs8(kind k, params_view const& v, cspan x)
{
    bytes c;
    der_detail::der_small_integer(c, 0);
    const bytes alg = algorithm(k, v);
    c.insert(c.end(), alg.begin(), alg.end());
    bytes xi = key_integer(x);
    der_detail::der_octets(c, xi.data(), xi.size());
    bytes r = der_detail::der_sequence(c);
    std::fill(xi.begin(), xi.end(), static_cast<unsigned char>(0));
    std::fill(c.begin(), c.end(), static_cast<unsigned char>(0));
    return r;
}

inline bytes spki(kind k, params_view const& v, cspan y)
{
    bytes c = algorithm(k, v);
    const bytes yi = key_integer(y);
    der_detail::der_bit_string(c, yi.data(), yi.size());
    return der_detail::der_sequence(c);
}

// the DSAPrivateKey of OpenSSL ("DSA PRIVATE KEY"): SEQUENCE { 0, p, q, g, y, x }
inline bool parse_dsa_traditional(cspan der, params_view& v, cspan& y, cspan& x) noexcept
{
    der_detail::der_reader outer{ der };
    cspan seq;
    unsigned ver;
    if (!outer.next(0x30, seq) || !outer.empty()) return false;
    der_detail::der_reader r{ seq };
    return r.small_integer(ver) && ver == 0 && positive(r, v.p) && positive(r, v.q) && positive(r, v.g)
        && positive(r, y) && positive(r, x) && r.empty();
}

inline bytes dsa_traditional(params_view const& v, cspan y, cspan x)
{
    bytes c;
    der_detail::der_small_integer(c, 0);
    put_integer(c, v.p); put_integer(c, v.q); put_integer(c, v.g); put_integer(c, y); put_integer(c, x);
    bytes r = der_detail::der_sequence(c);
    std::fill(c.begin(), c.end(), static_cast<unsigned char>(0));
    return r;
}

// v as size big-endian bytes (v fits)
inline bytes padded(cspan v, size_t size)
{
    bytes o(size > v.size() ? size - v.size() : 0, 0);
    o.insert(o.end(), v.begin(), v.end());
    return o;
}

// without leading zeros
inline cspan trimmed(cspan v) noexcept
{
    while (!v.empty() && v[0] == 0) v = v.subspan(1);
    return v;
}

}
