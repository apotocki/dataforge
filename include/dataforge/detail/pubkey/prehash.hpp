/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
#pragma once

// The pre-hash of HashML-DSA (FIPS 204 5.4) and HashSLH-DSA (FIPS 205 10.2): the OIDs of the hashes, their DER,
// the digest of a hash quark.

#include <span>
#include <vector>

#include "../../hashes/hmac.hpp" // hash_traits, make_hash, take_digest
#include "../../hashes/sha2.hpp"
#include "../../hashes/sha3.hpp"

namespace dataforge::pubkey_prehash_detail {

using bytes = std::vector<unsigned char>;

// the OID of the hash and the size of its output (SHAKE128: 256 bits, SHAKE256: 512 bits; the others: as they give it)
template <typename HashQrkT> struct prehash { static constexpr const char* oid = nullptr; static constexpr size_t size = 0; };
template <sha2_type T> struct prehash<sha_qrk<sha2_type, T>>
{
    static constexpr const char* oid =
        T == sha2_type::sha224 ? "2.16.840.1.101.3.4.2.4" : T == sha2_type::sha256 ? "2.16.840.1.101.3.4.2.1" :
        T == sha2_type::sha384 ? "2.16.840.1.101.3.4.2.2" : T == sha2_type::sha512 ? "2.16.840.1.101.3.4.2.3" :
        T == sha2_type::sha512_224 ? "2.16.840.1.101.3.4.2.5" : "2.16.840.1.101.3.4.2.6";
    static constexpr size_t size = 0; // as the hash gives it
};
template <sha3_type T> struct prehash<sha_qrk<sha3_type, T>>
{
    static constexpr const char* oid =
        T == sha3_type::sha3_224 ? "2.16.840.1.101.3.4.2.7" : T == sha3_type::sha3_256 ? "2.16.840.1.101.3.4.2.8" :
        T == sha3_type::sha3_384 ? "2.16.840.1.101.3.4.2.9" : T == sha3_type::sha3_512 ? "2.16.840.1.101.3.4.2.10" :
        T == sha3_type::shake_128 ? "2.16.840.1.101.3.4.2.11" : "2.16.840.1.101.3.4.2.12";
    static constexpr size_t size = T == sha3_type::shake_128 ? 32 : T == sha3_type::shake_256 ? 64 : 0;
};

// the DER of the OID (the OIDs above have arcs below 2^14)
inline bytes oid_der(const char* dotted)
{
    std::vector<unsigned long> arcs{ 0 };
    for (const char* p = dotted; *p; ++p) {
        if (*p == '.') arcs.push_back(0);
        else arcs.back() = arcs.back() * 10 + static_cast<unsigned long>(*p - '0');
    }
    bytes c{ static_cast<unsigned char>(arcs[0] * 40 + arcs[1]) };
    for (size_t i = 2; i < arcs.size(); ++i) {
        unsigned char b[5];
        size_t k = 0;
        for (unsigned long v = arcs[i]; ; v >>= 7) { b[k++] = static_cast<unsigned char>(v & 0x7f); if (v < 0x80) break; }
        while (k) {
            --k;
            c.push_back(static_cast<unsigned char>(b[k] | (k ? 0x80 : 0)));
        }
    }
    bytes o{ 0x06, static_cast<unsigned char>(c.size()) };
    o.insert(o.end(), c.begin(), c.end());
    return o;
}

// the digest of a hash quark (SHAKE: of the size of its quark)
template <typename HashQrkT>
class hasher
{
public:
    using impl_t = typename hmac_detail::hash_traits<HashQrkT>::impl_type;
    explicit hasher(HashQrkT const& quark) : h_{ hmac_detail::make_hash<impl_t>(quark) } {}
    void input(const void* p, size_t size) { if (size) h_.input(p, size); }
    bytes digest()
    {
        bytes out(h_.digest_length() + 8);
        out.resize(hmac_detail::take_digest(h_, out.data()));
        return out;
    }

private:
    impl_t h_;
};

}
