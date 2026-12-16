/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/

// The encrypted private keys beyond PBES2 with AES: PBES2 with SM4, DES, Triple DES and the GOST schemes of
// RFC 9337 (CTR-ACPKM), PBES1 and the PBE of PKCS#12; CTR-ACPKM itself.

#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/pubkey/keys.hpp"
#include "dataforge/pubkey/encrypted_key.hpp"
#include "dataforge/ciphers/ctr_acpkm.hpp"
#include "dataforge/hashes/sha2.hpp"

#include <algorithm>
#include <random>
#include <string>
#include <string_view>
#include <vector>

namespace dataforge {

using namespace std::literals::string_view_literals;

namespace {

// OpenSSL 4.1 (with the legacy provider for DES, RC2, RC4): openssl pkcs8 -topk8 -v2 sm4-cbc -v2prf hmacWithSM3, -v2 des-ede3-cbc,
// -v2 des-cbc, -v1 PBE-MD5-DES ...; the password "test"; the key: a P-256 key
const char* openssl_plain =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg4BuDv5S1P9Q2MUX1\n"
    "SVk6SDFeTd5kgWeIyEvuPr7AJTyhRANCAAQN/YYqaSzj6rATpX0fuCEPcaqeDIOf\n"
    "9fy5S7zz6ss+iWsgJ+UbiXFK8de4A8fitptPXiShmZLsSU7/NvURdGn7\n"
    "-----END PRIVATE KEY-----\n";

struct pbe_file { const char* what; const char* pem; };

const pbe_file openssl_files[] = {
    { "PBES2: PBKDF2-HMAC-SM3, SM4-CBC",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIH1MGAGCSqGSIb3DQEFDTBTMDMGCSqGSIb3DQEFDDAmBBBA9MPtvDqMDGn7pziA\n"
    "7jGoAgIIADAOBgoqgRzPVQGDEQMBBQAwHAYIKoEcz1UBaAIEEJdMPdoWuGzSkOwX\n"
    "IW1wVm8EgZB5qIZazztlb+h17rhRXLxPeS92xgZaLUjbKlGcKRQNnl4cREphbFeD\n"
    "pfGf02RIERNcDBq4aruK+EOVY9C+ykpWkTR5WDyb5KekBhmStrwKUCqVaeD7uhzB\n"
    "7CT03j96ecBr1SWe93I9AEyauQrWi2B806ObgteWrGU10GpEbKh4ub0HhXGmRBRq\n"
    "7xAec4JeCtQ=\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
    { "PBES2: DES-EDE3-CBC",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIHrMFYGCSqGSIb3DQEFDTBJMDEGCSqGSIb3DQEFDDAkBBBQtQOAlgFfNC7SM69z\n"
    "8Y6wAgIIADAMBggqhkiG9w0CCQUAMBQGCCqGSIb3DQMHBAi1jLzka3CkkwSBkM2N\n"
    "w1YRCVL2Ywgmq03dWCIsqlpcPJ9VHmwKEUS0ZZWZ+k/e9jyA6RD8e/P668M43g1C\n"
    "0YTzp2/R/nwhKcfDioQDw1Ocp3j1iZ4BH5Xy9l2BMyMSIspm7kNykIHIxAaQkfh1\n"
    "49018KOoAQ8eQg78HGn46E6wHoMtdToJFntNqI0MONBxLSz40+LJF6vhlQceuA==\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
    { "PBES2: DES-CBC",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIHoMFMGCSqGSIb3DQEFDTBGMDEGCSqGSIb3DQEFDDAkBBBPM4dJ9dPK5S2D2ZJn\n"
    "jcHgAgIIADAMBggqhkiG9w0CCQUAMBEGBSsOAwIHBAgRKt1OJzb3lwSBkIqUEPvR\n"
    "zKMp8oqTH5e4DenoK2tPaNuGtjiYOLniC4IwLKif7Nmiu1KZVOUyTIo8aVfgtjA9\n"
    "LPj9UQ/AkZsmj99MjPnMj/Lpsv9HMuTF5yOJ1ci0mWXnGLoR19G2WFlMUjevVcKO\n"
    "Fi0Gb0oNQNWbYSfqE5w0iyYOWKcyFk0MGUTIwxJhnm2dQ7Kd/5U8x/ltFg==\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
    { "PBES1: MD5, DES",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGwMBsGCSqGSIb3DQEFAzAOBAjBXiteB4CbiAICCAAEgZDXSZhVvbIrJxDcDBgd\n"
    "7qfepuLZS6Jxrtrs99SzWOxo6wwFL/Ot1iY9armKYSFv6RZgqg7qYKT5v70f1Wen\n"
    "zb/6m5WG+4znW/QI43Ax1r+fCLU1J9r4ecwifWZgcpNli+3SZmwgky9ii/OL/3ID\n"
    "i+54dGP8OF3KCgISLXRSg8n1NYDrrm/By8ZwN9TaDACIOeU=\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
    { "PBES1: SHA-1, DES",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGwMBsGCSqGSIb3DQEFCjAOBAgJk1ogWBDhewICCAAEgZAdpemcPJ2up/ScmQc/\n"
    "iRy3+m9+BZj+blAM5A0K3QRWCv11Q/E0JW4ArkBtbtBoJsFGLa5JbhcmQ5PD3Ah4\n"
    "dlqUWginP6/aLJxyMWNL7xzFiQCuKZR1t2mtEG9p+Nx6M5QNvC52QJCCoHG7yWms\n"
    "cYkQj+peVEdhA01FctLfRqG2/W0RdAyBIT2tZqcrnFkU86o=\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
    { "PBES1: MD5, RC2-64",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGwMBsGCSqGSIb3DQEFBjAOBAiDgws53O/s3gICCAAEgZDxtBI/fWlpX5PPxuGV\n"
    "jSC1yq8V/q2OPnc6N0iEhcth2M5Yfu9sG/nwnk0XsFGgMLcmG3Ka31Fzu1UWI7z7\n"
    "347ZV+hVmigFlJxrz9dIx1hQysSift85y91QWnWBnFszsilvmJazDMDdTK3EvjzE\n"
    "OD06OfRd5jeuVwJJQ9+7fiBXBocwAJKAmHmoXt0Q7U0Rg6E=\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
    { "PBES1: SHA-1, RC2-64",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGwMBsGCSqGSIb3DQEFCzAOBAj4xXftLLzILQICCAAEgZCA1xF7+YbDCFDCpcd3\n"
    "s+CidY7qiGQp2uZ/mFUKz/xZxckxIhqgXQZRSye9Yt5Q0brT+HMEXYG2465DWNZf\n"
    "CHGudxyHeE5q+bCbDmvCSF6dIQOwWMWoi+YM6qy7lPIQtbx/EM4xWxzmQ6L8HjUV\n"
    "2Be3DcaEz7G+TTK5gPy/qy3SfJ8KrLvu6FYXJXEQILTXmKg=\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
    { "PKCS#12: 3DES",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGxMBwGCiqGSIb3DQEMAQMwDgQIYp8hF1l1p9ACAggABIGQPXUcIUSCv/GPyLhH\n"
    "ZO2Nadm5qxP1CzN3P8+5wR7wv5dM8KmdwrEnzXPhu5ZxryGJB4Gdb4Cuu20lxLIP\n"
    "ASzvl7xnr/uQsLnBQGDcC9qtoKcc3XVtL5ccdvya+kW0ygPT7fVtdeMIhKe9/SJ4\n"
    "NqoCJ2aQgio68R/gS0c0UHWlo9AgDqietz8u6lYPXiY6m3bV\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
    { "PKCS#12: 2DES",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGxMBwGCiqGSIb3DQEMAQQwDgQIB2MlyIQISrYCAggABIGQp5aFNtRQ1GUuwPKG\n"
    "MPg9oFDjYQpDsXi69Q3SwGJIo8GotO4gddoPqWdXk4ialHFakz3Y0T5f1Yi7uXj6\n"
    "4zUhd+qML0/2R4/bIwoU7vO2CDpERNyZFM/uB4BoTo81MfKdJLwIC1ITzR1YrNI4\n"
    "JPTpWaz/VB39qif92pa7kCGuT+yourwc4hOZAsXE7fiZ7sf9\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
    { "PKCS#12: RC2-128",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGxMBwGCiqGSIb3DQEMAQUwDgQIjpI+c9boItECAggABIGQPeX44zGulMG83BnQ\n"
    "KN1SAQ42UwN8DEy7KRO8XloaeHXhuVpLsIbDQ3JouW0Aw18tVGfVzYePMf8m7EY8\n"
    "aMXJpPxrYXhQCoJ0Qvpyh39QdUaCxK0vRyGya0cKmweKRk4wWyXvBj/+01PKT0PO\n"
    "Ilt1nF0+bCBpr6o/PeqP64XJZ/hXpgPTCs6AtlU3iiQMCb91\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
    { "PKCS#12: RC2-40",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGxMBwGCiqGSIb3DQEMAQYwDgQIUclOIwLecB4CAggABIGQPmNaqiQ/9RDt4SA/\n"
    "AgCKNw+zaCVQaPHpcjBoALH7PqSy2fEVRJBJzOxWG21cFOUjz42V5Zql8vsYXK1j\n"
    "aaaldFHfjOtphSTqWtBLBYW3xXbZPVsPjCZFxojqpsPeYnRQirNUhW1vxPW+fjwR\n"
    "D12ZcQ/oyaemd0YqLx7d62vQ66jTrFPl12DqbyA4ccssOpfv\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
    { "PKCS#12: RC4-128",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGrMBwGCiqGSIb3DQEMAQEwDgQItLXUzm91zTMCAggABIGKhdkfVi01Z9Dwhwes\n"
    "UNvY9CqA/efemSYt3Wt0BRNwj88s10lVaHAZnmX94gHjAg5lSH/jUPx4hQs2bHh1\n"
    "2U7oyAlScZbQeR9L+qQqe+5s9ey2+l1hYkf2YlaDt6PBdArwpP1apIPNBsQn3p+8\n"
    "IP0nBLXzawCWJbKI01ktK1Fr/BUmEzmtLKxJAf66\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
    { "PKCS#12: RC4-40",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGrMBwGCiqGSIb3DQEMAQIwDgQI1iskSUoSM5UCAggABIGKi0YT/rqJ8nHUcRnr\n"
    "eyVQ3JHBgTpocaVclQCgJDlxRkcl20+hvfNcgYQr1xfb8N4+lHRoESkwokmujpe0\n"
    "Mm/4Ksnuo4veAUr/8nHVPqJoLIgnw/8VwXf+Rd64p59/37AGl73gJMt5JpzEHE9U\n"
    "skhezVVlTTxaz8knc/P93iEGya+wEE2NttFmX3zG\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
};

// gost-engine 3.0.2 (OpenSSL 3.5): openssl pkcs8 -engine gost -topk8 -v2 kuznyechik-ctr-acpkm -v2prf id-tc26-hmac-gost-3411-2012-512
// -iter 2048; the password "test"; the key: GOST R 34.10-2012 256-bit, paramset A
const char* gost_plain =
    "-----BEGIN PRIVATE KEY-----\n"
    "MEYCAQAwHwYIKoUDBwEBAQEwEwYHKoUDAgIjAQYIKoUDBwEBAgIEIEOsUnSGlWCH\n"
    "oUlCk/hn6deTgrMtjIuIBTRV8Yd5sx1D\n"
    "-----END PRIVATE KEY-----\n";

const pbe_file gost_files[] = {
    { "PBES2: HMAC-Streebog-512, Kuznyechik CTR-ACPKM",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGtMGEGCSqGSIb3DQEFDTBUMDEGCSqGSIb3DQEFDDAkBBABVZdvQut1doSYZdUz\n"
    "REI6AgIIADAMBggqhQMHAQEEAgUAMB8GCSqFAwcBAQUCATASBBBRcxaDi8hQSQAA\n"
    "AAAAAAAABEjnjVshJivSpN17A6A0b6PMe4DZuezwROV1yVSUxe4XEJx8azqPW1IF\n"
    "9ZVf8fqQtFboYIczNfoLbI9y3yhbbxyfxWNt1Xqbk9U=\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
    { "PBES2: HMAC-Streebog-512, Magma CTR-ACPKM",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGpMF0GCSqGSIb3DQEFDTBQMDEGCSqGSIb3DQEFDDAkBBD9Nm+qd/sbW9FXqMHg\n"
    "+IGsAgIIADAMBggqhQMHAQEEAgUAMBsGCSqFAwcBAQUBATAOBAxO05Y+AAAAAAAA\n"
    "AAAESEPn+hnrQRweCZl3+OqqV/pNfOHJl6YlK3nLHaSGguh+lWY5h99qaHE2z559\n"
    "QOtL/RlcMKSqNM9RLoFKunzVbQjWXLmHrKmFRA==\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n" },
};

std::vector<unsigned char> der_of(const char* pem) { return pem_decode_all(pem).at(0).data; }

// CTR-ACPKM the long way (one CTR run per section, the next key by ECB), independent of the converter
std::vector<unsigned char> ctr_acpkm_ref(gost_kexp_cipher c, std::span<const unsigned char> key, std::span<const unsigned char> iv,
    std::span<const unsigned char> in, size_t section)
{
    using gost_kexp_detail::run;
    static constexpr unsigned char d[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f };
    const bool kz = c == gost_kexp_cipher::kuznyechik;
    const size_t n = kz ? 16 : 8;
    std::vector<unsigned char> out, cur(key.begin(), key.end()), counter(n, 0);
    std::copy(iv.begin(), iv.end(), counter.begin());
    for (size_t pos = 0; pos < in.size(); pos += section) {
        if (pos) {
            cur = kz ? run(int8 | kuznyechik(cur, ecb(padding_type::none)) / int8, d) : run(int8 | magma(cur, ecb(padding_type::none)) / int8, d);
            for (size_t b = 0; b < section / n; ++b) {
                for (size_t i = n; i > 0 && ++counter[i - 1] == 0; --i);
            }
        }
        const auto part = in.subspan(pos, (std::min)(section, in.size() - pos));
        const auto o = kz ? run(int8 | kuznyechik(cur, ctr(counter)) / int8, part) : run(int8 | magma(cur, ctr(counter)) / int8, part);
        out.insert(out.end(), o.begin(), o.end());
    }
    return out;
}

// pushes the input in random chunks of 0 to max_chunk bytes
template <typename ChainT>
std::vector<unsigned char> push_random(ChainT chain, std::span<const unsigned char> in, std::mt19937& g, size_t max_chunk)
{
    std::vector<unsigned char> out;
    quark_push_iterator it{ std::move(chain), std::back_inserter(out) };
    std::uniform_int_distribution<size_t> dist(0, max_chunk);
    for (size_t pos = 0; pos < in.size();) {
        const size_t k = (std::min)(dist(g), in.size() - pos);
        it << in.subspan(pos, k);
        pos += k;
    }
    it.finish();
    return out;
}

}

void ctr_acpkm_test()
{
    // R 1323565.1.017-2018 (as the tests of gost-engine have them): Kuznyechik, the key and the IV of GOST R
    // 34.13-2015 A.1, N = 256 bits; ACPKM-Master (K, 768, 3) of A.4.2: N = 768 bits, the IV ff..ff, zeros
    const auto k = from_hex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef");
    EXPECT_EQ(to_hex(ctr_acpkm(gost_kexp_cipher::kuznyechik, k, from_hex("1234567890abcef0"), from_hex("1122334455667700ffeeddccbbaa998800112233445566778899aabbcceeff0a112233445566778899aabbcceeff0a002233445566778899aabbcceeff0a001133445566778899aabbcceeff0a001122445566778899aabbcceeff0a001122335566778899aabbcceeff0a0011223344"), 32)),
        "f195d8bec10ed1dbd57b5fa240bda1b885eee733f6a13e5df33ce4b33c45dee44bceeb8f646f4c55001706275e85e800587c4df568d094393e4834afd0805046cf30f57686aeece11cfc6c316b8a896edffd07ec813636460c4f3b743423163e6409a9c282fac8d469d221e7fbd6de5d");
    EXPECT_EQ(to_hex(ctr_acpkm(gost_kexp_cipher::kuznyechik, k, from_hex("ffffffffffffffff"), std::vector<unsigned char>(144), 96)),
        "0cabf1f2efbc4ac16048df1a24c605b2c0d1673d7586a8ec0dd42c45a4f95bae0f2e2617e47148680fc3e6178df2c137c9dda89cffa491feadd9b3eab703bb31bc7e927f0494729f51b49d3df9c9460800fbbcf5edee610ea02f01093c7bc742d7d6271501b177775263c2a3495a8318a81c79a04f29660ea3fda874c630799e142c577914fea90d3bc2502e833685d9");

    // gost-engine 3.0.2: openssl enc -kuznyechik-ctr-acpkm / -magma-ctr-acpkm (the sections of 4096 and 1024 bytes),
    // 9000 bytes (i * 7 + 3), the key 00 01 .. 1f: the SHA-256 of the output
    std::vector<unsigned char> data(9000);
    for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<unsigned char>(i * 7 + 3);
    const auto key = from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto ck = ctr_acpkm(gost_kexp_cipher::kuznyechik, key, from_hex("1234567890abcef0"), data);
    const auto cm = ctr_acpkm(gost_kexp_cipher::magma, key, from_hex("12345678"), data);
    EXPECT_EQ(push_chunked(int8 | sha256, ck, 9000), "84cbd0c165b45712bc88bdfb305ab9e70fe49027afee80425243375ed2f7d42d");
    EXPECT_EQ(push_chunked(int8 | sha256, cm, 9000), "04b2a51ed8400f793d31689214ca6896b6db74f5bab548f87f2858f38ae86003");
    EXPECT_EQ(ctr_acpkm(gost_kexp_cipher::magma, key, from_hex("12345678"), cm), data);
    // within the first section it is CTR
    EXPECT_EQ(ctr_acpkm(gost_kexp_cipher::kuznyechik, key, from_hex("1234567890abcef0"), std::span{ data }.first(100), 4096),
        std::vector<unsigned char>(ck.begin(), ck.begin() + 100));

    EXPECT_THROW_PREFIX((void)ctr_acpkm(gost_kexp_cipher::magma, key, from_hex("1234567890abcef0"), data), "ctr_acpkm: wrong IV size, 4 bytes expected");
    EXPECT_THROW_PREFIX((void)ctr_acpkm(gost_kexp_cipher::kuznyechik, key, from_hex("1234567890abcef0"), data, 40), "ctr_acpkm: the section size must be a multiple of 16 bytes");
    EXPECT_THROW_PREFIX((void)ctr_acpkm(gost_kexp_cipher::kuznyechik, std::span{ key }.first(16), from_hex("1234567890abcef0"), data), "ctr_acpkm: the key must be 32 bytes");

    // the mode of the cipher quarks: the vectors of R 1323565.1.017, push and pull, both directions
    {
        const auto iv = from_hex("1234567890abcef0");
        const auto pt = from_hex("1122334455667700ffeeddccbbaa998800112233445566778899aabbcceeff0a112233445566778899aabbcceeff0a002233445566778899aabbcceeff0a001133445566778899aabbcceeff0a001122445566778899aabbcceeff0a001122335566778899aabbcceeff0a0011223344");
        const auto ct = from_hex("f195d8bec10ed1dbd57b5fa240bda1b885eee733f6a13e5df33ce4b33c45dee44bceeb8f646f4c55001706275e85e800587c4df568d094393e4834afd0805046cf30f57686aeece11cfc6c316b8a896edffd07ec813636460c4f3b743423163e6409a9c282fac8d469d221e7fbd6de5d");
        DATAFORGE_TEST(int8 | kuznyechik(k, ctr_acpkm(iv, 32)) / int8, pt, ct);
        DATAFORGE_TEST(int8 / kuznyechik(k, ctr_acpkm(iv, 32)) | int8, ct, pt);
        const auto ct2 = from_hex("0cabf1f2efbc4ac16048df1a24c605b2c0d1673d7586a8ec0dd42c45a4f95bae0f2e2617e47148680fc3e6178df2c137c9dda89cffa491feadd9b3eab703bb31bc7e927f0494729f51b49d3df9c9460800fbbcf5edee610ea02f01093c7bc742d7d6271501b177775263c2a3495a8318a81c79a04f29660ea3fda874c630799e142c577914fea90d3bc2502e833685d9");
        DATAFORGE_TEST(int8 | kuznyechik(k, ctr_acpkm(from_hex("ffffffffffffffff"), 96)) / int8, std::vector<unsigned char>(144), ct2);
    }

    // the 9000 bytes of gost-engine (the key changes twice for Kuznyechik, eight times for Magma), the default sections
    DATAFORGE_TEST(int8 | kuznyechik(key, ctr_acpkm(from_hex("1234567890abcef0"))) / int8, data, ck);
    DATAFORGE_TEST(int8 | magma(key, ctr_acpkm(from_hex("12345678"))) / int8, data, cm);
    DATAFORGE_TEST(int8 / magma(key, ctr_acpkm(from_hex("12345678"), 1024)) | int8, cm, data);
    EXPECT_EQ(ck, ctr_acpkm_ref(gost_kexp_cipher::kuznyechik, key, from_hex("1234567890abcef0"), data, 4096));
    EXPECT_EQ(cm, ctr_acpkm_ref(gost_kexp_cipher::magma, key, from_hex("12345678"), data, 1024));

    // random chunks (empty ones, ones smaller than a block, ones across one or more section boundaries)
    // against the long way, for several section sizes
    {
        std::mt19937 g{ 11 };
        const auto iv8 = from_hex("1234567890abcef0"), iv4 = from_hex("12345678");
        for (size_t section : { size_t{ 16 }, size_t{ 32 }, size_t{ 96 }, size_t{ 4096 } }) {
            const auto ref = ctr_acpkm_ref(gost_kexp_cipher::kuznyechik, key, iv8, data, section);
            for (size_t max_chunk : { size_t{ 3 }, size_t{ 17 }, section + 5, size_t{ 3000 } }) {
                EXPECT_EQ(push_random(int8 | kuznyechik(key, ctr_acpkm(iv8, section)) / int8, data, g, max_chunk), ref) << section << ' ' << max_chunk;
                EXPECT_EQ(push_random(int8 / kuznyechik(key, ctr_acpkm(iv8, section)) | int8, ref, g, max_chunk), data) << section << ' ' << max_chunk;
            }
        }
        for (size_t section : { size_t{ 8 }, size_t{ 40 }, size_t{ 1024 } }) {
            const auto ref = ctr_acpkm_ref(gost_kexp_cipher::magma, key, iv4, data, section);
            for (size_t max_chunk : { size_t{ 3 }, size_t{ 13 }, section + 3, size_t{ 3000 } }) {
                EXPECT_EQ(push_random(int8 | magma(key, ctr_acpkm(iv4, section)) / int8, data, g, max_chunk), ref) << section << ' ' << max_chunk;
            }
        }
        // the hash of gost-engine with random chunks
        EXPECT_EQ(push_chunked(int8 | sha256, push_random(int8 | kuznyechik(key, ctr_acpkm(iv8)) / int8, data, g, 700), 9000),
            "84cbd0c165b45712bc88bdfb305ab9e70fe49027afee80425243375ed2f7d42d");
    }

    // the key and the IV are copied when the converter is made; finish() starts the next message with the first key
    {
        auto kc = key;
        auto ivc = from_hex("1234567890abcef0");
        std::vector<unsigned char> out;
        quark_push_iterator it{ int8 | kuznyechik(kc, ctr_acpkm(ivc)) / int8, std::back_inserter(out) };
        std::fill(kc.begin(), kc.end(), static_cast<unsigned char>(0));
        std::fill(ivc.begin(), ivc.end(), static_cast<unsigned char>(0));
        (it << data).finish();
        EXPECT_EQ(out, ck);
        out.clear();
        (it << data).finish();
        EXPECT_EQ(out, ck);
    }

    // the errors of the buffer function
    CONV_EXCEPTION_TEST(int8 | magma(key, ctr_acpkm(from_hex("1234567890abcef0"))) / int8, data, "ctr_acpkm: wrong IV size, 4 bytes expected");
    CONV_EXCEPTION_TEST(int8 | kuznyechik(key, ctr_acpkm(from_hex("1234567890abcef0"), 40)) / int8, data, "ctr_acpkm: the section size must be a multiple of 16 bytes");
    CONV_EXCEPTION_TEST(int8 | magma(key, ctr_acpkm(from_hex("12345678"), 12)) / int8, data, "ctr_acpkm: the section size must be a multiple of 8 bytes");
    CONV_EXCEPTION_TEST(int8 | kuznyechik(std::span{ key }.first(16), ctr_acpkm(from_hex("1234567890abcef0"))) / int8, data, "ctr_acpkm: the key must be 32 bytes");
}

void pbe_test()
{
    // the files of OpenSSL and gost-engine
    const auto plain = der_of(openssl_plain), gplain = der_of(gost_plain);
    for (auto const& f : openssl_files) {
        SCOPED_TRACE(f.what);
        try {
            EXPECT_EQ(decrypt_private_key(der_of(f.pem), "test"sv), plain);
        } catch (std::exception const& e) {
            ADD_FAILURE() << f.what << ": " << e.what();
        }
        EXPECT_THROW_PREFIX((void)decrypt_private_key(der_of(f.pem), "tesT"sv), "encrypted key: wrong password or damaged data");
    }
    for (auto const& f : gost_files) {
        SCOPED_TRACE(f.what);
        try {
            EXPECT_EQ(decrypt_private_key(der_of(f.pem), "test"sv), gplain);
        } catch (std::exception const& e) {
            ADD_FAILURE() << f.what << ": " << e.what();
        }
        EXPECT_THROW_PREFIX((void)decrypt_private_key(der_of(f.pem), "tesT"sv), "encrypted key: wrong password or damaged data");
    }

    // their schemes, read without the password; written again with the same salt and IV, the same file
    struct expected { pbe_legacy legacy; pbes2_cipher cipher{}; pbes2_prf prf{}; size_t salt = 0, iv = 0; };
    const expected schemes[] = {
        { pbe_legacy::none, pbes2_cipher::sm4_cbc, pbes2_prf::hmac_sm3, 16, 16 },
        { pbe_legacy::none, pbes2_cipher::des_ede3_cbc, pbes2_prf::hmac_sha256, 16, 8 },
        { pbe_legacy::none, pbes2_cipher::des_cbc, pbes2_prf::hmac_sha256, 16, 8 },
        { pbe_legacy::md5_des }, { pbe_legacy::sha1_des }, { pbe_legacy::md5_rc2 }, { pbe_legacy::sha1_rc2 },
        { pbe_legacy::sha1_3des }, { pbe_legacy::sha1_2des }, { pbe_legacy::sha1_rc2_128 }, { pbe_legacy::sha1_rc2_40 },
        { pbe_legacy::sha1_rc4_128 }, { pbe_legacy::sha1_rc4_40 },
        { pbe_legacy::none, pbes2_cipher::kuznyechik_ctr_acpkm, pbes2_prf::hmac_streebog512, 16, 16 }, // the UKM of RFC 9337
        { pbe_legacy::none, pbes2_cipher::magma_ctr_acpkm, pbes2_prf::hmac_streebog512, 16, 12 },
    };
    static_assert(std::size(schemes) == std::size(openssl_files) + std::size(gost_files));
    for (size_t i = 0; i < std::size(schemes); ++i) {
        const bool gost = i >= std::size(openssl_files);
        const pbe_file& f = gost ? gost_files[i - std::size(openssl_files)] : openssl_files[i];
        SCOPED_TRACE(f.what);
        const auto der = der_of(f.pem);
        const encrypted_key_scheme s = read_encrypted_key_scheme(der);
        const expected& x = schemes[i];
        EXPECT_EQ(s.options.legacy, x.legacy);
        EXPECT_EQ(s.options.iterations, 2048u);
        if (x.legacy == pbe_legacy::none) {
            EXPECT_EQ(s.options.kdf, pbes2_kdf::pbkdf2);
            EXPECT_EQ(s.options.cipher, x.cipher);
            EXPECT_EQ(s.options.prf, x.prf);
            EXPECT_EQ(s.salt.size(), x.salt);
            EXPECT_EQ(s.iv.size(), x.iv);
        } else {
            EXPECT_EQ(s.salt.size(), 8u);
            EXPECT_TRUE(s.iv.empty());
        }
        std::vector<unsigned char> salt_iv = s.salt;
        salt_iv.insert(salt_iv.end(), s.iv.begin(), s.iv.end());
        pbes2_options o = s.options;
        o.rng = [salt_iv, pos = size_t{ 0 }](unsigned char* p, size_t n) mutable {
            std::copy_n(salt_iv.begin() + pos, n, p);
            pos += n;
        };
        EXPECT_EQ(encrypt_private_key(gost ? gplain : plain, "test"sv, o), der);
        // the limits are checked as decrypt_private_key checks them
        EXPECT_THROW_PREFIX((void)read_encrypted_key_scheme(der, pbes2_limits{ .max_iterations = 2047 }), "encrypted key: more");
    }
    {
        pbes2_options o;
        o.kdf = pbes2_kdf::scrypt;
        o.scrypt_n = 1024;
        o.scrypt_r = 4;
        o.scrypt_p = 2;
        const auto der = encrypt_private_key(plain, "test"sv, o);
        const auto s = read_encrypted_key_scheme(der);
        EXPECT_EQ(s.options.kdf, pbes2_kdf::scrypt);
        EXPECT_EQ(s.options.scrypt_n, 1024u);
        EXPECT_EQ(s.options.scrypt_r, 4u);
        EXPECT_EQ(s.options.scrypt_p, 2u);
        EXPECT_EQ(s.options.cipher, pbes2_cipher::aes256_cbc);
        EXPECT_THROW_PREFIX((void)read_encrypted_key_scheme(der, pbes2_limits{ .max_scrypt_memory = 128 * 4 * 1024 - 1 }),
            "encrypted key: more scrypt memory than pbes2_limits allows");
        EXPECT_THROW_PREFIX((void)read_encrypted_key_scheme(plain), "encrypted key: wrong EncryptedPrivateKeyInfo");
    }

    // our files: every scheme, written and read back (few iterations: a test)
    for (int c = 0; c <= static_cast<int>(pbes2_cipher::magma_ctr_acpkm_omac); ++c) {
        pbes2_options o;
        o.iterations = 1000;
        o.cipher = static_cast<pbes2_cipher>(c);
        o.prf = c >= static_cast<int>(pbes2_cipher::kuznyechik_ctr_acpkm) ? pbes2_prf::hmac_streebog512 : c == 3 ? pbes2_prf::hmac_sm3 : pbes2_prf::hmac_sha256;
        for (auto const* pk : { &plain, &gplain }) {
            SCOPED_TRACE("cipher " + std::to_string(c));
            const auto enc = encrypt_private_key(*pk, "пароль"sv, o);
            EXPECT_EQ(decrypt_private_key(enc, "пароль"sv), *pk) << "cipher " << c;
            EXPECT_THROW_PREFIX((void)decrypt_private_key(enc, "парол"sv), "encrypted key: wrong password or damaged data");
            if (c == static_cast<int>(pbes2_cipher::kuznyechik_ctr_acpkm_omac) || c == static_cast<int>(pbes2_cipher::magma_ctr_acpkm_omac)) {
                // the MAC follows the key: one block more; a changed byte is refused
                pbes2_options ob = o;
                ob.cipher = static_cast<pbes2_cipher>(c - 1);
                const auto bare = encrypt_private_key(*pk, "пароль"sv, ob);
                const size_t tag = c == static_cast<int>(pbes2_cipher::kuznyechik_ctr_acpkm_omac) ? 16 : 8;
                EXPECT_GE(enc.size(), bare.size() + tag); // and the DER lengths may grow by a byte or two
                EXPECT_LE(enc.size(), bare.size() + tag + 2);
                auto bad = enc;
                bad[bad.size() - 20] ^= 1;
                EXPECT_THROW_PREFIX((void)decrypt_private_key(bad, "пароль"sv), "encrypted key: wrong password or damaged data");
            }
        }
    }
    for (int l = 1; l <= static_cast<int>(pbe_legacy::sha1_rc2_40); ++l) {
        pbes2_options o;
        o.iterations = 100;
        o.legacy = static_cast<pbe_legacy>(l);
        SCOPED_TRACE("legacy " + std::to_string(l));
        const auto enc = encrypt_private_key(plain, "пароль €𝄞"sv, o);
        EXPECT_EQ(decrypt_private_key(enc, "пароль €𝄞"sv), plain) << "legacy " << l;
        EXPECT_THROW_PREFIX((void)decrypt_private_key(enc, "пароль €"sv), "encrypted key: wrong password or damaged data");
    }

    // the PEM functions with the new schemes
    pbes2_options sm;
    sm.iterations = 2048;
    sm.prf = pbes2_prf::hmac_sm3;
    sm.cipher = pbes2_cipher::sm4_cbc;
    const auto priv = private_key_from_der(ec_p256, plain);
    const auto pem = private_key_to_pem(ec_p256, priv, "test"sv, sm);
    EXPECT_EQ(private_key_from_pem(ec_p256, pem, "test"sv), priv);
    EXPECT_EQ(private_key_from_pem(ec_p256, openssl_files[7].pem, "test"sv), priv);

    // the limits and the errors
    pbes2_limits lim;
    lim.max_iterations = 1000;
    EXPECT_THROW_PREFIX((void)decrypt_private_key(der_of(openssl_files[3].pem), "test"sv, lim), "encrypted key: more iterations than pbes2_limits allows");
    pbes2_options bad;
    bad.iterations = 0;
    bad.legacy = pbe_legacy::sha1_3des;
    EXPECT_THROW_PREFIX((void)encrypt_private_key(plain, "test"sv, bad), "encrypted key: the iteration count must be at least 1");
    bad.iterations = 10;
    EXPECT_THROW_PREFIX((void)encrypt_private_key(plain, "\xff"sv, bad), "encrypted key: the password is not UTF-8");
}

}
