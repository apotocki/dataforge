/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// EVP_BytesToKey (OpenSSL), bcrypt (OpenBSD), Fernet (fernet/spec, PyCA)
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/hashes/evp_kdf.hpp"
#include "dataforge/hashes/bcrypt.hpp"
#include "dataforge/ciphers/fernet.hpp"
#include "dataforge/hashes/md5.hpp"
#include "dataforge/hashes/sha1.hpp"
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/ciphers/aes.hpp"

#include <string>
#include <string_view>
#include <vector>

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

using namespace std::literals::string_view_literals;

namespace {

std::vector<unsigned char> bytes_of(std::string_view s)
{
    return { s.begin(), s.end() };
}

std::string upper_hex(std::span<const unsigned char> d)
{
    auto s = to_hex(d);
    for (auto& c : s) if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
    return s;
}

}

// ---- EVP_BytesToKey

// OpenSSL 3.5.4: openssl enc -aes-256-cbc -md <md> -S 0102030405060708 -k password -P (and -nosalt)
TEST(evp_kdf, openssl_enc_p)
{
    const auto salt = from_hex("0102030405060708");
    auto k = evp_bytes_to_key(md5, "password"sv, salt, 1, 32, 16);
    EXPECT_EQ(upper_hex(k.key), "E7B0971E52CA5CC8D0539FB3412F6316F7BA2E6EE293D9F3457B99436B51CE02");
    EXPECT_EQ(upper_hex(k.iv), "8D450E2ED75A84A923D4EAC9FE49226B");
    k = evp_bytes_to_key(md5, "password"sv, {}, 1, 32, 16);
    EXPECT_EQ(upper_hex(k.key), "5F4DCC3B5AA765D61D8327DEB882CF992B95990A9151374ABD8FF8C5A7A0FE08");
    EXPECT_EQ(upper_hex(k.iv), "B7B4372CDFBCB3D16A2631B59B509E94");
    k = evp_bytes_to_key(sha1, "password"sv, salt, 1, 32, 16);
    EXPECT_EQ(upper_hex(k.key), "37EBD7B0DDA7CBC993A9DE9962E1DC2551EF134D19E96E7CE1FA3EADB854DCB5");
    EXPECT_EQ(upper_hex(k.iv), "04BC65DE80FED6862403FF9FBB0C2F43");
    k = evp_bytes_to_key(sha1, "password"sv, {}, 1, 32, 16);
    EXPECT_EQ(upper_hex(k.key), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8DCD8E2669134CCA342CD7B31");
    EXPECT_EQ(upper_hex(k.iv), "EE734617BF2907DC9F57DC7DBC35B30B");
    k = evp_bytes_to_key(sha256, "password"sv, salt, 1, 32, 16);
    EXPECT_EQ(upper_hex(k.key), "2435177F1410536BAAD2ACC155C0F94783D58384573CB0F72157443606285D3F");
    EXPECT_EQ(upper_hex(k.iv), "F96EFC044E0F1613BF324245C95E7411");
    k = evp_bytes_to_key(sha256, "password"sv, {}, 1, 32, 16);
    EXPECT_EQ(upper_hex(k.key), "5E884898DA28047151D0E56F8DC6292773603D0D6AABBDD62A11EF721D1542D8");
    EXPECT_EQ(upper_hex(k.iv), "3B02902846FFD32E92FF168B3F5D16B0");
    // -aes-128-cbc -md md5 -S a1b2c3d4e5f60718 -k test; -des-ede3-cbc -md sha1 -S 0011223344556677 -k secret
    k = evp_bytes_to_key(md5, "test"sv, from_hex("a1b2c3d4e5f60718"), 1, 16, 16);
    EXPECT_EQ(upper_hex(k.key), "721D3B137EA12943732AC5B8B3A1E3EB");
    EXPECT_EQ(upper_hex(k.iv), "996A724CB0AC45DAF34DE0637BE813CE");
    k = evp_bytes_to_key(sha1, "secret"sv, from_hex("0011223344556677"), 1, 24, 8);
    EXPECT_EQ(upper_hex(k.key), "B37266924B1DDBF073EEDC1259460E82C233A62298DF8F5A");
    EXPECT_EQ(upper_hex(k.iv), "5137E21DD28BD428");
    // no IV
    k = evp_bytes_to_key(sha256, "password"sv, {}, 1, 32, 0);
    EXPECT_EQ(upper_hex(k.key), "5E884898DA28047151D0E56F8DC6292773603D0D6AABBDD62A11EF721D1542D8");
    EXPECT_TRUE(k.iv.empty());
}

TEST(evp_kdf, count_and_errors)
{
    // count 2 = MD5(MD5(password)) for the first digest
    const auto k = evp_bytes_to_key(md5, "password"sv, {}, 2, 16, 0);
    EXPECT_EQ(to_hex(k.key), "9bf4b3611c53176f5c649aa4fc1ff6b2"); // md5(md5("password"))
    const auto salt = from_hex("0102030405060708");
    EXPECT_THROW_PREFIX((void)evp_bytes_to_key(md5, "p"sv, from_hex("01020304"), 1, 16, 16), "evp_bytes_to_key: the salt must be empty or 8 bytes");
    EXPECT_THROW_PREFIX((void)evp_bytes_to_key(md5, "p"sv, salt, 0, 16, 16), "evp_bytes_to_key: the count must be at least 1");
    EXPECT_THROW_PREFIX((void)evp_bytes_to_key(md5, "p"sv, salt, 1, 0, 0), "evp_bytes_to_key: key_len + iv_len must be from 1 to 1024");
    EXPECT_THROW_PREFIX((void)evp_bytes_to_key(md5, "p"sv, salt, 1, 1000, 25), "evp_bytes_to_key: key_len + iv_len must be from 1 to 1024");
    EXPECT_EQ(evp_bytes_to_key(md5, "p"sv, salt, 1, 1000, 24).iv.size(), 24u);
}

// openssl enc -aes-256-cbc -md sha256 -k "pass phrase" (a random salt, so the Salted__ header);
// openssl enc -aes-256-cbc -md md5 -nosalt -k "pass phrase"
TEST(evp_kdf, openssl_enc_decrypt)
{
    const auto file = from_hex("53616c7465645f5f3c992cb052809cdcf2288cf627a77a92e73dea34af2730c57a727818354091fa78372d205a6c7ca914de94baeb5ea4410bc70ed638cac004");
    const auto plain = "The quick brown fox jumps over the lazy dog.\n"sv;
    auto [salt, payload] = openssl_salted_split(file);
    EXPECT_EQ(to_hex(salt), "3c992cb052809cdc");
    ASSERT_EQ(payload.size(), 48u);
    auto k = evp_bytes_to_key(sha256, "pass phrase"sv, salt, 1, 32, 16);
    std::vector<unsigned char> out;
    (quark_push_iterator{ int8 / aes(128, k.key, cbc(k.iv, padding_type::pkcs)) | int8, std::back_inserter(out) } << payload).finish();
    EXPECT_EQ(std::string(out.begin(), out.end()), plain);
    EXPECT_EQ(openssl_salted_join(salt, payload), file);

    const auto nosalt = from_hex("15ea8160f1cc84cb5e2767e827863deb3a09155270e901e5c8d3c967c5c95208cb387608436d6412aed073099145641c");
    auto s2 = openssl_salted_split(nosalt);
    EXPECT_TRUE(s2.salt.empty());
    EXPECT_EQ(s2.payload, nosalt);
    k = evp_bytes_to_key(md5, "pass phrase"sv, s2.salt, 1, 32, 16);
    out.clear();
    (quark_push_iterator{ int8 / aes(128, k.key, cbc(k.iv, padding_type::pkcs)) | int8, std::back_inserter(out) } << s2.payload).finish();
    EXPECT_EQ(std::string(out.begin(), out.end()), plain);
    EXPECT_EQ(openssl_salted_join(s2.salt, s2.payload), nosalt);

    EXPECT_THROW_PREFIX((void)openssl_salted_split(bytes_of("Salted__1234")), "openssl enc: the salt header is truncated");
    EXPECT_THROW_PREFIX((void)openssl_salted_join(from_hex("0102"), payload), "openssl enc: the salt must be empty or 8 bytes");
}

// ---- bcrypt

namespace {

struct bcrypt_vector { std::string_view password; const char* hash; };

// crypt_blowfish wrapper.c (those of the correct algorithm), passlib's UTF-8 and wraparound vectors
// (oss-security 2012/01/02/4), all checked with PyCA bcrypt 5.1 (OpenBSD's code); and PyCA-made ones
const bcrypt_vector bcrypt_vectors[] = {
    { "U*U"sv, "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW" },
    { "U*U*"sv, "$2a$05$CCCCCCCCCCCCCCCCCCCCC.VGOzA784oUp/Z0DY336zx7pLYAy0lwK" },
    { "U*U*U"sv, "$2a$05$XXXXXXXXXXXXXXXXXXXXXOAcXxm9kjPGEMsLznoKqmqw7tc8WCx4a" },
    { "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789chars after 72 are ignored"sv,
      "$2a$05$abcdefghijklmnopqrstuu5s2v8.iXieOjg/.AySBTTZIIVFJeBui" },
    { "\xa3"sv, "$2a$05$/OK.fbVrR/bpIqNJ5ianF.Sa7shbm4.OzKpvFnX1pQLmQW96oUlCq" },
    { "\xa3"sv, "$2b$05$/OK.fbVrR/bpIqNJ5ianF.Sa7shbm4.OzKpvFnX1pQLmQW96oUlCq" },
    { "\xa3"sv, "$2y$05$/OK.fbVrR/bpIqNJ5ianF.Sa7shbm4.OzKpvFnX1pQLmQW96oUlCq" },
    { "\xff\xff\xa3"sv, "$2b$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e" },
    { "\xff\xa3" "345"sv, "$2y$05$/OK.fbVrR/bpIqNJ5ianF.nRht2l/HRhr6zmCp9vYUvvsqynflf9e" },
    { "\xa3" "ab"sv, "$2y$05$/OK.fbVrR/bpIqNJ5ianF.6IflQkJytoRVc1yuaNtHfiuq.FRlSIS" },
    { "\xd1\x91"sv, "$2b$05$6bNw2HLQYeqHYyBfLMsv/OUcZd0LKP39b87nBw3.S2tVZSqiQX6eu" },
    { ""sv, "$2a$05$CCCCCCCCCCCCCCCCCCCCC.7uG0VCzI2bS7j6ymqJi9CdcdxiRTWNy" },
    { ""sv, "$2b$04$......................w74bL5gU7LSJClZClCa.Pkz14aTv/XO" },
    { "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"sv, // 71
      "$2b$06$abcdefghijklmnopqrstuudieJkmgvc1Gaf6wEr1OariokYks.9Gi" },
    { "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"sv, // 72
      "$2b$06$abcdefghijklmnopqrstuuIBuNj.FHUDJuljpq724SoPkEleOzHW2" },
    { "password"sv, "$2b$10$N9qo8uLOickgx2ZMRZoMye8fOsiTWZqYtkxvXkKm8BMzjT7t/vIdq" },
    { "Otok Hex"sv, "$2y$04$ABCDEFGHIJKLMNOPQRSTUufVo8fiIn9TGRZciCU.txYAMcp2x3V12" },
};

}

TEST(bcrypt, vectors)
{
    for (auto const& v : bcrypt_vectors) {
        SCOPED_TRACE(v.hash);
        const auto p = bcrypt_parse(v.hash);
        EXPECT_EQ(bcrypt_hash(v.password, p.salt, p.cost, p.version), v.hash);
        EXPECT_TRUE(bcrypt_verify(v.password, v.hash));
        std::string wrong{ v.password };
        wrong += 'x';
        if (v.password.size() < 72) { EXPECT_FALSE(bcrypt_verify(wrong, v.hash)); }
    }
}

// 255 bytes: $2a$ wraps the key length to 0 (the key is the first byte repeated, the same as "0" x 72),
// $2b$ takes the first 72 bytes
TEST(bcrypt, wraparound_2a_2b)
{
    std::string pw;
    while (pw.size() < 260) pw += "0123456789";
    const auto p255 = std::string_view{ pw }.substr(0, 255);
    const auto a = bcrypt_parse("$2a$04$R1lJ2gkNaoPGdafE.H.16.nVyh2niHsGJhayOHLMiXlI45o8/DU.6");
    EXPECT_EQ(bcrypt_hash(p255, a.salt, 4, bcrypt_version::v2a), "$2a$04$R1lJ2gkNaoPGdafE.H.16.nVyh2niHsGJhayOHLMiXlI45o8/DU.6");
    EXPECT_EQ(bcrypt_hash(std::string(72, '0'), a.salt, 4, bcrypt_version::v2a), "$2a$04$R1lJ2gkNaoPGdafE.H.16.nVyh2niHsGJhayOHLMiXlI45o8/DU.6");
    EXPECT_EQ(bcrypt_hash(p255, a.salt, 4, bcrypt_version::v2b), "$2b$04$R1lJ2gkNaoPGdafE.H.16.1MKHPvmKwryeulRe225LKProWYwt9Oi");
    EXPECT_EQ(bcrypt_hash(p255, a.salt, 4, bcrypt_version::v2y), "$2y$04$R1lJ2gkNaoPGdafE.H.16.1MKHPvmKwryeulRe225LKProWYwt9Oi");
    EXPECT_TRUE(bcrypt_verify(p255, "$2b$04$R1lJ2gkNaoPGdafE.H.16.1MKHPvmKwryeulRe225LKProWYwt9Oi"));
    EXPECT_TRUE(bcrypt_verify(p255.substr(0, 72), "$2b$04$R1lJ2gkNaoPGdafE.H.16.1MKHPvmKwryeulRe225LKProWYwt9Oi"));
    // up to 254 bytes 2a = 2b; 256: the key is the first byte (no NUL), 300: the first 45 bytes cycled
    const auto p254 = std::string_view{ pw }.substr(0, 254);
    EXPECT_EQ(bcrypt_hash(p254, a.salt, 4, bcrypt_version::v2a).substr(7), bcrypt_hash(p254, a.salt, 4, bcrypt_version::v2b).substr(7));
    std::string p300 = pw + pw;
    p300.resize(300);
    std::string cyc;
    while (cyc.size() < 72) cyc += p300.substr(0, 45);
    cyc.resize(72);
    EXPECT_EQ(bcrypt_hash(p300, a.salt, 4, bcrypt_version::v2a).substr(7), bcrypt_hash(cyc, a.salt, 4, bcrypt_version::v2b).substr(7));
}

TEST(bcrypt, parse_and_errors)
{
    const auto p = bcrypt_parse("$2b$10$N9qo8uLOickgx2ZMRZoMye8fOsiTWZqYtkxvXkKm8BMzjT7t/vIdq");
    EXPECT_EQ(p.version, bcrypt_version::v2b);
    EXPECT_EQ(p.cost, 10u);
    EXPECT_EQ(bcrypt_detail::format(p.version, p.cost, p.salt.data(), p.hash.data()), "$2b$10$N9qo8uLOickgx2ZMRZoMye8fOsiTWZqYtkxvXkKm8BMzjT7t/vIdq");
    const auto z = bcrypt_parse("$2b$04$......................w74bL5gU7LSJClZClCa.Pkz14aTv/XO");
    EXPECT_EQ(to_hex(z.salt), "00000000000000000000000000000000");

    const char* bad[] = {
        "$2x$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e", // $2x$
        "$2$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e",
        "$2b$03$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e", // cost 3
        "$2b$32$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e",
        "$2b$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3",  // short
        "$2b$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e1",
        "$2b$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3+", // foreign character
        "$2b$5a$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e",
    };
    for (auto s : bad) {
        SCOPED_TRACE(s);
        EXPECT_THROW_PREFIX((void)bcrypt_parse(s), "bcrypt: invalid bcrypt string");
        EXPECT_THROW_PREFIX((void)bcrypt_verify("x"sv, s), "bcrypt: invalid bcrypt string");
    }
    const auto salt = from_hex("000102030405060708090a0b0c0d0e0f");
    EXPECT_THROW_PREFIX((void)bcrypt_hash("x"sv, salt, 3), "bcrypt: the cost must be from 4 to 31");
    EXPECT_THROW_PREFIX((void)bcrypt_hash("x"sv, salt, 32), "bcrypt: the cost must be from 4 to 31");
    EXPECT_THROW_PREFIX((void)bcrypt_hash("x"sv, std::span{ salt }.first(15), 4), "bcrypt: the salt must be 16 bytes");
}

TEST(bcrypt, random_salt_progress_cancel)
{
    unsigned char next = 0;
    pubkey_random rng = [&](unsigned char* p, size_t n) { for (size_t i = 0; i < n; ++i) p[i] = next++; };
    const auto s = bcrypt_hash("secret"sv, 5, bcrypt_version::v2b, rng);
    EXPECT_EQ(s, bcrypt_hash("secret"sv, from_hex("000102030405060708090a0b0c0d0e0f"), 5));
    EXPECT_TRUE(bcrypt_verify("secret"sv, s));
    EXPECT_FALSE(bcrypt_verify("Secret"sv, s));
    const auto s2 = bcrypt_hash("secret"sv, 4, bcrypt_version::v2y, {});
    EXPECT_EQ(s2.substr(0, 7), "$2y$04$");
    EXPECT_TRUE(bcrypt_verify("secret"sv, s2));

    uint64_t last = 0, total = 0, calls = 0;
    progress_callback pg = [&](uint64_t d, uint64_t t) { last = d; total = t; ++calls; return true; };
    EXPECT_EQ(bcrypt_hash("secret"sv, from_hex("000102030405060708090a0b0c0d0e0f"), 5, bcrypt_version::v2b, pg), s);
    EXPECT_EQ(total, 32u);
    EXPECT_EQ(last, 32u);
    EXPECT_EQ(calls, 2u);
    EXPECT_TRUE(bcrypt_verify("secret"sv, s, pg));

    // cost 31 would run for days: cancelled at the first report
    calls = 0;
    progress_callback stop = [&](uint64_t d, uint64_t t) { ++calls; EXPECT_EQ(d, 16u); EXPECT_EQ(t, uint64_t{ 1 } << 31); return false; };
    EXPECT_THROW((void)bcrypt_hash("secret"sv, from_hex("000102030405060708090a0b0c0d0e0f"), 31, bcrypt_version::v2b, stop), operation_cancelled);
    EXPECT_EQ(calls, 1u);
    EXPECT_THROW((void)bcrypt_verify("secret"sv, "$2b$31$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e", stop), operation_cancelled);
}

// ---- Fernet

namespace {

// fernet/spec: the key cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4e4=, now 1985-10-26T01:20:00-07:00 = 499162800
const char* spec_key = "cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4e4=";
const char* spec_token = "gAAAAAAdwJ6wAAECAwQFBgcICQoLDA0ODy021cpGVWKZ_eEwCGM4BLLF_5CV9dOPmrhuVUPgJobwOz7JcbmrR64jVmpU4IwqDA==";

struct fernet_invalid { const char* desc; const char* token; uint64_t now; };

// invalid.json, all with the ttl 60
const fernet_invalid fernet_invalid_vectors[] = {
    { "incorrect mac", "gAAAAAAdwJ6xAAECAwQFBgcICQoLDA0OD3HkMATM5lFqGaerZ-fWPAl1-szkFVzXTuGb4hR8AKtwcaX1YdykQUFBQUFBQUFBQQ==", 499162801 },
    { "too short", "gAAAAAAdwJ6xAAECAwQFBgcICQoLDA0OD3HkMATM5lFqGaerZ-fWPA==", 499162801 },
    { "invalid base64", "%%%%%%%%%%%%%AECAwQFBgcICQoLDA0OD3HkMATM5lFqGaerZ-fWPAl1-szkFVzXTuGb4hR8AKtwcaX1YdykRtfsH-p1YsUD2Q==", 499162801 },
    { "payload size not multiple of block size", "gAAAAAAdwJ6xAAECAwQFBgcICQoLDA0OD3HkMATM5lFqGaerZ-fWPOm73QeoCk9uGib28Xe5vz6oxq5nmxbx_v7mrfyudzUm", 499162801 },
    { "payload padding error", "gAAAAAAdwJ6xAAECAwQFBgcICQoLDA0ODz4LEpdELGQAad7aNEHbf-JkLPIpuiYRLQ3RtXatOYREu2FWke6CnJNYIbkuKNqOhw==", 499162801 },
    { "far-future TS (unacceptable clock skew)", "gAAAAAAdwStRAAECAwQFBgcICQoLDA0OD3HkMATM5lFqGaerZ-fWPAnja1xKYyhd-Y6mSkTOyTGJmw2Xc2a6kBd-iX9b_qXQcw==", 499162801 },
    { "incorrect IV (causes padding error)", "gAAAAAAdwJ6xBQECAwQFBgcICQoLDA0OD3HkMATM5lFqGaerZ-fWPAkLhFLHpGtDBRLRTZeUfWgHSv49TF2AUEZ1TIvcZjK1zQ==", 499162801 },
};

}

TEST(fernet, spec_generate_verify)
{
    const auto key = fernet_key_decode(spec_key);
    ASSERT_EQ(key.size(), 32u);
    EXPECT_EQ(fernet_key_encode(key), spec_key);
    const auto iv = from_hex("000102030405060708090a0b0c0d0e0f");
    // generate.json
    EXPECT_EQ(fernet_encrypt(key, "hello"sv, iv, 499162800), spec_token);
    // verify.json: now 499162801, ttl 60
    auto r = fernet_decrypt(key, spec_token, 499162801, 60);
    EXPECT_EQ(std::string(r.plaintext.begin(), r.plaintext.end()), "hello");
    EXPECT_EQ(r.timestamp, 499162800u);
    r = fernet_decrypt(key, spec_token);
    EXPECT_EQ(std::string(r.plaintext.begin(), r.plaintext.end()), "hello");
    // the edges: 60 s old is not expired, 61 s is; 60 s in the future is accepted, 61 s not
    EXPECT_NO_THROW((void)fernet_decrypt(key, spec_token, 499162860, 60));
    EXPECT_THROW_PREFIX((void)fernet_decrypt(key, spec_token, 499162861, 60), "fernet: token expired");
    EXPECT_NO_THROW((void)fernet_decrypt(key, spec_token, 499162740, 0));
    EXPECT_THROW_PREFIX((void)fernet_decrypt(key, spec_token, 499162739, 0), "fernet: invalid token");
}

TEST(fernet, spec_invalid)
{
    const auto key = fernet_key_decode(spec_key);
    for (auto const& v : fernet_invalid_vectors) {
        SCOPED_TRACE(v.desc);
        EXPECT_THROW_PREFIX((void)fernet_decrypt(key, v.token, v.now, 60), "fernet: invalid token");
    }
    // expired TTL: now 1985-10-26T01:21:31-07:00
    EXPECT_THROW_PREFIX((void)fernet_decrypt(key,
        "gAAAAAAdwJ6xAAECAwQFBgcICQoLDA0OD3HkMATM5lFqGaerZ-fWPAl1-szkFVzXTuGb4hR8AKtwcaX1YdykRtfsH-p1YsUD2Q==", 499162891, 60),
        "fernet: token expired");
    // the same token is valid without a TTL
    EXPECT_NO_THROW((void)fernet_decrypt(key, "gAAAAAAdwJ6xAAECAwQFBgcICQoLDA0OD3HkMATM5lFqGaerZ-fWPAl1-szkFVzXTuGb4hR8AKtwcaX1YdykRtfsH-p1YsUD2Q=="));
}

// cryptography 51.0.1: Fernet(urlsafe_b64encode(bytes(range(32)))).encrypt_at_time(msg, ts)
TEST(fernet, pyca_tokens)
{
    const auto key = fernet_key_decode("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
    EXPECT_EQ(to_hex(key), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    struct { const char* token; std::string_view plain; uint64_t ts; } tokens[] = {
        { "gAAAAABpQX7g0fsX7BCd1W_k64u68cdBS_gLe9-j1-KLYLw11wsXRleQ6xwp6bBJyGQhlr7VzKNbZRvdqOJ8q4iPfSRgnU7d7qLZVTtYR-X6PCaCZUjAzXh1x5bsJmaLOILTV5BuII-pvGcXia5NoD0_kiXFH1d9BQ==",
          "Otok Hex: Fernet round trip test, more than one block."sv, 1765900000 },
        { "gAAAAABlU_EAARpvc6hcrFxAfCOuJW_w9qjVO_bweXolMkbXEhmCjsebtBeOwAbbRbpTQEHx_R0kCc4msmccjB0lgwTXqpgsIg==", ""sv, 1700000000 },
        { "gAAAAAAAAAABpSjdDyVzR1LRMUQpUZYmikd0vxKHOsnvwmES6NSY7vJn1jDPYU9PqHBHtRce6kyyCaC76_yZ1EEnTB6osQ0IMFyFwD94N5YwDx_RoU14Z2c=",
          "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"sv, 1 },
    };
    for (auto const& t : tokens) {
        SCOPED_TRACE(t.token);
        const auto r = fernet_decrypt(key, t.token, t.ts + 10, 60);
        EXPECT_EQ(std::string(r.plaintext.begin(), r.plaintext.end()), t.plain);
        EXPECT_EQ(r.timestamp, t.ts);
        const auto f = fernet_parse(t.token);
        EXPECT_EQ(f.version, 0x80);
        EXPECT_EQ(f.timestamp, t.ts);
        EXPECT_EQ(f.hmac.size(), 32u);
        EXPECT_EQ(f.ciphertext.size(), (t.plain.size() / 16 + 1) * 16);
        // the same IV and time give the same token
        EXPECT_EQ(fernet_encrypt(key, t.plain, f.iv, t.ts), t.token);
    }
}

TEST(fernet, text_forms_and_errors)
{
    const auto key = fernet_key_decode(spec_key);
    std::string t = spec_token;
    // without padding, with whitespace
    std::string nopad = t.substr(0, t.size() - 2);
    EXPECT_NO_THROW((void)fernet_decrypt(key, nopad));
    EXPECT_NO_THROW((void)fernet_decrypt(key, " \r\n" + t + "\n\t"));
    EXPECT_NO_THROW((void)fernet_key_decode(std::string(spec_key).substr(0, 43)));
    // other characters and wrong padding
    for (std::string bad : { t.substr(0, 10) + "+" + t.substr(11), t.substr(0, 10) + "/" + t.substr(11),
                             t.substr(0, 10) + " " + t.substr(11), t + "=", nopad + "=", t.substr(0, t.size() - 3) + "==" }) {
        SCOPED_TRACE(bad);
        EXPECT_THROW_PREFIX((void)fernet_decrypt(key, bad), "fernet: invalid token");
    }
    // the version byte
    auto raw = fernet_parse(t);
    EXPECT_EQ(to_hex(raw.iv), "000102030405060708090a0b0c0d0e0f");
    std::string v81 = t;
    v81[1] = 'g'; // 0x80 -> 0x82 in the first byte ("gA" -> "gg")
    EXPECT_THROW_PREFIX((void)fernet_decrypt(key, v81), "fernet: invalid token");
    EXPECT_EQ(fernet_parse(v81).version, 0x82);
    // a wrong key
    auto key2 = key;
    key2[0] ^= 1;
    EXPECT_THROW_PREFIX((void)fernet_decrypt(key2, t), "fernet: invalid token");
    key2 = key;
    key2[31] ^= 1; // the encryption key: the HMAC is fine, the padding fails (or the text differs)
    try {
        auto r = fernet_decrypt(key2, t);
        EXPECT_NE(std::string(r.plaintext.begin(), r.plaintext.end()), "hello");
    } catch (std::runtime_error const& e) {
        EXPECT_STREQ(e.what(), "fernet: invalid token");
    }
    // parameters
    EXPECT_THROW_PREFIX((void)fernet_key_decode("cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4"), "fernet: the key must be 32 bytes in url-safe base64");
    EXPECT_THROW_PREFIX((void)fernet_decrypt(std::span{ key }.first(16), t), "fernet: the key must be 32 bytes");
    EXPECT_THROW_PREFIX((void)fernet_encrypt(key, "x"sv, from_hex("0001"), 0), "fernet: the IV must be 16 bytes");
    EXPECT_THROW_PREFIX((void)fernet_parse("gAAAAA"), "fernet: invalid token");

    // a random IV
    unsigned char next = 0;
    pubkey_random rng = [&](unsigned char* p, size_t n) { for (size_t i = 0; i < n; ++i) p[i] = next++; };
    EXPECT_EQ(fernet_encrypt(key, "hello"sv, 499162800, rng), spec_token);
    const auto rt = fernet_encrypt(key, "round trip"sv, 42, {});
    const auto r = fernet_decrypt(key, rt, 42, 0);
    EXPECT_EQ(std::string(r.plaintext.begin(), r.plaintext.end()), "round trip");
}

}

#endif
