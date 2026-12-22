
#include "test_common.hpp"

#include <unicode/putil.h>
#include <unicode/uclean.h>

#include <iostream>

using namespace dataforge;

// ---------------------------------------------------------------------------
// SHA-1 / SHA-2: compiled for any profile that has SHA acceleration, and for
// the full suite (AUTO / SCALAR). These tests exercise the active backend —
// SHA-NI, AVX-512, ARM SHA2, NEON, or scalar — and verify its correctness.
// ---------------------------------------------------------------------------
#if DATAFORGE_TEST_FULL_SUITE || DATAFORGE_TEST_HAS_SHA_ACCEL
TEST(DataforgeTest, sha1) { sha1_test(); }
TEST(DataforgeTest, sha2) { sha2_test(); }
#endif

// CRC-32: by carry-less multiplication, the CRC32 instructions or slicing-by-8, as the profile says
TEST(DataforgeTest, crc32_backends) { crc32_backends_test(); }

// ---------------------------------------------------------------------------
// Everything below has only scalar implementations today.
// Compiled only for the full suite (AUTO and SCALAR profiles) to avoid
// redundant runs in forced ISA profiles that don't affect these algorithms.
// ---------------------------------------------------------------------------
#if DATAFORGE_TEST_FULL_SUITE

TEST(DataforgeTest, generic_base) { generic_base_test(); }
TEST(DataforgeTest, base16) { base16_test(); }
TEST(DataforgeTest, base32) { base32_test(); }
TEST(DataforgeTest, base58) { base58_test(); }
TEST(DataforgeTest, base64) { base64_test(); }
TEST(DataforgeTest, ascii85) { ascii85_test(); }
TEST(DataforgeTest, z85) { z85_test(); }
TEST(DataforgeTest, base_xx_pull) { base_xx_pull_test(); }
TEST(DataforgeTest, endian_encoding) { endian_encoding_test(); }

TEST(DataforgeTest, utf) { utf_test(); }
TEST(DataforgeTest, utf_ill_formed) { utf_ill_formed_test(); }
TEST(DataforgeTest, graheme_break) { grapheme_break_test(); }
TEST(DataforgeTest, icu) { icu_test(); }

TEST(DataforgeTest, bsd_checksum) { bsd_checksum_test(); }
TEST(DataforgeTest, adler32) { adler32_test(); }
TEST(DataforgeTest, crc) { crc_test(); }

TEST(DataforgeTest, md2) { md2_test(); }
TEST(DataforgeTest, md4) { md4_test(); }
TEST(DataforgeTest, md5) { md5_test(); }
TEST(DataforgeTest, md6) { md6_test(); }
TEST(DataforgeTest, ripemd) { ripemd_test(); }
TEST(DataforgeTest, tiger) { tiger_test(); }
TEST(DataforgeTest, sha3) { sha3_test(); }
TEST(DataforgeTest, belt_hash) { belt_hash_test(); }
TEST(DataforgeTest, gost) { gost_test(); }
TEST(DataforgeTest, streebog) { streebog_test(); }
TEST(DataforgeTest, whirlpool) { whirlpool_test(); }
TEST(DataforgeTest, hmac) { hmac_test(); }
TEST(DataforgeTest, pbkdf2) { pbkdf2_test(); }
TEST(DataforgeTest, hkdf) { hkdf_test(); }
TEST(DataforgeTest, siphash) { siphash_test(); }
TEST(DataforgeTest, kmac) { kmac_test(); }
TEST(DataforgeTest, scrypt) { scrypt_test(); }
TEST(DataforgeTest, argon2) { argon2_test(); }
TEST(DataforgeTest, ccm) { ccm_test(); }
TEST(DataforgeTest, key_wrap) { key_wrap_test(); }
TEST(DataforgeTest, cmac) { cmac_test(); }
TEST(DataforgeTest, gmac) { gmac_test(); }
TEST(DataforgeTest, xsalsa20_poly1305) { xsalsa20_poly1305_test(); }
TEST(DataforgeTest, ascon) { ascon_test(); }
TEST(DataforgeTest, aegis) { aegis_test(); }
TEST(DataforgeTest, aegis_x) { aegis_x_test(); }
TEST(DataforgeTest, lea) { lea_test(); }
TEST(DataforgeTest, hight) { hight_test(); }
TEST(DataforgeTest, kalyna) { kalyna_test(); }
TEST(DataforgeTest, kalyna_dstu) { kalyna_dstu_test(); }
TEST(DataforgeTest, ctr_acpkm) { ctr_acpkm_test(); }
TEST(DataforgeTest, pbe) { pbe_test(); }
TEST(DataforgeTest, simon) { simon_test(); }
TEST(DataforgeTest, speck) { speck_test(); }
TEST(DataforgeTest, blake3) { blake3_test(); }
TEST(DataforgeTest, blake2sp) { blake2sp_test(); }
TEST(DataforgeTest, kupyna) { kupyna_test(); }
TEST(DataforgeTest, skein) { skein_test(); }
TEST(DataforgeTest, legacy_ciphers) { legacy_ciphers_test(); }
TEST(DataforgeTest, estream) { estream_test(); }
TEST(DataforgeTest, sm3) { sm3_test(); }
TEST(DataforgeTest, zuc) { zuc_test(); }
TEST(DataforgeTest, sm2) { sm2_test(); }
TEST(DataforgeTest, sm9) { sm9_test(); }
TEST(DataforgeTest, sm9_formats) { sm9_formats_test(); }
TEST(DataforgeTest, curve25519) { curve25519_test(); }
TEST(DataforgeTest, curve448) { curve448_test(); }
TEST(DataforgeTest, ecdsa) { ecdsa_test(); }
TEST(DataforgeTest, gost3410) { gost3410_test(); }
TEST(DataforgeTest, keys) { keys_test(); }
TEST(DataforgeTest, rsa) { rsa_test(); }
TEST(DataforgeTest, dsa) { dsa_test(); }
TEST(DataforgeTest, dh) { dh_test(); }
TEST(DataforgeTest, ml_kem) { ml_kem_test(); }
TEST(DataforgeTest, ml_dsa) { ml_dsa_test(); }
TEST(DataforgeTest, slh_dsa) { slh_dsa_test(); }
TEST(DataforgeTest, hybrid_kem) { hybrid_kem_test(); }
TEST(DataforgeTest, composite_sig) { composite_sig_test(); }
TEST(DataforgeTest, composite_kem) { composite_kem_test(); }
TEST(DataforgeTest, progress) { progress_test(); }
TEST(DataforgeTest, any_key) { any_key_test(); }
TEST(DataforgeTest, crypto_box) { crypto_box_test(); }
TEST(DataforgeTest, gost_kdf) { gost_kdf_test(); }
TEST(DataforgeTest, cts) { cts_test(); }
TEST(DataforgeTest, cfb_segment) { cfb_segment_test(); }
TEST(DataforgeTest, padding) { padding_test(); }
TEST(DataforgeTest, stream_zero_padding) { stream_zero_padding_test(); }
TEST(DataforgeTest, ocb) { ocb_test(); }
TEST(DataforgeTest, eax) { eax_test(); }
TEST(DataforgeTest, siv) { siv_test(); }
TEST(DataforgeTest, gcm_siv) { gcm_siv_test(); }
TEST(DataforgeTest, param_lifetime) { param_lifetime_test(); }
TEST(DataforgeTest, blake) { blake_test(); }

TEST(DataforgeTest, rc2) { rc2_test(); }
TEST(DataforgeTest, rc4) { rc4_test(); }
TEST(DataforgeTest, rc5) { rc5_test(); }
TEST(DataforgeTest, rc6) { rc6_test(); }
TEST(DataforgeTest, des) { des_test(); }
TEST(DataforgeTest, aes) { aes_test(); }
TEST(DataforgeTest, blowfish) { blowfish_test(); }
TEST(DataforgeTest, belt) { belt_test(); }
TEST(DataforgeTest, magma) { magma_test(); }
TEST(DataforgeTest, gcm) { gcm_test(); }
TEST(DataforgeTest, mgm) { mgm_test(); }
TEST(DataforgeTest, belt_aead) { belt_aead_test(); }
TEST(DataforgeTest, belt_ext) { belt_ext_test(); }
TEST(DataforgeTest, belt_fmt) { belt_fmt_test(); }
TEST(DataforgeTest, cipher_mode_objects) { cipher_mode_objects_test(); }
TEST(DataforgeTest, kuznyechik) { kuznyechik_test(); }
TEST(DataforgeTest, chacha20) { chacha20_test(); }
TEST(DataforgeTest, poly1305) { poly1305_test(); }
TEST(DataforgeTest, chacha20_poly1305) { chacha20_poly1305_test(); }
TEST(DataforgeTest, salsa20) { salsa20_test(); }
TEST(DataforgeTest, sm4) { sm4_test(); }
TEST(DataforgeTest, camellia) { camellia_test(); }
TEST(DataforgeTest, aria) { aria_test(); }
TEST(DataforgeTest, seed) { seed_test(); }
TEST(DataforgeTest, twofish) { twofish_test(); }
TEST(DataforgeTest, serpent) { serpent_test(); }
TEST(DataforgeTest, cast5) { cast5_test(); }
TEST(DataforgeTest, idea) { idea_test(); }
TEST(DataforgeTest, xts) { xts_test(); }

TEST(DataforgeTest, group) { group_test(); }
TEST(DataforgeTest, deflate) { deflate_test(); }
TEST(DataforgeTest, bzip2) { bzip2_test(); }
TEST(DataforgeTest, lzma) { lzma_test(); }
TEST(DataforgeTest, lz4) { lz4_test(); }
TEST(DataforgeTest, zstd) { zstd_test(); }
TEST(DataforgeTest, output_patch) { output_patch_test(); }
TEST(DataforgeTest, arj) { arj_test(); }
TEST(DataforgeTest, arj_write) { arj_write_test(); }
TEST(DataforgeTest, rar) { rar_test(); }
TEST(DataforgeTest, rar_encryption) { rar_encryption_test(); }
TEST(DataforgeTest, rar4) { rar4_test(); }
TEST(DataforgeTest, rar4_encryption) { rar4_encryption_test(); }

#endif // DATAFORGE_TEST_FULL_SUITE

// command line: --gtest_filter=DataforgeTest.blake
int main(int argc, char** argv)
{
    // the path to e.g. icudt72l.dat
    //u_setDataDirectory("icu/bin64/data");

    UErrorCode errCode = U_ZERO_ERROR;
    u_init(&errCode);
    if (U_FAILURE(errCode)) {
        std::cerr << "can't initialize ICU library, err: " << (int)errCode;
        return 1;
    }

    ::testing::InitGoogleTest(&argc, argv);
    u_cleanup();

    return RUN_ALL_TESTS();
}
