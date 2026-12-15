/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// DSA and DH: RFC 6979, RFC 7919 and OpenSSL 3.5 (needs C++23 and numetron: skipped without them)
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#if DATAFORGE_TEST_FULL_SUITE

#if __has_include(<numetron/modular.hpp>) && (defined(_MSVC_LANG) ? _MSVC_LANG : __cplusplus) > 202002L

#include "dataforge/hashes/sha1.hpp"
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/pubkey/dh.hpp"
#include "dataforge/pubkey/dsa.hpp"
#include "dataforge/pubkey/keys.hpp"
#include "dataforge/pubkey/any_key.hpp"
#include "dataforge/pubkey/rsa.hpp"

#include <random>
#include <tuple>

namespace dataforge {

namespace {

// RFC 6979 A.2.1 and A.2.2 (DSA, 1024 and 2048 bits)
struct rfc6979_dsa1024_t {
    static constexpr std::string_view p = "86f5ca03dcfeb225063ff830a0c769b9dd9d6153ad91d7ce27f787c43278b447e6533b86b18bed6e8a48b784a14c252c5be0dbf60b86d6385bd2f12fb763ed8873abfd3f5ba2e0a8c0a59082eac056935e529daf7c610467899c77adedfc846c881870b7b19b2b58f9be0521a17002e3bdd6b86685ee90b3d9a1b02b782b1779";
    static constexpr std::string_view q = "996f967f6c8e388d9e28d01e205fba957a5698b1";
    static constexpr std::string_view g = "07b0f92546150b62514bb771e2a0c0ce387f03bda6c56b505209ff25fd3c133d89bbcd97e904e09114d9a7defdeadfc9078ea544d2e401aeecc40bb9fbbf78fd87995a10a1c27cb7789b594ba7efb5c4326a9fe59a070e136db77175464adca417be5dce2f40d10a46a3a3943f26ab7fd9c0398ff8c76ee0a56826a8a88f1dbd";
    static constexpr std::string_view x = "411602cb19a6ccc34494d79d98ef1e7ed5af25f7";
    static constexpr std::string_view y = "5df5e01ded31d0297e274e1691c192fe5868fef9e19a84776454b100cf16f65392195a38b90523e2542ee61871c0440cb87c322fc4b4d2ec5e1e7ec766e1be8d4ce935437dc11c3c8fd426338933ebfe739cb3465f4d3668c5e473508253b1e682f65cbdc4fae93c2ea212390e54905a86e2223170b44eaa7da5dd9ffcfb7f3b";
    struct sig { std::string_view hash, msg, k, r, s; };
    static constexpr sig sigs[] = {
        { "SHA-1", "sample", "7bdb6b0ff756e1bb5d53583ef979082f9ad5bd5b", "2e1a0c2562b2912caaf89186fb0f42001585da55", "29efb6b0aff2d7a68eb70ca313022253b9a88df5" },
        { "SHA-224", "sample", "562097c06782d60c3037ba7be104774344687649", "4bc3b686aea70145856814a6f1bb53346f02101e", "410697b92295d994d21edd2f4ada85566f6f94c1" },
        { "SHA-256", "sample", "519ba0546d0c39202a7d34d7dfa5e760b318bcfb", "81f2f5850be5bc123c43f71a3033e9384611c545", "4cdd914b65eb6c66a8aaad27299bee6b035f5e89" },
        { "SHA-384", "sample", "95897cd7bbb944aa932dbc579c1c09eb6fcfc595", "07f2108557ee0e3921bc1774f1ca9b410b4ce65a", "54df70456c86fac10fab47c1949ab83f2c6f7595" },
        { "SHA-512", "sample", "09ece7ca27d0f5a4dd4e556c9df1d21d28104f8b", "16c3491f9b8c3fbbdd5e7a7b667057f0d8ee8e1b", "02c36a127a7b89edbb72e4ffbc71dabc7d4fc69c" },
        { "SHA-1", "test", "5c842df4f9e344ee09f056838b42c7a17f4a6433", "42ab2052fd43e123f0607f115052a67dcd9c5c77", "183916b0230d45b9931491d4c6b0bd2fb4aaf088" },
        { "SHA-224", "test", "4598b8efc1a53bc8aecd58d1abbb0c0c71e67297", "6868e9964e36c1689f6037f91f28d5f2c30610f2", "49cec3acdc83018c5bd2674ecaad35b8cd22940f" },
        { "SHA-256", "test", "5a67592e8128e03a417b0484410fb72c0b630e1a", "22518c127299b0f6fdc9872b282b9e70d0790812", "6837ec18f150d55de95b5e29be7af5d01e4fe160" },
        { "SHA-384", "test", "220156b761f6ca5e6c9f1b9cf9c24be25f98cd89", "854cf929b58d73c3cbfdc421e8d5430cd6db5e66", "91d0e0f53e22f898d158380676a871a157cda622" },
        { "SHA-512", "test", "65d2c2eeb175e370f28c75bfcdc028d22c7dbe9c", "8ea47e475ba8ac6f2d821da3bd212d11a3deb9a0", "7c670c7ad72b6c050c109e1790008097125433e8" },
    };
};
struct rfc6979_dsa2048_t {
    static constexpr std::string_view p = "9db6fb5951b66bb6fe1e140f1d2ce5502374161fd6538df1648218642f0b5c48c8f7a41aadfa187324b87674fa1822b00f1ecf8136943d7c55757264e5a1a44ffe012e9936e00c1d3e9310b01c7d179805d3058b2a9f4bb6f9716bfe6117c6b5b3cc4d9be341104ad4a80ad6c94e005f4b993e14f091eb51743bf33050c38de235567e1b34c3d6a5c0ceaa1a0f368213c3d19843d0b4b09dcb9fc72d39c8de41f1bf14d4bb4563ca28371621cad3324b6a2d392145bebfac748805236f5ca2fe92b871cd8f9c36d3292b5509ca8caa77a2adfc7bfd77dda6f71125a7456fea153e433256a2261c6a06ed3693797e7995fad5aabbcfbe3eda2741e375404ae25b";
    static constexpr std::string_view q = "f2c3119374ce76c9356990b465374a17f23f9ed35089bd969f61c6dde9998c1f";
    static constexpr std::string_view g = "5c7ff6b06f8f143fe8288433493e4769c4d988ace5be25a0e24809670716c613d7b0cee6932f8faa7c44d2cb24523da53fbe4f6ec3595892d1aa58c4328a06c46a15662e7eaa703a1decf8bbb2d05dbe2eb956c142a338661d10461c0d135472085057f3494309ffa73c611f78b32adbb5740c361c9f35be90997db2014e2ef5aa61782f52abeb8bd6432c4dd097bc5423b285dafb60dc364e8161f4a2a35aca3a10b1c4d203cc76a470a33afdcbdd92959859abd8b56e1725252d78eac66e71ba9ae3f1dd2487199874393cd4d832186800654760e1e34c09e4d155179f9ec0dc4473f996bdce6eed1cabed8b6f116f7ad9cf505df0f998e34ab27514b0ffe7";
    static constexpr std::string_view x = "69c7548c21d0dfea6b9a51c9ead4e27c33d3b3f180316e5bcab92c933f0e4dbc";
    static constexpr std::string_view y = "667098c654426c78d7f8201eac6c203ef030d43605032c2f1fa937e5237dbd949f34a0a2564fe126dc8b715c5141802ce0979c8246463c40e6b6bdaa2513fa611728716c2e4fd53bc95b89e69949d96512e873b9c8f8dfd499cc312882561adecb31f658e934c0c197f2c4d96b05cbad67381e7b768891e4da3843d24d94cdfb5126e9b8bf21e8358ee0e0a30ef13fd6a664c0dce3731f7fb49a4845a4fd8254687972a2d382599c9bac4e0ed7998193078913032558134976410b89d2c171d123ac35fd977219597aa7d15c1a9a428e59194f75c721ebcbcfae44696a499afa74e04299f132026601638cb87ab79190d4a0986315da8eec6561c938996beadf";
    struct sig { std::string_view hash, msg, k, r, s; };
    static constexpr sig sigs[] = {
        { "SHA-1", "sample", "888fa6f7738a41bdc9846466abdb8174c0338250ae50ce955ca16230f9cbd53e", "3a1b2dbd7489d6ed7e608fd036c83af396e290dbd602408e8677daabd6e7445a", "d26fcba19fa3e3058ffc02ca1596cdbb6e0d20cb37b06054f7e36ded0cdbbccf" },
        { "SHA-224", "sample", "bc372967702082e1aa4fce892209f71ae4ad25a6dfd869334e6f153bd0c4d806", "dc9f4deada8d8ff588e98fed0ab690ffce858dc8c79376450eb6b76c24537e2c", "a65a9c3bc7babe286b195d5da68616da8d47fa0097f36dd19f517327dc848cec" },
        { "SHA-256", "sample", "8926a27c40484216f052f4427cfd5647338b7b3939bc6573af4333569d597c52", "eace8bdbbe353c432a795d9ec556c6d021f7a03f42c36e9bc87e4ac7932cc809", "7081e175455f9247b812b74583e9e94f9ea79bd640dc962533b0680793a38d53" },
        { "SHA-384", "sample", "c345d5ab3da0a5bcb7ec8f8fb7a7e96069e03b206371ef7d83e39068ec564920", "b2da945e91858834fd9bf616ebac151edbc4b45d27d0dd4a7f6a22739f45c00b", "19048b63d9fd6bca1d9bae3664e1bcb97f7276c306130969f63f38fa8319021b" },
        { "SHA-512", "sample", "5a12994431785485b3f5f067221517791b85a597b7a9436995c89ed0374668fc", "2016ed092dc5fb669b8efb3d1f31a91eecb199879be0cf78f02ba062cb4c942e", "d0c76f84b5f091e141572a639a4fb8c230807eea7d55c8a154a224400aff2351" },
        { "SHA-1", "test", "6eea486f9d41a037b2c640bc5645694ff8ff4b98d066a25f76be641ccb24ba4f", "c18270a93cfc6063f57a4dfa86024f700d980e4cf4e2cb65a504397273d98ea0", "414f22e5f31a8b6d33295c7539c1c1ba3a6160d7d68d50ac0d3a5beac2884faa" },
        { "SHA-224", "test", "06bd4c05ed74719106223be33f2d95da6b3b541dad7bfbd7ac508213b6da6670", "272aba31572f6cc55e30bf616b7a265312018dd325be031be0cc82aa17870ea3", "e9cc286a52cce201586722d36d1e917eb96a4ebdb47932f9576ac645b3a60806" },
        { "SHA-256", "test", "1d6ce6dda1c5d37307839cd03ab0a5cbb18e60d800937d67dfb4479aac8dead7", "8190012a1969f9957d56fccaad223186f423398d58ef5b3cefd5a4146a4476f0", "7452a53f7075d417b4b013b278d1bb8bbd21863f5e7b1cee679cf2188e1ab19e" },
        { "SHA-384", "test", "206e61f73dbe1b2dc8be736b22b079e9dacd974db00eebbc5b64cad39cf9f91c", "239e66ddbe8f8c230a3d071d601b6ffbdfb5901f94d444c6af56f732beb954be", "6bd737513d5e72fe85d1c750e0f73921fe299b945aad1c802f15c26a43d34961" },
        { "SHA-512", "test", "aff1651e4cd6036d57aa8b2a05ccf1a9d5a40166340ecbbdc55be10b568aa0aa", "89ec4bb1400eccff8e7d9aa515cd1de7803f2daff09693ee7fd1353e90a68307", "c9f0bdabcc0d880bb137a994cc7f3980ce91cc10faf529fc46565b15cea854e1" },
    };
};

// generated by gen_ffc.py with OpenSSL 3.5; the message: "The quick brown fox jumps over the lazy dog"
struct dsa1024_160_t {
    static constexpr size_t L = 1024, N = 160;
    static constexpr std::string_view params =
        "-----BEGIN DSA PARAMETERS-----\n"
        "MIIBHwKBgQDhyJ/WqwpQ56sFj32EGDc2Qa3DCj+3tFgr4hZ5SUyJAiQ72fzC3WY8\n"
        "DLmHnJnx+ZJrBwFeflipCRXP1B1x1Y0x120QcShaNIO50alG7l2KpGvtLyoYDDnQ\n"
        "ef4Ou1zcsDGTxuIPO89brvp0vjyPNhFxK7jdaXZ7X845HtKlwZTY2wIVAL9HQPk3\n"
        "1bt7I+X0V8HHdXI2ovZjAoGBAMfw+gfhBcielJLgICVRe+rtMIDo3q2Q4olG1vYQ\n"
        "7q/JpJdHMXZCMq006IHXJmcPsii44x+7NSjFW+cHPxj0WgN4pwT2HEUnY48FpnpR\n"
        "azuXch/sGzkzyOxGLbLz3xXsjv1RAw1l8t6WepAOleM7n8gK3Vx7bKEnfHVqE6Lf\n"
        "Nkq9\n"
        "-----END DSA PARAMETERS-----\n";
    static constexpr std::string_view pkcs8 =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIBTAIBADCCASwGByqGSM44BAEwggEfAoGBAOHIn9arClDnqwWPfYQYNzZBrcMK\n"
        "P7e0WCviFnlJTIkCJDvZ/MLdZjwMuYecmfH5kmsHAV5+WKkJFc/UHXHVjTHXbRBx\n"
        "KFo0g7nRqUbuXYqka+0vKhgMOdB5/g67XNywMZPG4g87z1uu+nS+PI82EXEruN1p\n"
        "dntfzjke0qXBlNjbAhUAv0dA+TfVu3sj5fRXwcd1cjai9mMCgYEAx/D6B+EFyJ6U\n"
        "kuAgJVF76u0wgOjerZDiiUbW9hDur8mkl0cxdkIyrTTogdcmZw+yKLjjH7s1KMVb\n"
        "5wc/GPRaA3inBPYcRSdjjwWmelFrO5dyH+wbOTPI7EYtsvPfFeyO/VEDDWXy3pZ6\n"
        "kA6V4zufyArdXHtsoSd8dWoTot82Sr0EFwIVAK1uzjS9db2neqSfOQrZpyicvqTa\n"
        "-----END PRIVATE KEY-----\n";
    static constexpr std::string_view traditional =
        "-----BEGIN DSA PRIVATE KEY-----\n"
        "MIIBvQIBAAKBgQDhyJ/WqwpQ56sFj32EGDc2Qa3DCj+3tFgr4hZ5SUyJAiQ72fzC\n"
        "3WY8DLmHnJnx+ZJrBwFeflipCRXP1B1x1Y0x120QcShaNIO50alG7l2KpGvtLyoY\n"
        "DDnQef4Ou1zcsDGTxuIPO89brvp0vjyPNhFxK7jdaXZ7X845HtKlwZTY2wIVAL9H\n"
        "QPk31bt7I+X0V8HHdXI2ovZjAoGBAMfw+gfhBcielJLgICVRe+rtMIDo3q2Q4olG\n"
        "1vYQ7q/JpJdHMXZCMq006IHXJmcPsii44x+7NSjFW+cHPxj0WgN4pwT2HEUnY48F\n"
        "pnpRazuXch/sGzkzyOxGLbLz3xXsjv1RAw1l8t6WepAOleM7n8gK3Vx7bKEnfHVq\n"
        "E6LfNkq9AoGBAMiYp9oEvaBauCCiTGsPA4n1GeidruYJKUuy2gBQ94WX2mBMuOlX\n"
        "zoKPreoJWE5wg4t0oevmzQvR8Ym5PoIxQu1iq4HivO1TEZbdmJ0FAPfYDKk4cfpT\n"
        "SFQn0Hu/PwUaEW7+fuKTr+0ekY4UW7Wm74S4S4Jb+CaotuKXFIANNhx0AhUArW7O\n"
        "NL11vad6pJ85CtmnKJy+pNo=\n"
        "-----END DSA PRIVATE KEY-----\n";
    static constexpr std::string_view spki =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIIBuDCCASwGByqGSM44BAEwggEfAoGBAOHIn9arClDnqwWPfYQYNzZBrcMKP7e0\n"
        "WCviFnlJTIkCJDvZ/MLdZjwMuYecmfH5kmsHAV5+WKkJFc/UHXHVjTHXbRBxKFo0\n"
        "g7nRqUbuXYqka+0vKhgMOdB5/g67XNywMZPG4g87z1uu+nS+PI82EXEruN1pdntf\n"
        "zjke0qXBlNjbAhUAv0dA+TfVu3sj5fRXwcd1cjai9mMCgYEAx/D6B+EFyJ6UkuAg\n"
        "JVF76u0wgOjerZDiiUbW9hDur8mkl0cxdkIyrTTogdcmZw+yKLjjH7s1KMVb5wc/\n"
        "GPRaA3inBPYcRSdjjwWmelFrO5dyH+wbOTPI7EYtsvPfFeyO/VEDDWXy3pZ6kA6V\n"
        "4zufyArdXHtsoSd8dWoTot82Sr0DgYUAAoGBAMiYp9oEvaBauCCiTGsPA4n1Geid\n"
        "ruYJKUuy2gBQ94WX2mBMuOlXzoKPreoJWE5wg4t0oevmzQvR8Ym5PoIxQu1iq4Hi\n"
        "vO1TEZbdmJ0FAPfYDKk4cfpTSFQn0Hu/PwUaEW7+fuKTr+0ekY4UW7Wm74S4S4Jb\n"
        "+CaotuKXFIANNhx0\n"
        "-----END PUBLIC KEY-----\n";
    static constexpr std::string_view sig_sha1 = "302c021463e4ca6c86af56174dc4b564fc5cd641f358d09c021409ae597ae1601089bbb31349ff6385f6fe1c63af";
    static constexpr std::string_view sig_sha256 = "302d021449c1ddf0fadd019ff5e31900c201930dc6871164021500b6f2dbe763672352cd38ace1a814438030bf6b41";
    static constexpr std::string_view sig_sha512 = "302c02141b8f3bad3ec41dd07f5f23fcb91079abe3a2a8a402140b3685c762461054c890847b671f1acdf46d4307";
};

struct dsa2048_224_t {
    static constexpr size_t L = 2048, N = 224;
    static constexpr std::string_view params =
        "-----BEGIN DSA PARAMETERS-----\n"
        "MIICKAKCAQEAlVsWna3En5fWank6s2VaIiX/tWPZmg8vuG5/A6/oguifYH8ZDOb8\n"
        "Umaw7z+gIT8OP3h2lN0Jrqi8R5ixUjqoZaKWPjggpQGUtz1ca7t9RkC40MDccZoQ\n"
        "GhyzLbTQtPhWmcYdSbOf6YKww7LdFAq0oM4F+StyStEtBjHzI1iMk01X4ZhKRsze\n"
        "3YEggWMxykPTK8KTyf2mYfS+bput/CEa4ogMPxvGuc61MgeETWJAI5PfZWMJpYoq\n"
        "AkMJSEjxv45V2RjF7QALpXDUdBZ3CpYoGtYHfFHs6t95RJ6pNmbiD60+2yISRuNE\n"
        "AeB9opW8coIZiHocvLHs7mLNXqMWjuxivwIdANJFt0U444RxVGVV4uwD+gQrVNaS\n"
        "fnt1yfFCtkECggEAEKlAtz4biidAjiIrdMxe/E37e7VHxyY248JapQEJSaKfzcpf\n"
        "VZ/kcI/MAgLtyFKUGu1lhP27D6sqYg59CEbOq+/ed/zrf2dlRGLx71Fjg4cUNWeR\n"
        "YDkOS5iLwvraVzGTdYe36AdjcZW8F8UNQ2Va5iKtLqTWqG+hJ7Uw6pa9ELT/mf/M\n"
        "n+w8QJd7xFvFqPgxcwAyWoqhgDcr2ni9gamZ1exIi/SA1k+2WXtxqr8YsFPQlMXB\n"
        "VkHrXVv9f5LX8uj4JQZmKeViSiz3eh+Q8A3PW+5hJXdvQq4QKn9x2lJnOahojsjp\n"
        "iWf0JOvRVVC1t13XowR1CJAfZLP+nRS/Ka51MA==\n"
        "-----END DSA PARAMETERS-----\n";
    static constexpr std::string_view pkcs8 =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIICXQIBADCCAjUGByqGSM44BAEwggIoAoIBAQCVWxadrcSfl9ZqeTqzZVoiJf+1\n"
        "Y9maDy+4bn8Dr+iC6J9gfxkM5vxSZrDvP6AhPw4/eHaU3QmuqLxHmLFSOqhlopY+\n"
        "OCClAZS3PVxru31GQLjQwNxxmhAaHLMttNC0+FaZxh1Js5/pgrDDst0UCrSgzgX5\n"
        "K3JK0S0GMfMjWIyTTVfhmEpGzN7dgSCBYzHKQ9MrwpPJ/aZh9L5um638IRriiAw/\n"
        "G8a5zrUyB4RNYkAjk99lYwmliioCQwlISPG/jlXZGMXtAAulcNR0FncKliga1gd8\n"
        "Uezq33lEnqk2ZuIPrT7bIhJG40QB4H2ilbxyghmIehy8sezuYs1eoxaO7GK/Ah0A\n"
        "0kW3RTjjhHFUZVXi7AP6BCtU1pJ+e3XJ8UK2QQKCAQAQqUC3PhuKJ0COIit0zF78\n"
        "Tft7tUfHJjbjwlqlAQlJop/Nyl9Vn+Rwj8wCAu3IUpQa7WWE/bsPqypiDn0IRs6r\n"
        "7953/Ot/Z2VEYvHvUWODhxQ1Z5FgOQ5LmIvC+tpXMZN1h7foB2NxlbwXxQ1DZVrm\n"
        "Iq0upNaob6EntTDqlr0QtP+Z/8yf7DxAl3vEW8Wo+DFzADJaiqGANyvaeL2BqZnV\n"
        "7EiL9IDWT7ZZe3GqvxiwU9CUxcFWQetdW/1/ktfy6PglBmYp5WJKLPd6H5DwDc9b\n"
        "7mEld29CrhAqf3HaUmc5qGiOyOmJZ/Qk69FVULW3XdejBHUIkB9ks/6dFL8prnUw\n"
        "BB8CHQC12//DadNez/12AM7QnQ733fjE4Nq7TzpMxF2P\n"
        "-----END PRIVATE KEY-----\n";
    static constexpr std::string_view traditional =
        "-----BEGIN DSA PRIVATE KEY-----\n"
        "MIIDTgIBAAKCAQEAlVsWna3En5fWank6s2VaIiX/tWPZmg8vuG5/A6/oguifYH8Z\n"
        "DOb8Umaw7z+gIT8OP3h2lN0Jrqi8R5ixUjqoZaKWPjggpQGUtz1ca7t9RkC40MDc\n"
        "cZoQGhyzLbTQtPhWmcYdSbOf6YKww7LdFAq0oM4F+StyStEtBjHzI1iMk01X4ZhK\n"
        "Rsze3YEggWMxykPTK8KTyf2mYfS+bput/CEa4ogMPxvGuc61MgeETWJAI5PfZWMJ\n"
        "pYoqAkMJSEjxv45V2RjF7QALpXDUdBZ3CpYoGtYHfFHs6t95RJ6pNmbiD60+2yIS\n"
        "RuNEAeB9opW8coIZiHocvLHs7mLNXqMWjuxivwIdANJFt0U444RxVGVV4uwD+gQr\n"
        "VNaSfnt1yfFCtkECggEAEKlAtz4biidAjiIrdMxe/E37e7VHxyY248JapQEJSaKf\n"
        "zcpfVZ/kcI/MAgLtyFKUGu1lhP27D6sqYg59CEbOq+/ed/zrf2dlRGLx71Fjg4cU\n"
        "NWeRYDkOS5iLwvraVzGTdYe36AdjcZW8F8UNQ2Va5iKtLqTWqG+hJ7Uw6pa9ELT/\n"
        "mf/Mn+w8QJd7xFvFqPgxcwAyWoqhgDcr2ni9gamZ1exIi/SA1k+2WXtxqr8YsFPQ\n"
        "lMXBVkHrXVv9f5LX8uj4JQZmKeViSiz3eh+Q8A3PW+5hJXdvQq4QKn9x2lJnOaho\n"
        "jsjpiWf0JOvRVVC1t13XowR1CJAfZLP+nRS/Ka51MAKCAQBb7+0SjR8Rl2eG6d/D\n"
        "D9kftX5XweLNQZsLFPqOong9wK2YDfayNuyi7X+6+0mVx2XyzOlNhuSr0FLooPjf\n"
        "8DbjhEsMlh5AHfIxpm55DWzU7uKjCHKuH+ZaRjJD6rj/UqKAPP9CaMrbQsdRZ/KN\n"
        "NHLSj+6IW7PjRjt6oMf8QqrNY/QcCvz0nZEtpyKosv871de/SjcppKG8nVFHhfOD\n"
        "TfXaV/noixyaYgXWU4UhgKTESocUC3foJ+HP6CCLBuDIVr4mAzVVxZZgIaqSD6C9\n"
        "zkHJM3cCcutuS7kNbcKjQbwQ5bQ9cn9QKdbUuwQjIbK3h58bQjvggtjE3+9IAhsn\n"
        "U9+jAh0Atdv/w2nTXs/9dgDO0J0O9934xODau086TMRdjw==\n"
        "-----END DSA PRIVATE KEY-----\n";
    static constexpr std::string_view spki =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIIDQjCCAjUGByqGSM44BAEwggIoAoIBAQCVWxadrcSfl9ZqeTqzZVoiJf+1Y9ma\n"
        "Dy+4bn8Dr+iC6J9gfxkM5vxSZrDvP6AhPw4/eHaU3QmuqLxHmLFSOqhlopY+OCCl\n"
        "AZS3PVxru31GQLjQwNxxmhAaHLMttNC0+FaZxh1Js5/pgrDDst0UCrSgzgX5K3JK\n"
        "0S0GMfMjWIyTTVfhmEpGzN7dgSCBYzHKQ9MrwpPJ/aZh9L5um638IRriiAw/G8a5\n"
        "zrUyB4RNYkAjk99lYwmliioCQwlISPG/jlXZGMXtAAulcNR0FncKliga1gd8Uezq\n"
        "33lEnqk2ZuIPrT7bIhJG40QB4H2ilbxyghmIehy8sezuYs1eoxaO7GK/Ah0A0kW3\n"
        "RTjjhHFUZVXi7AP6BCtU1pJ+e3XJ8UK2QQKCAQAQqUC3PhuKJ0COIit0zF78Tft7\n"
        "tUfHJjbjwlqlAQlJop/Nyl9Vn+Rwj8wCAu3IUpQa7WWE/bsPqypiDn0IRs6r7953\n"
        "/Ot/Z2VEYvHvUWODhxQ1Z5FgOQ5LmIvC+tpXMZN1h7foB2NxlbwXxQ1DZVrmIq0u\n"
        "pNaob6EntTDqlr0QtP+Z/8yf7DxAl3vEW8Wo+DFzADJaiqGANyvaeL2BqZnV7EiL\n"
        "9IDWT7ZZe3GqvxiwU9CUxcFWQetdW/1/ktfy6PglBmYp5WJKLPd6H5DwDc9b7mEl\n"
        "d29CrhAqf3HaUmc5qGiOyOmJZ/Qk69FVULW3XdejBHUIkB9ks/6dFL8prnUwA4IB\n"
        "BQACggEAW+/tEo0fEZdnhunfww/ZH7V+V8HizUGbCxT6jqJ4PcCtmA32sjbsou1/\n"
        "uvtJlcdl8szpTYbkq9BS6KD43/A244RLDJYeQB3yMaZueQ1s1O7iowhyrh/mWkYy\n"
        "Q+q4/1KigDz/QmjK20LHUWfyjTRy0o/uiFuz40Y7eqDH/EKqzWP0HAr89J2RLaci\n"
        "qLL/O9XXv0o3KaShvJ1RR4Xzg0312lf56IscmmIF1lOFIYCkxEqHFAt36Cfhz+gg\n"
        "iwbgyFa+JgM1VcWWYCGqkg+gvc5ByTN3AnLrbku5DW3Co0G8EOW0PXJ/UCnW1LsE\n"
        "IyGyt4efG0I74ILYxN/vSAIbJ1Pfow==\n"
        "-----END PUBLIC KEY-----\n";
    static constexpr std::string_view sig_sha1 = "303d021d00a49acc3d32f4ec06fb5019e31785877fdf0d84a1378ee40435958225021c2eda7c9793c00621ae9cc50f7f0190c1620c538c3b00887ec28f6d36";
    static constexpr std::string_view sig_sha256 = "303d021d00983eb65801ed4a641ac841ad3d6cd21ce57352b1bc5409b983a7bf43021c0819a4cecebc1020f0ef70f2fa6cd022e8aba4f54b6df2dd25d790fe";
    static constexpr std::string_view sig_sha512 = "303d021d00860a589743b880f39fb2a7329146ead36588fdd5d1fccbd0f2de8a49021c2365c7fc4dceaa16b858b1261389b15281e71b6de52dae86cfd50407";
};

struct dsa2048_256_t {
    static constexpr size_t L = 2048, N = 256;
    static constexpr std::string_view params =
        "-----BEGIN DSA PARAMETERS-----\n"
        "MIICLAKCAQEA3oYeS15A9UOuAgdRz4J3SbPKK8XnSJTbuLsKSaf+AwJAHL1CVEWC\n"
        "DXCYZKQ6rT0990zgz262zq1FKiIrWR+DXt6hjz8syRrtJhHzTVkO+PIyG7h+gMog\n"
        "rMe03GBAvv+d2sSnkJ5Lvn3MeVsOb/qfNdugB9IEdjgV1k1t+InIptCNxgajGVnQ\n"
        "4bfemRxnxXxEiUkxDtJzTVmVCniCN5jCFADhHnUONZFGcSsXe052bEerqt1UDv5c\n"
        "g0W6jwJUcP+D3ZB203B6QM1uQ9Ilc/NQZpKdGtEuv+1Nyw+5GHrrrMeCkc5QsvuK\n"
        "kg9Ce2VmxXIkPUK+3hZCZ0BRhGihPBvBUQIhAM8Y7zxt3DNaq1qt49b4+2+qVCSy\n"
        "ht83YByxfdBrClwDAoIBAAnlnrEy5O9j3fBViMt5ZGbaoz/GSQekg7uncd1gpUWI\n"
        "HicfUvGunBFYMniyRl18lgIX112NU6SEGdQZBsaM6NFNmZ6CuNpSjDRfqM7Yz/t7\n"
        "eReA8yEpdjaXITTxT4MdDNw5Dp1KVWkdQEZrvSkDLbD7V06Cf0r+si8r8frYmZuA\n"
        "QBRh5YRq+R8mWuXNGJCCO3TBRpLMOTonSrjV6li6H2bSM1BxYteCcJg0uVYrZoAf\n"
        "E+ygZs9sAP+rilnG6uvqzW4Oc5vuZzwb2cl3oCw+OUhhoHjvMG/5nDGp6hSzNMwu\n"
        "/mBU6nmOvETElni7/INw3fWYh4IpO2iR27e1cffUjqY=\n"
        "-----END DSA PARAMETERS-----\n";
    static constexpr std::string_view pkcs8 =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIICZQIBADCCAjkGByqGSM44BAEwggIsAoIBAQDehh5LXkD1Q64CB1HPgndJs8or\n"
        "xedIlNu4uwpJp/4DAkAcvUJURYINcJhkpDqtPT33TODPbrbOrUUqIitZH4Ne3qGP\n"
        "PyzJGu0mEfNNWQ748jIbuH6AyiCsx7TcYEC+/53axKeQnku+fcx5Ww5v+p8126AH\n"
        "0gR2OBXWTW34icim0I3GBqMZWdDht96ZHGfFfESJSTEO0nNNWZUKeII3mMIUAOEe\n"
        "dQ41kUZxKxd7TnZsR6uq3VQO/lyDRbqPAlRw/4PdkHbTcHpAzW5D0iVz81Bmkp0a\n"
        "0S6/7U3LD7kYeuusx4KRzlCy+4qSD0J7ZWbFciQ9Qr7eFkJnQFGEaKE8G8FRAiEA\n"
        "zxjvPG3cM1qrWq3j1vj7b6pUJLKG3zdgHLF90GsKXAMCggEACeWesTLk72Pd8FWI\n"
        "y3lkZtqjP8ZJB6SDu6dx3WClRYgeJx9S8a6cEVgyeLJGXXyWAhfXXY1TpIQZ1BkG\n"
        "xozo0U2ZnoK42lKMNF+oztjP+3t5F4DzISl2NpchNPFPgx0M3DkOnUpVaR1ARmu9\n"
        "KQMtsPtXToJ/Sv6yLyvx+tiZm4BAFGHlhGr5HyZa5c0YkII7dMFGksw5OidKuNXq\n"
        "WLofZtIzUHFi14JwmDS5VitmgB8T7KBmz2wA/6uKWcbq6+rNbg5zm+5nPBvZyXeg\n"
        "LD45SGGgeO8wb/mcManqFLM0zC7+YFTqeY68RMSWeLv8g3Dd9ZiHgik7aJHbt7Vx\n"
        "99SOpgQjAiEAyZw1apapmtBfkRzGm2sMZv7Pmvh3t39uFE6McoESM7k=\n"
        "-----END PRIVATE KEY-----\n";
    static constexpr std::string_view traditional =
        "-----BEGIN DSA PRIVATE KEY-----\n"
        "MIIDVgIBAAKCAQEA3oYeS15A9UOuAgdRz4J3SbPKK8XnSJTbuLsKSaf+AwJAHL1C\n"
        "VEWCDXCYZKQ6rT0990zgz262zq1FKiIrWR+DXt6hjz8syRrtJhHzTVkO+PIyG7h+\n"
        "gMogrMe03GBAvv+d2sSnkJ5Lvn3MeVsOb/qfNdugB9IEdjgV1k1t+InIptCNxgaj\n"
        "GVnQ4bfemRxnxXxEiUkxDtJzTVmVCniCN5jCFADhHnUONZFGcSsXe052bEerqt1U\n"
        "Dv5cg0W6jwJUcP+D3ZB203B6QM1uQ9Ilc/NQZpKdGtEuv+1Nyw+5GHrrrMeCkc5Q\n"
        "svuKkg9Ce2VmxXIkPUK+3hZCZ0BRhGihPBvBUQIhAM8Y7zxt3DNaq1qt49b4+2+q\n"
        "VCSyht83YByxfdBrClwDAoIBAAnlnrEy5O9j3fBViMt5ZGbaoz/GSQekg7uncd1g\n"
        "pUWIHicfUvGunBFYMniyRl18lgIX112NU6SEGdQZBsaM6NFNmZ6CuNpSjDRfqM7Y\n"
        "z/t7eReA8yEpdjaXITTxT4MdDNw5Dp1KVWkdQEZrvSkDLbD7V06Cf0r+si8r8frY\n"
        "mZuAQBRh5YRq+R8mWuXNGJCCO3TBRpLMOTonSrjV6li6H2bSM1BxYteCcJg0uVYr\n"
        "ZoAfE+ygZs9sAP+rilnG6uvqzW4Oc5vuZzwb2cl3oCw+OUhhoHjvMG/5nDGp6hSz\n"
        "NMwu/mBU6nmOvETElni7/INw3fWYh4IpO2iR27e1cffUjqYCggEABIqNae+qTCMO\n"
        "0uQAFZpHjYHB366VfmidN8YfASCaV7EAcFm7reeDc37Y6+2ys6P/nIOigYC2cB54\n"
        "2+qWOvVldhrLBkEQEbCRHLT6HKnwRiIZAGEbjPKT0wF7oXmJeVXBmDJK1db86s5J\n"
        "I3V99MG+yAKlCJNtwB6MaRtqLsdBN+7hG44rZye1gAsbxXlHBH5HYXDKjapXqyfl\n"
        "rx4IJQkfd+ZIC5hG+FOtSHF/j13UN9BQ8QGV2D2z4GbHkMOqjrql2q8vgwFy5nq3\n"
        "9bd5CNXRtVbeQCkvvRJKo+4RQX/7U7vZQX0KltHaxXeOMR2dG0Wqrxy6ZhETOeDP\n"
        "809WBuAiTAIhAMmcNWqWqZrQX5EcxptrDGb+z5r4d7d/bhROjHKBEjO5\n"
        "-----END DSA PRIVATE KEY-----\n";
    static constexpr std::string_view spki =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIIDRjCCAjkGByqGSM44BAEwggIsAoIBAQDehh5LXkD1Q64CB1HPgndJs8orxedI\n"
        "lNu4uwpJp/4DAkAcvUJURYINcJhkpDqtPT33TODPbrbOrUUqIitZH4Ne3qGPPyzJ\n"
        "Gu0mEfNNWQ748jIbuH6AyiCsx7TcYEC+/53axKeQnku+fcx5Ww5v+p8126AH0gR2\n"
        "OBXWTW34icim0I3GBqMZWdDht96ZHGfFfESJSTEO0nNNWZUKeII3mMIUAOEedQ41\n"
        "kUZxKxd7TnZsR6uq3VQO/lyDRbqPAlRw/4PdkHbTcHpAzW5D0iVz81Bmkp0a0S6/\n"
        "7U3LD7kYeuusx4KRzlCy+4qSD0J7ZWbFciQ9Qr7eFkJnQFGEaKE8G8FRAiEAzxjv\n"
        "PG3cM1qrWq3j1vj7b6pUJLKG3zdgHLF90GsKXAMCggEACeWesTLk72Pd8FWIy3lk\n"
        "ZtqjP8ZJB6SDu6dx3WClRYgeJx9S8a6cEVgyeLJGXXyWAhfXXY1TpIQZ1BkGxozo\n"
        "0U2ZnoK42lKMNF+oztjP+3t5F4DzISl2NpchNPFPgx0M3DkOnUpVaR1ARmu9KQMt\n"
        "sPtXToJ/Sv6yLyvx+tiZm4BAFGHlhGr5HyZa5c0YkII7dMFGksw5OidKuNXqWLof\n"
        "ZtIzUHFi14JwmDS5VitmgB8T7KBmz2wA/6uKWcbq6+rNbg5zm+5nPBvZyXegLD45\n"
        "SGGgeO8wb/mcManqFLM0zC7+YFTqeY68RMSWeLv8g3Dd9ZiHgik7aJHbt7Vx99SO\n"
        "pgOCAQUAAoIBAASKjWnvqkwjDtLkABWaR42Bwd+ulX5onTfGHwEgmlexAHBZu63n\n"
        "g3N+2OvtsrOj/5yDooGAtnAeeNvqljr1ZXYaywZBEBGwkRy0+hyp8EYiGQBhG4zy\n"
        "k9MBe6F5iXlVwZgyStXW/OrOSSN1ffTBvsgCpQiTbcAejGkbai7HQTfu4RuOK2cn\n"
        "tYALG8V5RwR+R2Fwyo2qV6sn5a8eCCUJH3fmSAuYRvhTrUhxf49d1DfQUPEBldg9\n"
        "s+Bmx5DDqo66pdqvL4MBcuZ6t/W3eQjV0bVW3kApL70SSqPuEUF/+1O72UF9CpbR\n"
        "2sV3jjEdnRtFqq8cumYREzngz/NPVgbgIkw=\n"
        "-----END PUBLIC KEY-----\n";
    static constexpr std::string_view sig_sha1 = "304502205454bc9561e190b80e87559aefcea34a3d8580463a7b6f0f758de701131402ed022100c3fdfcf33b307fad13837477b35eeef4e41a82c8c52ae707d0ed670ad3fe56f6";
    static constexpr std::string_view sig_sha256 = "304502201affd13bded9db71584909fc027231a2b4a47d0f7a6fe2eb30f53624d7ef52b3022100be9f90c9a125e90de82acc3d1cc46652cc47a0a83bc311c632b34dc86bc61ec1";
    static constexpr std::string_view sig_sha512 = "3045022024b19b48c2a55042628c3290e155ba8bede4582028dd2ed2b59d09b300bb74c3022100891f80940dfd6c1f35a0f74024a72d8a315f770ab64c7d4afe6f34be1b0963ed";
};

struct dsa3072_256_t {
    static constexpr size_t L = 3072, N = 256;
    static constexpr std::string_view params =
        "-----BEGIN DSA PARAMETERS-----\n"
        "MIIDLQKCAYEAllRmez/tKVNMhz6A71CiLkrFzmvonQgRbQVixVfvs7ujAztg4Kq2\n"
        "CBA9kOoQ9rG8ecDf+cA1maEKAGFkXQiU5QJ84hP+j0S/4lrCQ5rORdSSRtGb5nrn\n"
        "pMEPvCF4myHWtVAl2VyCUUwrJkfThEyGnpbeYBSggJfBsDhPYjKBtZMOmnWDCT7w\n"
        "+5enOGD4wa2WQBdAaj3B6+XqVRBhR4k5VH3Zc0Y9wc3UwlPXF/KXedGBHFjOplfD\n"
        "JiFVnjr8+qamW0OG2nOnkdQpD536wmcF81Jb57w6J7hb9/JYfZG/VVwhG7EMrUT8\n"
        "wLj/7oS5q4odKTOR/TDJzuAVzW+SaUwaRhLV7KnC6l+HdSGAwhDJhqOylpyvsVuu\n"
        "Io0M682VTex/A1xPNjk8Nv2mPsnAVefy0uj+BRD/XNrQ5utrXFLrVrHi1csAQTYC\n"
        "/2Ij1x0yuFm4+FfSoJU34a7XaD7PeY7ryg6LZCdhvhDgbZZ06tYAe5x8t/+eBkvO\n"
        "k8cM9qDist1hAiEA0bYo7IHZ85pJv6yP0ih60IbesOfUE1hJIoVNtA30s+sCggGB\n"
        "AJScJtUaUL0+PMHQQKmeIpabflsvqZg0fDGErHqHfEsDCmNHnZymqbUjbVGIAaTh\n"
        "FXwYVWAzIuEr63B0PdUXl+o/RuDUpW8UH7b7Z9SKS5SnEScDiAZGysFWqyZTFsO3\n"
        "UGFl6Oc6YTSf5w8WT6PCA2siuGDx5az6sk5QP+NS09WnDDDoDrsjOxBhnhxGF6Fw\n"
        "hRyOiAjh5PCw6mlscvDIamkJPQdVq0GbHf23QdrfLpd01Grwox+WezMCz/XGqVKR\n"
        "zyDMH6rrU0XuOW86J+nqc1lASCOliH+jNaiCJsF2TlD8cailxQ6suHB+EcPp6KLZ\n"
        "QZ5/64POfHPfhQdnA+SyaOu0JEUuf9E1ATzG279oUSSf1xxB4c/DT/6LWVF5GYj1\n"
        "t6NXsfbznBmZ+2DcCdk90pzYHbFc+yFl4Z3YiKjyyWMBMBiL2y76Bs3JO2F3emP7\n"
        "dt71HT52FgLQmPQtiHUr3FYC6lFXUe2AB1EAH5u4tAXifgei+ZYrHVlXf/pZxDZz\n"
        "tA==\n"
        "-----END DSA PARAMETERS-----\n";
    static constexpr std::string_view pkcs8 =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIDZgIBADCCAzoGByqGSM44BAEwggMtAoIBgQCWVGZ7P+0pU0yHPoDvUKIuSsXO\n"
        "a+idCBFtBWLFV++zu6MDO2DgqrYIED2Q6hD2sbx5wN/5wDWZoQoAYWRdCJTlAnzi\n"
        "E/6PRL/iWsJDms5F1JJG0ZvmeuekwQ+8IXibIda1UCXZXIJRTCsmR9OETIaelt5g\n"
        "FKCAl8GwOE9iMoG1kw6adYMJPvD7l6c4YPjBrZZAF0BqPcHr5epVEGFHiTlUfdlz\n"
        "Rj3BzdTCU9cX8pd50YEcWM6mV8MmIVWeOvz6pqZbQ4bac6eR1CkPnfrCZwXzUlvn\n"
        "vDonuFv38lh9kb9VXCEbsQytRPzAuP/uhLmrih0pM5H9MMnO4BXNb5JpTBpGEtXs\n"
        "qcLqX4d1IYDCEMmGo7KWnK+xW64ijQzrzZVN7H8DXE82OTw2/aY+ycBV5/LS6P4F\n"
        "EP9c2tDm62tcUutWseLVywBBNgL/YiPXHTK4Wbj4V9KglTfhrtdoPs95juvKDotk\n"
        "J2G+EOBtlnTq1gB7nHy3/54GS86Txwz2oOKy3WECIQDRtijsgdnzmkm/rI/SKHrQ\n"
        "ht6w59QTWEkihU20DfSz6wKCAYEAlJwm1RpQvT48wdBAqZ4ilpt+Wy+pmDR8MYSs\n"
        "eod8SwMKY0ednKaptSNtUYgBpOEVfBhVYDMi4SvrcHQ91ReX6j9G4NSlbxQftvtn\n"
        "1IpLlKcRJwOIBkbKwVarJlMWw7dQYWXo5zphNJ/nDxZPo8IDayK4YPHlrPqyTlA/\n"
        "41LT1acMMOgOuyM7EGGeHEYXoXCFHI6ICOHk8LDqaWxy8MhqaQk9B1WrQZsd/bdB\n"
        "2t8ul3TUavCjH5Z7MwLP9capUpHPIMwfqutTRe45bzon6epzWUBII6WIf6M1qIIm\n"
        "wXZOUPxxqKXFDqy4cH4Rw+nootlBnn/rg858c9+FB2cD5LJo67QkRS5/0TUBPMbb\n"
        "v2hRJJ/XHEHhz8NP/otZUXkZiPW3o1ex9vOcGZn7YNwJ2T3SnNgdsVz7IWXhndiI\n"
        "qPLJYwEwGIvbLvoGzck7YXd6Y/t23vUdPnYWAtCY9C2IdSvcVgLqUVdR7YAHUQAf\n"
        "m7i0BeJ+B6L5lisdWVd/+lnENnO0BCMCIQCeMgzLA2QkEhEAZfMIJAikWeFgmbE/\n"
        "ky//OyIr2Wd5nw==\n"
        "-----END PRIVATE KEY-----\n";
    static constexpr std::string_view traditional =
        "-----BEGIN DSA PRIVATE KEY-----\n"
        "MIIE2AIBAAKCAYEAllRmez/tKVNMhz6A71CiLkrFzmvonQgRbQVixVfvs7ujAztg\n"
        "4Kq2CBA9kOoQ9rG8ecDf+cA1maEKAGFkXQiU5QJ84hP+j0S/4lrCQ5rORdSSRtGb\n"
        "5nrnpMEPvCF4myHWtVAl2VyCUUwrJkfThEyGnpbeYBSggJfBsDhPYjKBtZMOmnWD\n"
        "CT7w+5enOGD4wa2WQBdAaj3B6+XqVRBhR4k5VH3Zc0Y9wc3UwlPXF/KXedGBHFjO\n"
        "plfDJiFVnjr8+qamW0OG2nOnkdQpD536wmcF81Jb57w6J7hb9/JYfZG/VVwhG7EM\n"
        "rUT8wLj/7oS5q4odKTOR/TDJzuAVzW+SaUwaRhLV7KnC6l+HdSGAwhDJhqOylpyv\n"
        "sVuuIo0M682VTex/A1xPNjk8Nv2mPsnAVefy0uj+BRD/XNrQ5utrXFLrVrHi1csA\n"
        "QTYC/2Ij1x0yuFm4+FfSoJU34a7XaD7PeY7ryg6LZCdhvhDgbZZ06tYAe5x8t/+e\n"
        "BkvOk8cM9qDist1hAiEA0bYo7IHZ85pJv6yP0ih60IbesOfUE1hJIoVNtA30s+sC\n"
        "ggGBAJScJtUaUL0+PMHQQKmeIpabflsvqZg0fDGErHqHfEsDCmNHnZymqbUjbVGI\n"
        "AaThFXwYVWAzIuEr63B0PdUXl+o/RuDUpW8UH7b7Z9SKS5SnEScDiAZGysFWqyZT\n"
        "FsO3UGFl6Oc6YTSf5w8WT6PCA2siuGDx5az6sk5QP+NS09WnDDDoDrsjOxBhnhxG\n"
        "F6FwhRyOiAjh5PCw6mlscvDIamkJPQdVq0GbHf23QdrfLpd01Grwox+WezMCz/XG\n"
        "qVKRzyDMH6rrU0XuOW86J+nqc1lASCOliH+jNaiCJsF2TlD8cailxQ6suHB+EcPp\n"
        "6KLZQZ5/64POfHPfhQdnA+SyaOu0JEUuf9E1ATzG279oUSSf1xxB4c/DT/6LWVF5\n"
        "GYj1t6NXsfbznBmZ+2DcCdk90pzYHbFc+yFl4Z3YiKjyyWMBMBiL2y76Bs3JO2F3\n"
        "emP7dt71HT52FgLQmPQtiHUr3FYC6lFXUe2AB1EAH5u4tAXifgei+ZYrHVlXf/pZ\n"
        "xDZztAKCAYEAlY92QEl3dIaho/1ZOtbdIlimpcAVGTVCRE4iPY3017+zmkSKFu3I\n"
        "GQQn6nU6YPoZxcJZLgHew+wBQFVovm+YOwsMqz0Q7l6mZL1fdAhtk1zpvfXbpnNU\n"
        "jfuerF9Chxve+aXRkEC7IHps0sZi6BQj/ZXVhFkfV47jPHWIPDWVTFi9DSKMi8AL\n"
        "/nAnba88eVRwO2QvorAuxb5GUwFSZ4myajrcC71c9QJeigNtkHzgL2jXF9NZCrLs\n"
        "ZlkQ8VXqmg/eGx5qIguhEifvDqk3ZQZiTmgzYvWFNqbCyHRKLDrdlDkP0P3aHJiw\n"
        "wrmghhxVI1/OEXX7pegqvto9B/6tcFTs3D9cTPfg4i8gUQ9s1B52zZ6cvlGFRgM2\n"
        "PwOqSv0BhpZSbfsUvaD+fH+HGZaH0lzCKt57QJ/1Vf8kfRTvwCPvw2XWkZEF9qSt\n"
        "gQl8M/oLg5pXtiNx+gp1aE3Gd6Q1rUriA/ONi0MU5gexlQgRXjBUWiKUG3yorGpc\n"
        "r4bA99s//bMUAiEAnjIMywNkJBIRAGXzCCQIpFnhYJmxP5Mv/zsiK9lneZ8=\n"
        "-----END DSA PRIVATE KEY-----\n";
    static constexpr std::string_view spki =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIIEyDCCAzoGByqGSM44BAEwggMtAoIBgQCWVGZ7P+0pU0yHPoDvUKIuSsXOa+id\n"
        "CBFtBWLFV++zu6MDO2DgqrYIED2Q6hD2sbx5wN/5wDWZoQoAYWRdCJTlAnziE/6P\n"
        "RL/iWsJDms5F1JJG0ZvmeuekwQ+8IXibIda1UCXZXIJRTCsmR9OETIaelt5gFKCA\n"
        "l8GwOE9iMoG1kw6adYMJPvD7l6c4YPjBrZZAF0BqPcHr5epVEGFHiTlUfdlzRj3B\n"
        "zdTCU9cX8pd50YEcWM6mV8MmIVWeOvz6pqZbQ4bac6eR1CkPnfrCZwXzUlvnvDon\n"
        "uFv38lh9kb9VXCEbsQytRPzAuP/uhLmrih0pM5H9MMnO4BXNb5JpTBpGEtXsqcLq\n"
        "X4d1IYDCEMmGo7KWnK+xW64ijQzrzZVN7H8DXE82OTw2/aY+ycBV5/LS6P4FEP9c\n"
        "2tDm62tcUutWseLVywBBNgL/YiPXHTK4Wbj4V9KglTfhrtdoPs95juvKDotkJ2G+\n"
        "EOBtlnTq1gB7nHy3/54GS86Txwz2oOKy3WECIQDRtijsgdnzmkm/rI/SKHrQht6w\n"
        "59QTWEkihU20DfSz6wKCAYEAlJwm1RpQvT48wdBAqZ4ilpt+Wy+pmDR8MYSseod8\n"
        "SwMKY0ednKaptSNtUYgBpOEVfBhVYDMi4SvrcHQ91ReX6j9G4NSlbxQftvtn1IpL\n"
        "lKcRJwOIBkbKwVarJlMWw7dQYWXo5zphNJ/nDxZPo8IDayK4YPHlrPqyTlA/41LT\n"
        "1acMMOgOuyM7EGGeHEYXoXCFHI6ICOHk8LDqaWxy8MhqaQk9B1WrQZsd/bdB2t8u\n"
        "l3TUavCjH5Z7MwLP9capUpHPIMwfqutTRe45bzon6epzWUBII6WIf6M1qIImwXZO\n"
        "UPxxqKXFDqy4cH4Rw+nootlBnn/rg858c9+FB2cD5LJo67QkRS5/0TUBPMbbv2hR\n"
        "JJ/XHEHhz8NP/otZUXkZiPW3o1ex9vOcGZn7YNwJ2T3SnNgdsVz7IWXhndiIqPLJ\n"
        "YwEwGIvbLvoGzck7YXd6Y/t23vUdPnYWAtCY9C2IdSvcVgLqUVdR7YAHUQAfm7i0\n"
        "BeJ+B6L5lisdWVd/+lnENnO0A4IBhgACggGBAJWPdkBJd3SGoaP9WTrW3SJYpqXA\n"
        "FRk1QkROIj2N9Ne/s5pEihbtyBkEJ+p1OmD6GcXCWS4B3sPsAUBVaL5vmDsLDKs9\n"
        "EO5epmS9X3QIbZNc6b3126ZzVI37nqxfQocb3vml0ZBAuyB6bNLGYugUI/2V1YRZ\n"
        "H1eO4zx1iDw1lUxYvQ0ijIvAC/5wJ22vPHlUcDtkL6KwLsW+RlMBUmeJsmo63Au9\n"
        "XPUCXooDbZB84C9o1xfTWQqy7GZZEPFV6poP3hseaiILoRIn7w6pN2UGYk5oM2L1\n"
        "hTamwsh0Siw63ZQ5D9D92hyYsMK5oIYcVSNfzhF1+6XoKr7aPQf+rXBU7Nw/XEz3\n"
        "4OIvIFEPbNQeds2enL5RhUYDNj8Dqkr9AYaWUm37FL2g/nx/hxmWh9Jcwiree0Cf\n"
        "9VX/JH0U78Aj78Nl1pGRBfakrYEJfDP6C4OaV7YjcfoKdWhNxnekNa1K4gPzjYtD\n"
        "FOYHsZUIEV4wVFoilBt8qKxqXK+GwPfbP/2zFA==\n"
        "-----END PUBLIC KEY-----\n";
    static constexpr std::string_view sig_sha1 = "3044022023d930d17a00d907223a1ccf77b4429c23aeb1838c3026731ac94ed269fdd6320220473a34b54c574f81e07bdb1743804704b77d93c46f8277f9e95fd9d6a375fd01";
    static constexpr std::string_view sig_sha256 = "30450220352aa7d6c017e06e7b3e9fe8b57f2fc1339df73953cc0cd737e13fcd81a4431c022100b8198bf12680661e1856f4db15217d1b8e4700977716fc6735717354c7f36fde";
    static constexpr std::string_view sig_sha512 = "30440220464c643b119c7a500ce7b850a56494c1a36ed0a3e55d0df715cdbad008b4b17b02200af68572988fc1e4866e305a77569cab68fe105c51b579ba966f9b0f2a3d3966";
};

struct ffdhe2048_t {
    static constexpr std::string_view pkcs8_a =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIBPwIBADCCARcGCSqGSIb3DQEDATCCAQgCggEBAP//////////rfhUWKK7Spqv\n"
        "3FYgJz088di5xYPOLTaVqeE2QRRkM/vMk53OJJs++X0v42NjDHXY9oGyAq7EYXrT\n"
        "3x7V1f1lYSQz9R9fBm7QhWNlVT3tGvO1VxNef1fJNZhPDHDg5ot34qaJ2vPv6HId\n"
        "8VihNq3nNTCsyk9IOnl6vAqxgrMk+2HRCKlLssjj+7lq2rdg1/RoHU9Co945TfSu\n"
        "Vu3nY3K7GQsHp8juCm1wngL84c334uzANATNKDQvYZFy/pzphYP/jk8SMu7ygYPD\n"
        "/jsbTG+tczu1/LwuwiAFxY7xg30Wg7LG80omwbLv+ohrQjhhKFyX//////////8C\n"
        "AQIEHwIdAafucqID04uoAEpVbwatSCRZiKC2H3qn8uP+iPk=\n"
        "-----END PRIVATE KEY-----\n";
    static constexpr std::string_view pkcs8_b =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIBPwIBADCCARcGCSqGSIb3DQEDATCCAQgCggEBAP//////////rfhUWKK7Spqv\n"
        "3FYgJz088di5xYPOLTaVqeE2QRRkM/vMk53OJJs++X0v42NjDHXY9oGyAq7EYXrT\n"
        "3x7V1f1lYSQz9R9fBm7QhWNlVT3tGvO1VxNef1fJNZhPDHDg5ot34qaJ2vPv6HId\n"
        "8VihNq3nNTCsyk9IOnl6vAqxgrMk+2HRCKlLssjj+7lq2rdg1/RoHU9Co945TfSu\n"
        "Vu3nY3K7GQsHp8juCm1wngL84c334uzANATNKDQvYZFy/pzphYP/jk8SMu7ygYPD\n"
        "/jsbTG+tczu1/LwuwiAFxY7xg30Wg7LG80omwbLv+ohrQjhhKFyX//////////8C\n"
        "AQIEHwIdAX3IEwiJT5DARTmpI285frgB7nGXvReuEWsGifE=\n"
        "-----END PRIVATE KEY-----\n";
    static constexpr std::string_view spki_a =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIICJTCCARcGCSqGSIb3DQEDATCCAQgCggEBAP//////////rfhUWKK7Spqv3FYg\n"
        "Jz088di5xYPOLTaVqeE2QRRkM/vMk53OJJs++X0v42NjDHXY9oGyAq7EYXrT3x7V\n"
        "1f1lYSQz9R9fBm7QhWNlVT3tGvO1VxNef1fJNZhPDHDg5ot34qaJ2vPv6HId8Vih\n"
        "Nq3nNTCsyk9IOnl6vAqxgrMk+2HRCKlLssjj+7lq2rdg1/RoHU9Co945TfSuVu3n\n"
        "Y3K7GQsHp8juCm1wngL84c334uzANATNKDQvYZFy/pzphYP/jk8SMu7ygYPD/jsb\n"
        "TG+tczu1/LwuwiAFxY7xg30Wg7LG80omwbLv+ohrQjhhKFyX//////////8CAQID\n"
        "ggEGAAKCAQEApHHrkRoBWVsq1g8fXoB/ss3KEd2Ssa1Y2Q0u8u1z59lojYD/ZM3O\n"
        "IDK5zV6CdGG7I7DOSR0SopHr1OVAT64vwjimJamNRcRF17V/DZ6+y3HtmcAAT22M\n"
        "9ccKh++8WF2EjxeTYgIo+/rjGmNgQB/kjPUT1TsObSdUIMXOChzXBGz/+pyxsdPj\n"
        "V4iYwh9JdBfzP+NhBNN89FtOVgZgU91swPVpe8Dclth1NR34i7ggJBeEMnL2zyx1\n"
        "+KQtz62YALqQTC7kjBwxcNtIsWU6NHpm/8iAFeKRNVikFHz4O7+nfmSVYVXjkQS+\n"
        "gWFupR60k92n7W6tsEQah0OkhScmaFYZLw==\n"
        "-----END PUBLIC KEY-----\n";
    static constexpr std::string_view spki_b =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIICJTCCARcGCSqGSIb3DQEDATCCAQgCggEBAP//////////rfhUWKK7Spqv3FYg\n"
        "Jz088di5xYPOLTaVqeE2QRRkM/vMk53OJJs++X0v42NjDHXY9oGyAq7EYXrT3x7V\n"
        "1f1lYSQz9R9fBm7QhWNlVT3tGvO1VxNef1fJNZhPDHDg5ot34qaJ2vPv6HId8Vih\n"
        "Nq3nNTCsyk9IOnl6vAqxgrMk+2HRCKlLssjj+7lq2rdg1/RoHU9Co945TfSuVu3n\n"
        "Y3K7GQsHp8juCm1wngL84c334uzANATNKDQvYZFy/pzphYP/jk8SMu7ygYPD/jsb\n"
        "TG+tczu1/LwuwiAFxY7xg30Wg7LG80omwbLv+ohrQjhhKFyX//////////8CAQID\n"
        "ggEGAAKCAQEAiCxP8QGVo8vw3AiOngmJv4dls2dDL6TKfbHze+Jz5/SOmpaAdkbf\n"
        "gmAPKtsa3lQI5sp7sOb6zYlDWtEwYdeWGh4K5HnBGudTD2pS5ieOU4Zg21GPpMcM\n"
        "Cpb5LHNkuknzOarJo9OfTQLOPgcQXkiQU9DBnwXNIKK9Vy9SuWLwWjJTfJF653jI\n"
        "ezpvYOkLJxiqyHWHzLgLJwQH4k+jLxgsg1lbl5B0X12/OPfAjPBVKqTl9Xh2RTS4\n"
        "FLTDStK6V7KKXwJiSMqmZGzTM2UXkhAo2kIygZt5eaJ8oaB8jEwv6ydXv64D+lCd\n"
        "rk4Bv9ivrCIbDI+mMDK4KqLekf8lHaJxEg==\n"
        "-----END PUBLIC KEY-----\n";
    static constexpr std::string_view secret = "74f86633a86c98eed32d2b875226b7686e4ca632a1b9568693622218aabdf56c3f30f43dc760465955c7cad4f677f8b4f791d6238d1116e2e302dd9ae8aac03f35611f4e18a887f8e3f400e21292a44fe32091d7471c54ddd6d02195cb1ac5c6abeb3bc64ee5345dab6826231e557765d99343909dc36ee2bee6b5f89d999ec5b196500f1cb5c02ac76a6278d5a8fea373f15aa54eebf8c1d58e3199bc0fba3feac2f3af72eb4a8611812770a59fb5498cf4d32ebd6c4298f5d88b02e3786df1f20b2899cb2a86924bb916965058baa86d36d2fc9c513d5abf4db54535cbb926b35ffe93695156fb1ea8205a34f5c5793ff7bfd66b65b2016e764d34e5fa5549";
};

struct ffdhe3072_t {
    static constexpr std::string_view pkcs8_a =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIBxQIBADCCAZcGCSqGSIb3DQEDATCCAYgCggGBAP//////////rfhUWKK7Spqv\n"
        "3FYgJz088di5xYPOLTaVqeE2QRRkM/vMk53OJJs++X0v42NjDHXY9oGyAq7EYXrT\n"
        "3x7V1f1lYSQz9R9fBm7QhWNlVT3tGvO1VxNef1fJNZhPDHDg5ot34qaJ2vPv6HId\n"
        "8VihNq3nNTCsyk9IOnl6vAqxgrMk+2HRCKlLssjj+7lq2rdg1/RoHU9Co945TfSu\n"
        "Vu3nY3K7GQsHp8juCm1wngL84c334uzANATNKDQvYZFy/pzphYP/jk8SMu7ygYPD\n"
        "/jsbTG+tczu1/LwuwiAFxY7xg30Wg7LG80omwbLv+ohrQjhhH8/c3jVbO2UZA1u8\n"
        "NPTe+ZwCOGG0b8nW5skHetkdJpH39+5ZjLD6wYbZHK7+EwmFE5JwtBMMk7xDeUT0\n"
        "/URS4tdN02Ty4h5x9Uv/XK6Cq5yd9p7obSvFIjY6DavFIZebDeraHb+aQtXESE4K\n"
        "vNBr+lPd7zwbIO4/1Z18JeQdK2bGLjf//////////wIBAgQlAiMCD7tfLslzoCTf\n"
        "bjrtdqgq0NgwfSotRFisppf3J236YnWEww==\n"
        "-----END PRIVATE KEY-----\n";
    static constexpr std::string_view pkcs8_b =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIBxQIBADCCAZcGCSqGSIb3DQEDATCCAYgCggGBAP//////////rfhUWKK7Spqv\n"
        "3FYgJz088di5xYPOLTaVqeE2QRRkM/vMk53OJJs++X0v42NjDHXY9oGyAq7EYXrT\n"
        "3x7V1f1lYSQz9R9fBm7QhWNlVT3tGvO1VxNef1fJNZhPDHDg5ot34qaJ2vPv6HId\n"
        "8VihNq3nNTCsyk9IOnl6vAqxgrMk+2HRCKlLssjj+7lq2rdg1/RoHU9Co945TfSu\n"
        "Vu3nY3K7GQsHp8juCm1wngL84c334uzANATNKDQvYZFy/pzphYP/jk8SMu7ygYPD\n"
        "/jsbTG+tczu1/LwuwiAFxY7xg30Wg7LG80omwbLv+ohrQjhhH8/c3jVbO2UZA1u8\n"
        "NPTe+ZwCOGG0b8nW5skHetkdJpH39+5ZjLD6wYbZHK7+EwmFE5JwtBMMk7xDeUT0\n"
        "/URS4tdN02Ty4h5x9Uv/XK6Cq5yd9p7obSvFIjY6DavFIZebDeraHb+aQtXESE4K\n"
        "vNBr+lPd7zwbIO4/1Z18JeQdK2bGLjf//////////wIBAgQlAiMCNvdfeSEbqm+t\n"
        "nCmq96J2hj9uEsQM9sYGQW7GCjTrkW1GzA==\n"
        "-----END PRIVATE KEY-----\n";
    static constexpr std::string_view spki_a =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIIDJTCCAZcGCSqGSIb3DQEDATCCAYgCggGBAP//////////rfhUWKK7Spqv3FYg\n"
        "Jz088di5xYPOLTaVqeE2QRRkM/vMk53OJJs++X0v42NjDHXY9oGyAq7EYXrT3x7V\n"
        "1f1lYSQz9R9fBm7QhWNlVT3tGvO1VxNef1fJNZhPDHDg5ot34qaJ2vPv6HId8Vih\n"
        "Nq3nNTCsyk9IOnl6vAqxgrMk+2HRCKlLssjj+7lq2rdg1/RoHU9Co945TfSuVu3n\n"
        "Y3K7GQsHp8juCm1wngL84c334uzANATNKDQvYZFy/pzphYP/jk8SMu7ygYPD/jsb\n"
        "TG+tczu1/LwuwiAFxY7xg30Wg7LG80omwbLv+ohrQjhhH8/c3jVbO2UZA1u8NPTe\n"
        "+ZwCOGG0b8nW5skHetkdJpH39+5ZjLD6wYbZHK7+EwmFE5JwtBMMk7xDeUT0/URS\n"
        "4tdN02Ty4h5x9Uv/XK6Cq5yd9p7obSvFIjY6DavFIZebDeraHb+aQtXESE4KvNBr\n"
        "+lPd7zwbIO4/1Z18JeQdK2bGLjf//////////wIBAgOCAYYAAoIBgQC4z08JVhDC\n"
        "gSgk+zTkzwsFdEXvs1FU7aIfKAEXZQnoWyeeCN0OqRnHrNCv6YlwMS9PP6CIs2HB\n"
        "MsXnbqORMQpB77KMmAkR6wPdsJY7WuMJiqLMqhzhoBPaBP8uqV5f9fkN4FPw9dhP\n"
        "HS0zUxqWmCjdrewDueKr3KkgyrU6LsA/vRrqPvFj4/iA1PR/AzR6kIZjj1tD1Xse\n"
        "mQgnPEmli8gi3ceWW461HhOC8yJlb0Xacem5T9dxuZ2lI1sHnn9Y9m0xAtOAa521\n"
        "g4LnsfFsLg/9SRKLxbgzSaG2WS+HTyGri4lGkxxntIVR7SnJXXAxt4qlw7oKVyMH\n"
        "7e5ivFVmAmLYaywtOB1qfbgLAqc9hTzD+bp9o8uqx4eRB5h/7gAwXNqD0xOJC+BI\n"
        "UuTZGEDe7mvkscTFY/dIludA1oTx1zPKsQjWEIFIg1pdJb9CN8iy+gSQwJLwNFaT\n"
        "7jQZFwcidzNdOq9E06RrNem/Toe33EmBfmAN7aisqyOKu7PE7dLvLeQ=\n"
        "-----END PUBLIC KEY-----\n";
    static constexpr std::string_view spki_b =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIIDJDCCAZcGCSqGSIb3DQEDATCCAYgCggGBAP//////////rfhUWKK7Spqv3FYg\n"
        "Jz088di5xYPOLTaVqeE2QRRkM/vMk53OJJs++X0v42NjDHXY9oGyAq7EYXrT3x7V\n"
        "1f1lYSQz9R9fBm7QhWNlVT3tGvO1VxNef1fJNZhPDHDg5ot34qaJ2vPv6HId8Vih\n"
        "Nq3nNTCsyk9IOnl6vAqxgrMk+2HRCKlLssjj+7lq2rdg1/RoHU9Co945TfSuVu3n\n"
        "Y3K7GQsHp8juCm1wngL84c334uzANATNKDQvYZFy/pzphYP/jk8SMu7ygYPD/jsb\n"
        "TG+tczu1/LwuwiAFxY7xg30Wg7LG80omwbLv+ohrQjhhH8/c3jVbO2UZA1u8NPTe\n"
        "+ZwCOGG0b8nW5skHetkdJpH39+5ZjLD6wYbZHK7+EwmFE5JwtBMMk7xDeUT0/URS\n"
        "4tdN02Ty4h5x9Uv/XK6Cq5yd9p7obSvFIjY6DavFIZebDeraHb+aQtXESE4KvNBr\n"
        "+lPd7zwbIO4/1Z18JeQdK2bGLjf//////////wIBAgOCAYUAAoIBgAx0nhX9uv4N\n"
        "QF/D2FrTpjaBRqPDiYamM16EZwt9NWqxOXKGGmGb+Zox6HniLXxg/L3WGM1OsIWG\n"
        "4tlNLLR6MiHn8BI3gP2KBAAC7CgFtAVB4ZJrCITyD8hWN3pqsK0Kas2kxsOZYVHD\n"
        "JY7xxaMLYCB4Th/+Bk4cKR7x8V7qE/VUgObCDOuVjAr4uLgSqvzj2+QK2ybMvlYw\n"
        "Vq3qwPnFzv/isHIziJ/pXJBVTitSjPFFHaKZv+vaOZYwyuIVD5GT+jiA4QTYQUY9\n"
        "tCWJlzzNfbPADKYKfIHoOJHpbCG/gF5zSz8RsB5JJXVztzimFiQTYgo4rBNzGPFE\n"
        "IiH+Fss+nzq6+EpUB60b5vaIqIuzUUf/n+uxZTbAJpaNKVAXnjjEGquYFf/AOz7R\n"
        "IDlBuk77yrY46ZzIfs2OQRUOKssvexTJ7OaaAsHnD46eHqcHIErqXcDQ2ZIojvqf\n"
        "k007ZQ7e34E0dP4/7Ytu6CqNL9dJIbLM7xktxG90x/Ka8BbVEOXH+g==\n"
        "-----END PUBLIC KEY-----\n";
    static constexpr std::string_view secret = "7341940bd563f74866e6f440c0e958a71fc0ef846900aa5c0e76629db9d1ab5567e895247bee035e0e67e845485a70825825b08fe31f33999864740ae97c689ff5e1f01d488eb97f708547ca078ea15182be205f8c423859254e37083f0ae53e14e57a9336288a16ac15bb28df390de6924a1619c5945aa768d8d05221b50ce718f6653b610e4deaa0238d930ca1553b0cfdda5bac002167b09e330115ac3c6e49b12a3b5340d0e67466828cf8e9dc28333f09ca283074693a9c3c9c61e47e9d30bd9d9759d65ed745d0b95570f2f205e459a14973a1580129c8d7f8f56ab1d9a2053a86669775c3363f95e44cf67f67d9be3a5b142794b1d54688b439e4a91bd2dd1395cf7195ded0d5de3742c940c62412d10a0593cba030ce20f4a8eded59882a11175b19d0eb5aa8e90a64d92bda6464be552d4ed8012171104b540fea582d8059add935b53fe4d815831e76fef64121bc4097714eb4725a6fb753580cef40e078553ef2a8587f28d6e0cec6412cd58caa53174777d9237e2719a9675880";
};

struct dh1024_t {
    static constexpr std::string_view pkcs8_a =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIBIQIBADCBlQYJKoZIhvcNAQMBMIGHAoGBAK/yihVvLnD1hVFK8D1Y4WFXeI4m\n"
        "tN4h5KB0I+gL7uP1Qth/qtrI6T0RyvzfQRpWFiKBKj8bZ3JO5kysemOyr645YC6X\n"
        "g7R8Cjx9b/MyBhnU1DsY1BFxfZbEou80aEEUcmzwbLZvGQXPPedxMghrXvFHBYPy\n"
        "ORw6OYUeaHDEtv3vAgECBIGDAoGAKviQNkStXMviEuNnFBMBozQcQV3WwRzQoSZl\n"
        "7Sj3iEfRTnai0/Ueldn0zxIXfpEhUa9uXqZh9NvRb/KaC0WNNSW5DgY8CRH+J9zF\n"
        "aLmwpUSMHPOvp9oPurQMttJSmharPX7aEP0IJRxu1eGHd0yPAGKWvKKn2NZLRe1z\n"
        "0ysWKok=\n"
        "-----END PRIVATE KEY-----\n";
    static constexpr std::string_view pkcs8_b =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIBIQIBADCBlQYJKoZIhvcNAQMBMIGHAoGBAK/yihVvLnD1hVFK8D1Y4WFXeI4m\n"
        "tN4h5KB0I+gL7uP1Qth/qtrI6T0RyvzfQRpWFiKBKj8bZ3JO5kysemOyr645YC6X\n"
        "g7R8Cjx9b/MyBhnU1DsY1BFxfZbEou80aEEUcmzwbLZvGQXPPedxMghrXvFHBYPy\n"
        "ORw6OYUeaHDEtv3vAgECBIGDAoGAMMXIoC1aGQ9tPlppvy4F44Huk0jO5565BC/D\n"
        "J8IG7YUBbE81DK1DXPaeaj6xM8ac1XL8JilVGl51oeDKewa/NfrJKCRX8l0t+/Zn\n"
        "mU1hBkgOLkPSymymdrnWKV8e79Ft8ecMfCOxdyrDgOz4ZeUZVacpQEn5XmTG6FkF\n"
        "F7KbPiw=\n"
        "-----END PRIVATE KEY-----\n";
    static constexpr std::string_view spki_a =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIIBHzCBlQYJKoZIhvcNAQMBMIGHAoGBAK/yihVvLnD1hVFK8D1Y4WFXeI4mtN4h\n"
        "5KB0I+gL7uP1Qth/qtrI6T0RyvzfQRpWFiKBKj8bZ3JO5kysemOyr645YC6Xg7R8\n"
        "Cjx9b/MyBhnU1DsY1BFxfZbEou80aEEUcmzwbLZvGQXPPedxMghrXvFHBYPyORw6\n"
        "OYUeaHDEtv3vAgECA4GEAAKBgEh+O3E/pti4VShlT6gGerOfCeDEUfdHyLiyWlYP\n"
        "jVKAxsunuJe5diZxgCxZ5SrwVmos8pDc1+J6TVHOW8Y2Ij4uZiTCwruSJchCJaus\n"
        "OVwaLTY/mZiFEyP1FNqXhPQiruPbEgbm58UTaVjkWK2nS7vbe711+XOtDtegxAKu\n"
        "lV3X\n"
        "-----END PUBLIC KEY-----\n";
    static constexpr std::string_view spki_b =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIIBHzCBlQYJKoZIhvcNAQMBMIGHAoGBAK/yihVvLnD1hVFK8D1Y4WFXeI4mtN4h\n"
        "5KB0I+gL7uP1Qth/qtrI6T0RyvzfQRpWFiKBKj8bZ3JO5kysemOyr645YC6Xg7R8\n"
        "Cjx9b/MyBhnU1DsY1BFxfZbEou80aEEUcmzwbLZvGQXPPedxMghrXvFHBYPyORw6\n"
        "OYUeaHDEtv3vAgECA4GEAAKBgFbVNbYy8YHaCtt2cCY1E6Oeoe+wOinVr8pJ5Ekp\n"
        "Kr7IOX/9xH0PFa/Og5ptj1KpjomB1IPytX1yl2NVZfU2FsgeVefftFnNiS5aQwD+\n"
        "JgvauMhofYpIl+7QpbghSfNqS27+MfG70w4T7Wcr+jpFuKbxpLI0u5exhI1d0KLQ\n"
        "BoKo\n"
        "-----END PUBLIC KEY-----\n";
    static constexpr std::string_view secret = "43be749f93b401f594388eb1ac54f35543ca527d5164ee482b0fbc19dec017c3e895d39e840f58f6c6e20f4c7df4429805132b3b191aaf30a15914ef747e51bd23575614efb2cd37650d57106eb328d6605346cb6d4c9db2d527730aca2e141f340186f995c0468aecd089e15a875897a29a7807151648a61e1e19d6aa60813b";
    static constexpr std::string_view params =
        "-----BEGIN DH PARAMETERS-----\n"
        "MIGLAoGBAK/yihVvLnD1hVFK8D1Y4WFXeI4mtN4h5KB0I+gL7uP1Qth/qtrI6T0R\n"
        "yvzfQRpWFiKBKj8bZ3JO5kysemOyr645YC6Xg7R8Cjx9b/MyBhnU1DsY1BFxfZbE\n"
        "ou80aEEUcmzwbLZvGQXPPedxMghrXvFHBYPyORw6OYUeaHDEtv3vAgECAgIArw==\n"
        "-----END DH PARAMETERS-----\n";
};

struct dhx2048_t {
    static constexpr std::string_view pkcs8_a =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIICXAIBADCCAjUGByqGSM4+AgEwggIoAoIBAQDB/4XiSN0rp11vs1vpeHwRhRTS\n"
        "hZ4ipE/vKQ3wIkZfYxdzmdWV4Ox1FumRmZCBEOqHwTzuQMIRMawc0gDPn6QfGuVw\n"
        "Fq0gG8vTdalRElSpp+ifXFdnPyq5DkZm9EUFXtIh9hELmVTvU1e2jReZYvNDX/z2\n"
        "Ld0nDJkoly7wLlqFPUB0PTqSeSPmZGWY16yFSH3I+iQErIOj4ed8kB0N7RnpkiIi\n"
        "6VVWbx91l1rPeh0JFHJbiOZoSK/CxrdQxjjA/H4wtWt4GgL26cteouJIT+egN/wz\n"
        "1p6kvs+1IUDNjiqja72UKTbT623dmjIm0am3Gr6ik8rnS8UgstmkQ1N5Ea01AoIB\n"
        "AHhKcNLm8riwLx+g/5sPsCtBFbBYNrIf2Dsk+WCsLBJmJsEKtUFf1rI1VN7aKNx6\n"
        "JUI3lLCdvcl3jypmd9xCTHkGJ1sFu1mv2a4qm8FBIPDWX6uIPQq+9aMU9DjhjM08\n"
        "1yYFc4Kvhuf8at/OTbLtul8vVeOaRby6fHIuNjaRC4q1OiDKDXS0vxVOSi1GD+DG\n"
        "oKCApOUsRhVq5OHTAzooAOoodngNmXDgnCzxWenajmp38Mv7HBOaBK5lyexc/vhP\n"
        "K3UI/C7AP87pz3wfel1TKquxUU+BzQ+8JXdxc9Lsc/0LWK7kSpriPIWsYrLF3NNE\n"
        "xFr5uOaC5tzcIEh9Cw34zsgCHQCyBOGsL/nE+g5BteMelA66xOaFz1pLdEMXpi8p\n"
        "BB4CHGw1Qs1cEcvbBJV+qDSxzda+ViZNoOXZGRKoKOc=\n"
        "-----END PRIVATE KEY-----\n";
    static constexpr std::string_view pkcs8_b =
        "-----BEGIN PRIVATE KEY-----\n"
        "MIICXQIBADCCAjUGByqGSM4+AgEwggIoAoIBAQDB/4XiSN0rp11vs1vpeHwRhRTS\n"
        "hZ4ipE/vKQ3wIkZfYxdzmdWV4Ox1FumRmZCBEOqHwTzuQMIRMawc0gDPn6QfGuVw\n"
        "Fq0gG8vTdalRElSpp+ifXFdnPyq5DkZm9EUFXtIh9hELmVTvU1e2jReZYvNDX/z2\n"
        "Ld0nDJkoly7wLlqFPUB0PTqSeSPmZGWY16yFSH3I+iQErIOj4ed8kB0N7RnpkiIi\n"
        "6VVWbx91l1rPeh0JFHJbiOZoSK/CxrdQxjjA/H4wtWt4GgL26cteouJIT+egN/wz\n"
        "1p6kvs+1IUDNjiqja72UKTbT623dmjIm0am3Gr6ik8rnS8UgstmkQ1N5Ea01AoIB\n"
        "AHhKcNLm8riwLx+g/5sPsCtBFbBYNrIf2Dsk+WCsLBJmJsEKtUFf1rI1VN7aKNx6\n"
        "JUI3lLCdvcl3jypmd9xCTHkGJ1sFu1mv2a4qm8FBIPDWX6uIPQq+9aMU9DjhjM08\n"
        "1yYFc4Kvhuf8at/OTbLtul8vVeOaRby6fHIuNjaRC4q1OiDKDXS0vxVOSi1GD+DG\n"
        "oKCApOUsRhVq5OHTAzooAOoodngNmXDgnCzxWenajmp38Mv7HBOaBK5lyexc/vhP\n"
        "K3UI/C7AP87pz3wfel1TKquxUU+BzQ+8JXdxc9Lsc/0LWK7kSpriPIWsYrLF3NNE\n"
        "xFr5uOaC5tzcIEh9Cw34zsgCHQCyBOGsL/nE+g5BteMelA66xOaFz1pLdEMXpi8p\n"
        "BB8CHQCNDI4FBB4ZmVD842ggoMr9vYMKF5dbTbWENJSr\n"
        "-----END PRIVATE KEY-----\n";
    static constexpr std::string_view spki_a =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIIDQzCCAjUGByqGSM4+AgEwggIoAoIBAQDB/4XiSN0rp11vs1vpeHwRhRTShZ4i\n"
        "pE/vKQ3wIkZfYxdzmdWV4Ox1FumRmZCBEOqHwTzuQMIRMawc0gDPn6QfGuVwFq0g\n"
        "G8vTdalRElSpp+ifXFdnPyq5DkZm9EUFXtIh9hELmVTvU1e2jReZYvNDX/z2Ld0n\n"
        "DJkoly7wLlqFPUB0PTqSeSPmZGWY16yFSH3I+iQErIOj4ed8kB0N7RnpkiIi6VVW\n"
        "bx91l1rPeh0JFHJbiOZoSK/CxrdQxjjA/H4wtWt4GgL26cteouJIT+egN/wz1p6k\n"
        "vs+1IUDNjiqja72UKTbT623dmjIm0am3Gr6ik8rnS8UgstmkQ1N5Ea01AoIBAHhK\n"
        "cNLm8riwLx+g/5sPsCtBFbBYNrIf2Dsk+WCsLBJmJsEKtUFf1rI1VN7aKNx6JUI3\n"
        "lLCdvcl3jypmd9xCTHkGJ1sFu1mv2a4qm8FBIPDWX6uIPQq+9aMU9DjhjM081yYF\n"
        "c4Kvhuf8at/OTbLtul8vVeOaRby6fHIuNjaRC4q1OiDKDXS0vxVOSi1GD+DGoKCA\n"
        "pOUsRhVq5OHTAzooAOoodngNmXDgnCzxWenajmp38Mv7HBOaBK5lyexc/vhPK3UI\n"
        "/C7AP87pz3wfel1TKquxUU+BzQ+8JXdxc9Lsc/0LWK7kSpriPIWsYrLF3NNExFr5\n"
        "uOaC5tzcIEh9Cw34zsgCHQCyBOGsL/nE+g5BteMelA66xOaFz1pLdEMXpi8pA4IB\n"
        "BgACggEBAIUcwe/BPCPlFygdq91JN2wkjiCYsmuyR1SBYEc0eO+b+Wo9+7NB8n/S\n"
        "AJLNfigZLndaZR1jffxiJAZbTEl8NX+1Au2GpolSBDT9biBPHRTF9yAuLOca6oS1\n"
        "0YlvH4CLN5IZwRL8dd45daVbqHoEGDoCujX5DYgNrwIKdQbPmmyPacfPplU5Gg3X\n"
        "yO2oqX1xG7IKIxhXyzu5u+owYaJGEz+0AFWFEf/xc4KGtjDHVT3zVuOLJNfc49fy\n"
        "ThkhCHjR059otywJrA5ITvd0rRQ+ZBEpKruMkSomE4TmYysd+q67Uu4nuG34IRcA\n"
        "gv9GqzilSh76+vr0HbtTV/7N5PJj+jM=\n"
        "-----END PUBLIC KEY-----\n";
    static constexpr std::string_view spki_b =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIIDQzCCAjUGByqGSM4+AgEwggIoAoIBAQDB/4XiSN0rp11vs1vpeHwRhRTShZ4i\n"
        "pE/vKQ3wIkZfYxdzmdWV4Ox1FumRmZCBEOqHwTzuQMIRMawc0gDPn6QfGuVwFq0g\n"
        "G8vTdalRElSpp+ifXFdnPyq5DkZm9EUFXtIh9hELmVTvU1e2jReZYvNDX/z2Ld0n\n"
        "DJkoly7wLlqFPUB0PTqSeSPmZGWY16yFSH3I+iQErIOj4ed8kB0N7RnpkiIi6VVW\n"
        "bx91l1rPeh0JFHJbiOZoSK/CxrdQxjjA/H4wtWt4GgL26cteouJIT+egN/wz1p6k\n"
        "vs+1IUDNjiqja72UKTbT623dmjIm0am3Gr6ik8rnS8UgstmkQ1N5Ea01AoIBAHhK\n"
        "cNLm8riwLx+g/5sPsCtBFbBYNrIf2Dsk+WCsLBJmJsEKtUFf1rI1VN7aKNx6JUI3\n"
        "lLCdvcl3jypmd9xCTHkGJ1sFu1mv2a4qm8FBIPDWX6uIPQq+9aMU9DjhjM081yYF\n"
        "c4Kvhuf8at/OTbLtul8vVeOaRby6fHIuNjaRC4q1OiDKDXS0vxVOSi1GD+DGoKCA\n"
        "pOUsRhVq5OHTAzooAOoodngNmXDgnCzxWenajmp38Mv7HBOaBK5lyexc/vhPK3UI\n"
        "/C7AP87pz3wfel1TKquxUU+BzQ+8JXdxc9Lsc/0LWK7kSpriPIWsYrLF3NNExFr5\n"
        "uOaC5tzcIEh9Cw34zsgCHQCyBOGsL/nE+g5BteMelA66xOaFz1pLdEMXpi8pA4IB\n"
        "BgACggEBAI8WoUJC7dAMKYKQVkBq6MR5koOgpNTgrd2hAzNAgPxVj9rWlcWfziZc\n"
        "1k58ugKNonZXVqcmJCiNLv6DXseskzTgta/Pok84ciX2OTiJ2jqhaVXY6xpkZq1V\n"
        "02cPjWs++/8rIgskFN/fBQ338ht8Hy5K7yI0y4ybZFcbUTbKDwEZtIbqeTy+UDuE\n"
        "+Hv6Lv1aCMa4h7H7IO0Qy9aVc35hCCFd6HdVLR6WvwpHLIYOdxfrnTUOLQCgtc0d\n"
        "UdXMhlmOR2OCMSUVSZt8l5HjpwcF/B78MrWkKyikQzH7qgY6QKoaZNOZAGpAMh4u\n"
        "gcEagdbdng6nTWJKRu8SOv9kwZnXcqA=\n"
        "-----END PUBLIC KEY-----\n";
    static constexpr std::string_view secret = "44283cc152b4d59daa8480cebf8e877a726fbdf248faf8a3aa76d84952a27094342a8e72f5282937c333792e5fd3508818fdf5940993c938e026179a607664e52bddf6d8c978c5e5d6a33df9fa1a65ec8537c754bae7a92b1652c51485ff600e876c2210558c274bafdbf4cbdb85a17197d34039564499ff93a36b0c9558b528828aba98d0b9ce304179f1c078384a951b2b0d51e52d246e7a1aec44e63cfbdf383a13073e175da83ba194aef24bc4edb89b915ac9f61cc14c9a0b48a4aabd87ae1fac483a76a5d92c701e39280622abd1724fc8a2c89aa101f8bf5d70bdd05ef80a345b68be12440b8527bdc0a4efa987a70dcc113a63222f182bd417a72293";
    static constexpr std::string_view params =
        "-----BEGIN X9.42 DH PARAMETERS-----\n"
        "MIICTAKCAQEAwf+F4kjdK6ddb7Nb6Xh8EYUU0oWeIqRP7ykN8CJGX2MXc5nVleDs\n"
        "dRbpkZmQgRDqh8E87kDCETGsHNIAz5+kHxrlcBatIBvL03WpURJUqafon1xXZz8q\n"
        "uQ5GZvRFBV7SIfYRC5lU71NXto0XmWLzQ1/89i3dJwyZKJcu8C5ahT1AdD06knkj\n"
        "5mRlmNeshUh9yPokBKyDo+HnfJAdDe0Z6ZIiIulVVm8fdZdaz3odCRRyW4jmaEiv\n"
        "wsa3UMY4wPx+MLVreBoC9unLXqLiSE/noDf8M9aepL7PtSFAzY4qo2u9lCk20+tt\n"
        "3ZoyJtGptxq+opPK50vFILLZpENTeRGtNQKCAQB4SnDS5vK4sC8foP+bD7ArQRWw\n"
        "WDayH9g7JPlgrCwSZibBCrVBX9ayNVTe2ijceiVCN5Swnb3Jd48qZnfcQkx5Bidb\n"
        "BbtZr9muKpvBQSDw1l+riD0KvvWjFPQ44YzNPNcmBXOCr4bn/Grfzk2y7bpfL1Xj\n"
        "mkW8unxyLjY2kQuKtTogyg10tL8VTkotRg/gxqCggKTlLEYVauTh0wM6KADqKHZ4\n"
        "DZlw4Jws8Vnp2o5qd/DL+xwTmgSuZcnsXP74Tyt1CPwuwD/O6c98H3pdUyqrsVFP\n"
        "gc0PvCV3cXPS7HP9C1iu5Eqa4jyFrGKyxdzTRMRa+bjmgubc3CBIfQsN+M7IAh0A\n"
        "sgThrC/5xPoOQbXjHpQOusTmhc9aS3RDF6YvKTAiAx0Arz5BaekwEUBHr0RpEEA2\n"
        "m5hKhvE2BJVUGn1SmgIBUg==\n"
        "-----END X9.42 DH PARAMETERS-----\n";
};


// a private key of another type
std::string rsa_pem()
{
    static const std::string pem = private_key_to_pem(rsa_key, rsa_generate_private_key(512));
    return pem;
}

std::vector<unsigned char> bytes_of(std::string_view s)
{
    return std::vector<unsigned char>(s.begin(), s.end());
}

const auto ffc_msg = bytes_of("The quick brown fox jumps over the lazy dog");

// the signature of RFC 6979 with the hash named
template <typename F>
void with_hash(std::string_view name, F&& f)
{
    if (name == "SHA-1") f(sha1);
    else if (name == "SHA-224") f(sha224);
    else if (name == "SHA-256") f(sha256);
    else if (name == "SHA-384") f(sha384);
    else if (name == "SHA-512") f(sha512);
    else ADD_FAILURE() << name;
}

template <typename V>
void check_rfc6979(V)
{
    const dsa_params params{ from_hex(V::p), from_hex(V::q), from_hex(V::g) };
    const auto x = from_hex(V::x);
    const auto y = dsa_public_key(params, x);
    EXPECT_EQ(to_hex(y), V::y);
    for (auto const& s : V::sigs) {
        SCOPED_TRACE(std::string(s.hash) + " " + std::string(s.msg));
        with_hash(s.hash, [&](auto const& hash) {
            const auto msg = bytes_of(s.msg);
            const std::string rs = std::string(s.r) + std::string(s.s);
            EXPECT_EQ(to_hex(dsa_sign_message(params, x, msg, hash, dsa_signature_format::raw)), rs);
            EXPECT_EQ(push_chunked(int8 | dsa_sign(params, x, hash, dsa_signature_format::raw), msg, 3), rs);
            EXPECT_TRUE(dsa_verify_message(params, y, msg, from_hex(rs), hash, dsa_signature_format::raw));
            const auto der = dsa_sign_message(params, x, msg, hash);
            EXPECT_TRUE(dsa_verify_message(params, y, msg, der, hash));
            EXPECT_EQ(push_chunked(int8 | dsa_verify(params, y, der, hash), msg, 2), "");
            auto m2 = msg;
            m2.push_back('!');
            EXPECT_FALSE(dsa_verify_message(params, y, m2, der, hash));
        });
    }
}

template <typename K>
void check_openssl_dsa(K)
{
    SCOPED_TRACE(K::L);
    const dsa_key k = dsa_private_key_from_pem(K::pkcs8);
    EXPECT_EQ(k.private_key.size(), (K::N + 7) / 8);
    EXPECT_EQ(k.public_key.size(), (K::L + 7) / 8);
    const dsa_key t = dsa_private_key_from_pem(K::traditional);
    EXPECT_EQ(t.private_key, k.private_key);
    EXPECT_EQ(t.public_key, k.public_key);
    const dsa_key pub = dsa_public_key_from_pem(K::spki);
    EXPECT_EQ(pub.public_key, k.public_key);
    EXPECT_TRUE(pub.private_key.empty());
    const dsa_params prm = dsa_params_from_pem(K::params);
    EXPECT_EQ(prm.p, k.params.p);
    EXPECT_EQ(prm.q, k.params.q);
    EXPECT_EQ(prm.g, k.params.g);
    EXPECT_EQ(dsa_public_key(k.params, k.private_key), k.public_key);

    // our texts are OpenSSL's
    EXPECT_EQ(dsa_private_key_to_pem(k.params, k.private_key), K::pkcs8);
    EXPECT_EQ(dsa_private_key_to_traditional_pem(k.params, k.private_key), K::traditional);
    EXPECT_EQ(dsa_public_key_to_pem(k.params, k.public_key), K::spki);
    EXPECT_EQ(dsa_params_to_pem(k.params), K::params);

    // read_private_key and read_public_key know DSA
    key_info info = read_private_key(pem_decode(K::pkcs8, "PRIVATE KEY"));
    EXPECT_EQ(info.algorithm, "dsa");
    EXPECT_EQ(info.private_key, k.private_key);
    EXPECT_TRUE(info.public_key.empty());
    EXPECT_EQ(info.parameters, dsa_params_to_der(k.params));
    // by key_info: y computed for the SubjectPublicKeyInfo and the traditional form, as OpenSSL derives them
    EXPECT_EQ(private_key_to_der(info), pem_decode(K::pkcs8, "PRIVATE KEY"));
    EXPECT_EQ(public_key_to_der(info), pem_decode(K::spki, "PUBLIC KEY"));
    EXPECT_EQ(traditional_private_key_to_der(info), pem_decode(K::traditional, "DSA PRIVATE KEY"));
    EXPECT_EQ(traditional_pem_label(info), "DSA PRIVATE KEY");
    info = read_private_key(pem_decode(K::traditional, "DSA PRIVATE KEY"));
    EXPECT_EQ(info.public_key, k.public_key);
    EXPECT_EQ(public_key_to_der(info), pem_decode(K::spki, "PUBLIC KEY"));
    info = read_public_key(pem_decode(K::spki, "PUBLIC KEY"));
    EXPECT_EQ(info.algorithm, "dsa");
    EXPECT_EQ(info.public_key, k.public_key);

    // OpenSSL's signatures (random k) verify; ours too
    EXPECT_TRUE(dsa_verify_message(k.params, k.public_key, ffc_msg, from_hex(K::sig_sha1), sha1));
    EXPECT_TRUE(dsa_verify_message(k.params, k.public_key, ffc_msg, from_hex(K::sig_sha256), sha256));
    EXPECT_TRUE(dsa_verify_message(k.params, k.public_key, ffc_msg, from_hex(K::sig_sha512), sha512));
    EXPECT_FALSE(dsa_verify_message(k.params, k.public_key, ffc_msg, from_hex(K::sig_sha256), sha512));
    const auto s1 = dsa_sign_message(k.params, k.private_key, ffc_msg, sha256);
    EXPECT_EQ(dsa_sign_message(k.params, k.private_key, ffc_msg, sha256), s1); // RFC 6979
    EXPECT_TRUE(dsa_verify_message(k.params, k.public_key, ffc_msg, s1, sha256));
    const auto s2 = dsa_sign_message(k.params, k.private_key, ffc_msg, sha256, dsa_signature_format::der, [](unsigned char* p, size_t n) {
        static std::mt19937 g{ 7 };
        for (size_t i = 0; i < n; ++i) p[i] = static_cast<unsigned char>(g());
    });
    EXPECT_NE(s2, s1);
    EXPECT_TRUE(dsa_verify_message(k.params, k.public_key, ffc_msg, s2, sha256));
}

template <typename K>
void check_openssl_dh(K, size_t pbytes)
{
    const dh_key a = dh_private_key_from_pem(K::pkcs8_a);
    const dh_key b = dh_private_key_from_pem(K::pkcs8_b);
    EXPECT_EQ(dh_public_key_from_pem(K::spki_a).public_key, a.public_key);
    EXPECT_EQ(dh_public_key_from_pem(K::spki_b).public_key, b.public_key);
    EXPECT_EQ(a.public_key.size(), pbytes);
    const auto z = dh_shared_secret(a.params, a.private_key, b.public_key);
    EXPECT_EQ(to_hex(z), K::secret);
    EXPECT_EQ(dh_shared_secret(b.params, b.private_key, a.public_key), z);
    EXPECT_TRUE(dh_check_public_key(a.params, b.public_key));
    // our texts are OpenSSL's
    EXPECT_EQ(dh_private_key_to_pem(a.params, a.private_key), K::pkcs8_a);
    EXPECT_EQ(dh_public_key_to_pem(a.params, a.public_key), K::spki_a);
    EXPECT_EQ(dh_public_key_to_pem(b.params, b.public_key), K::spki_b);
    // by key_info: y computed, as OpenSSL derives it
    for (auto [pkcs8, spki] : { std::pair{ K::pkcs8_a, K::spki_a }, std::pair{ K::pkcs8_b, K::spki_b } }) {
        const key_info info = read_private_key(pem_decode(pkcs8, "PRIVATE KEY"));
        EXPECT_EQ(private_key_to_der(info), pem_decode(pkcs8, "PRIVATE KEY"));
        EXPECT_EQ(public_key_to_der(info), pem_decode(spki, "PUBLIC KEY"));
        EXPECT_THROW_PREFIX((void)traditional_private_key_to_der(info), info.algorithm + ": no traditional form");
    }
    // a key of ours
    const auto c = dh_generate_private_key(a.params);
    const auto cy = dh_public_key(a.params, c);
    EXPECT_EQ(dh_shared_secret(a.params, c, a.public_key), dh_shared_secret(a.params, a.private_key, cy));
    const dh_key back = dh_private_key_from_der(dh_private_key_to_der(a.params, c));
    EXPECT_EQ(back.private_key, c);
    EXPECT_EQ(back.public_key, cy);
}

}

void dsa_test()
{
    check_rfc6979(rfc6979_dsa1024_t{});
    check_rfc6979(rfc6979_dsa2048_t{});
    check_openssl_dsa(dsa1024_160_t{});
    check_openssl_dsa(dsa2048_224_t{});
    check_openssl_dsa(dsa2048_256_t{});
    check_openssl_dsa(dsa3072_256_t{});

    // generation
    // the larger sizes cost seconds in a debug build (they were checked against OpenSSL outside the suite)
    for (auto [L, N] : { std::pair<size_t, size_t>{ 1024, 160 } }) {
        const auto params = dsa_generate_params(L, N);
        EXPECT_EQ(params.p.size() * 8, L);
        EXPECT_EQ(params.q.size() * 8, N);
        EXPECT_GE(params.p[0], 0x80);
        const auto x = dsa_generate_private_key(params);
        const auto y = dsa_public_key(params, x);
        EXPECT_TRUE(dsa_verify_message(params, y, ffc_msg, dsa_sign_message(params, x, ffc_msg, sha256), sha256));
        EXPECT_EQ(dsa_params_from_der(dsa_params_to_der(params)).p, params.p);
    }
    EXPECT_THROW_PREFIX((void)dsa_generate_params(2048, 160), "dsa: (L, N) must be (1024, 160), (2048, 224), (2048, 256) or (3072, 256)");

    // errors
    const dsa_key k = dsa_private_key_from_pem(dsa1024_160_t::pkcs8);
    auto bad = k.params;
    bad.g = { 1 };
    EXPECT_THROW_PREFIX((void)dsa_public_key(bad, k.private_key), "dsa: wrong domain parameters");
    bad = k.params;
    bad.q.back() ^= 2;
    EXPECT_THROW_PREFIX((void)dsa_public_key(bad, k.private_key), "dsa: wrong domain parameters");
    EXPECT_THROW_PREFIX((void)dsa_public_key(k.params, k.params.q), "dsa: wrong private key, it must be in [1, q - 1]");
    EXPECT_THROW_PREFIX((void)dsa_public_key(k.params, std::vector<unsigned char>(20)), "dsa: wrong private key, it must be in [1, q - 1]");
    EXPECT_THROW_PREFIX((void)dsa_verify_message(k.params, std::vector<unsigned char>{ 1 }, ffc_msg, from_hex(dsa1024_160_t::sig_sha1), sha1), "dsa: wrong public key");
    auto y2 = k.public_key;
    y2.back() ^= 1;
    EXPECT_THROW_PREFIX((void)dsa_verify_message(k.params, y2, ffc_msg, from_hex(dsa1024_160_t::sig_sha1), sha1), "dsa: wrong public key");
    const auto sig = from_hex(dsa1024_160_t::sig_sha1);
    EXPECT_FALSE(dsa_verify_message(k.params, k.public_key, ffc_msg, std::span{ sig }.first(sig.size() - 1), sha1));
    EXPECT_FALSE(dsa_verify_message(k.params, k.public_key, ffc_msg, std::vector<unsigned char>(40), sha1, dsa_signature_format::raw));
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | dsa_verify(k.params, k.public_key, sig, sha256), ffc_msg, 3), "dsa: signature verification failed");
    EXPECT_THROW_PREFIX((void)dsa_private_key_from_pem(rsa_pem()), "dsa: the key is of another type (rsa)");
    EXPECT_THROW_PREFIX((void)dsa_public_key_from_pem(ffdhe2048_t::spki_a), "dsa: the key is of another type (dh)");
    EXPECT_THROW_PREFIX((void)dsa_params_from_der(std::vector<unsigned char>{ 0x30, 0x00 }), "dsa: wrong Dss-Parms");
}

void dh_test()
{
    for (auto [group, bits, name] : { std::tuple{ dh_group::ffdhe2048, 225u, "ffdhe2048" }, { dh_group::ffdhe3072, 275u, "ffdhe3072" },
        { dh_group::ffdhe4096, 325u, "ffdhe4096" }, { dh_group::ffdhe6144, 375u, "ffdhe6144" }, { dh_group::ffdhe8192, 400u, "ffdhe8192" } }) {
        SCOPED_TRACE(name);
        const auto params = dh_group_params(group);
        const auto a = dh_generate_private_key(params);
        EXPECT_EQ(numetron::bit_width(bigint_detail::to_int(a)), bits); // the short exponents of RFC 7919 5.2
        EXPECT_EQ(dh_params_from_pem(dh_params_to_pem(params)).p, params.p);
        if (params.p.size() > 512) continue; // the larger groups cost seconds in a debug build
        const auto b = dh_generate_private_key(params);
        EXPECT_EQ(dh_shared_secret(params, a, dh_public_key(params, b)), dh_shared_secret(params, b, dh_public_key(params, a)));
    }

    // the check of the peer's key in the groups of RFC 7919 is the Legendre symbol: the Jacobi symbol against its
    // definition (the product of a^((p - 1) / 2) mod p over the prime factors p of n), then against y^q on the groups
    {
        auto legendre = [](unsigned a, unsigned p) {
            unsigned long long r = 1, b = a % p;
            for (unsigned e = (p - 1) / 2; e; e >>= 1, b = b * b % p) if (e & 1) r = r * b % p;
            return r == 0 ? 0 : r == 1 ? 1 : -1;
        };
        for (unsigned n = 3; n < 100; n += 2) {
            for (unsigned a = 0; a < 2 * n; ++a) {
                int expected = 1;
                unsigned m = n;
                for (unsigned p = 3; m > 1; p += 2) {
                    while (m % p == 0) { expected *= legendre(a, p); m /= p; }
                }
                EXPECT_EQ(bigint_detail::jacobi(bigint_detail::bigint{ a }, bigint_detail::bigint{ n }), expected) << a << " / " << n;
            }
        }
        std::mt19937 g{ 9 };
        for (auto group : { dh_group::ffdhe2048, dh_group::ffdhe3072, dh_group::ffdhe4096, dh_group::ffdhe6144, dh_group::ffdhe8192 }) {
            const auto params = dh_group_params(group);
            const auto p = bigint_detail::to_int(params.p), q = bigint_detail::to_int(params.q);
            const auto y = dh_public_key(params, dh_generate_private_key(params)); // g = 2 generates the subgroup of order q
            const auto ny = bigint_detail::to_bytes(p - bigint_detail::to_int(y), params.p.size()); // -1 is not a square (p = 3 mod 4)
            EXPECT_TRUE(dh_check_public_key(params, y));
            EXPECT_FALSE(dh_check_public_key(params, ny));
            if (params.p.size() > 256) continue; // y^q costs seconds in a debug build
            for (int i = 0; i < 8; ++i) {
                std::vector<unsigned char> r(params.p.size());
                for (auto& c : r) c = static_cast<unsigned char>(g());
                const auto v = bigint_detail::to_int(r) % p;
                EXPECT_EQ(bigint_detail::jacobi(v, p) == 1, numetron::powm(v, q, p) == 1);
            }
        }
    }

    check_openssl_dh(ffdhe2048_t{}, 256);
    check_openssl_dh(ffdhe3072_t{}, 384);
    check_openssl_dh(dh1024_t{}, 128);
    check_openssl_dh(dhx2048_t{}, 256);

    // the groups are recognized in the keys of OpenSSL: q filled in
    const dh_key k = dh_private_key_from_pem(ffdhe2048_t::pkcs8_a);
    const auto g2048 = dh_group_params(dh_group::ffdhe2048);
    EXPECT_EQ(k.params.p, g2048.p);
    EXPECT_EQ(k.params.q, g2048.q);
    EXPECT_EQ(k.params.g, g2048.g);
    // the parameters: PKCS#3 with privateValueLength, X9.42 with q (the validation parameters dropped)
    const dh_params p1024 = dh_params_from_pem(dh1024_t::params);
    EXPECT_EQ(p1024.length, 175u);
    EXPECT_TRUE(p1024.q.empty());
    EXPECT_EQ(dh_params_to_pem(p1024), dh1024_t::params);
    EXPECT_EQ(numetron::bit_width(bigint_detail::to_int(dh_generate_private_key(p1024))), 175u);
    const dh_params px = dh_params_from_pem(dhx2048_t::params);
    EXPECT_EQ(px.q.size(), 28u);
    EXPECT_EQ(dh_private_key_from_pem(dhx2048_t::pkcs8_a).params.q, px.q);
    EXPECT_TRUE(dh_params_to_pem(px).starts_with("-----BEGIN X9.42 DH PARAMETERS-----"));
    key_info info = read_private_key(pem_decode(dhx2048_t::pkcs8_a, "PRIVATE KEY"));
    EXPECT_EQ(info.algorithm, "dhx");
    info = read_public_key(pem_decode(ffdhe2048_t::spki_a, "PUBLIC KEY"));
    EXPECT_EQ(info.algorithm, "dh");

    // the checks of the peer's key
    const auto x = dh_generate_private_key(g2048);
    std::vector<unsigned char> one{ 1 }, pm1 = bigint_detail::to_bytes(bigint_detail::to_int(g2048.p) - 1);
    EXPECT_FALSE(dh_check_public_key(g2048, one));
    EXPECT_FALSE(dh_check_public_key(g2048, pm1));
    EXPECT_FALSE(dh_check_public_key(g2048, g2048.p));
    // an element outside the subgroup of order q: 2 generates it (2 is a quadratic residue), find a nonresidue
    {
        const auto p = bigint_detail::to_int(g2048.p), q = bigint_detail::to_int(g2048.q);
        bigint_detail::bigint y{ 3 };
        while (numetron::powm(y, q, p) == 1) y += 1;
        EXPECT_FALSE(dh_check_public_key(g2048, bigint_detail::to_bytes(y)));
        EXPECT_THROW_PREFIX((void)dh_shared_secret(g2048, x, bigint_detail::to_bytes(y)), "dh: wrong public key");
        // without q (PKCS#3 parameters of their own) only the range is checked
        dh_params noq = p1024;
        EXPECT_TRUE(dh_check_public_key(noq, std::vector<unsigned char>{ 3 }));
    }
    EXPECT_THROW_PREFIX((void)dh_shared_secret(g2048, x, one), "dh: wrong public key");
    auto bad = g2048;
    bad.g = { 1 };
    EXPECT_THROW_PREFIX((void)dh_public_key(bad, x), "dh: wrong domain parameters");
    bad = g2048;
    bad.q.back() ^= 2;
    EXPECT_THROW_PREFIX((void)dh_public_key(bad, x), "dh: wrong domain parameters");
    EXPECT_THROW_PREFIX((void)dh_public_key(g2048, g2048.q), "dh: wrong private key");
    EXPECT_THROW_PREFIX((void)dh_private_key_from_pem(rsa_pem()), "dh: the key is of another type (rsa)");
    EXPECT_THROW_PREFIX((void)dh_public_key_from_pem(dsa1024_160_t::spki), "dh: the key is of another type (dsa)");
    EXPECT_THROW_PREFIX((void)dh_params_from_pem(dsa1024_160_t::params), "dh: no DH PARAMETERS block in the PEM text");
}

}

#else

void dataforge::dsa_test()
{
    GTEST_SKIP() << "DSA needs C++23 and numetron";
}

void dataforge::dh_test()
{
    GTEST_SKIP() << "DH needs C++23 and numetron";
}

#endif

#endif
