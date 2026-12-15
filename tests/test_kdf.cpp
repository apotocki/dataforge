/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// PBKDF2 (RFC 8018) and HKDF (RFC 5869) with HMAC
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/hashes/kdf.hpp"
#include "dataforge/hashes/gost_kdf.hpp"
#include "dataforge/ciphers/gost_kexp.hpp"
#include "dataforge/hashes/sha1.hpp"
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/hashes/sha3.hpp"
#include "dataforge/hashes/streebog.hpp"
#include "dataforge/ciphers/aes.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

using namespace std::literals::string_view_literals;

namespace {

struct pbkdf2_vector { const char* password; const char* salt; uint_least64_t iterations; const char* out; };
struct hkdf_vector { const char* secret; const char* salt; const char* info; const char* out; };

// Botan src/tests/data/pbkdf/pbkdf2.vec and src/tests/data/kdf/hkdf.vec (with RFC 5869);
// HKDF-Expand: secret is PRK; HKDF-Extract: out is PRK
const pbkdf2_vector pbkdf2_sha1_vectors[] = {
    { "", "0001020304050607", 10000,
      "59b2b1143b4cb1059ec58d9722fb1c72471e0d85c6f7543ba5228526375b0127" },
    { "6a79756571677872736367676c707864796b6366", "9b56e55328a4c97a250738f8dba1b992e8a1b508", 10000,
      "df6d9d72872404bf73e708cf3b7d" },
    { "61717271737a6e7a76767a67746b73616d6d676f", "57487813cdd2220dfc485d932a2979ee8769ea8b", 101,
      "fa13f40af1ade2a30f2fffd66fc8a659ef95e6388c1682fc0fe4d15a70109517a32942e39c371440" },
    { "6c7465786d666579796c6d6c62727379696b6177", "ed1f39a0a7f3889aaf7e60743b3bc1cc2c738e60", 1000,
      "027afadd48f4be8dcc4f" },
    { "6378676e7972636772766c6c796c6f6c736a706f", "94ac88200743fb0f6ac51be62166cbef08d94c15", 1,
      "7c0d009fc91b48cb6d19bafbfccff3e2ccabfe725eaa234e56bde1d551c132f2" },
    { "7871796668727865686965646c6865776e76626a", "24a1a50b17d63ee8394b69fc70887f4f94883d68", 5,
      "4661301d3517ca4443a6a607b32b2a63f69996299df75db75f1e0b98dd0eb7d8" },
    { "616e6461716b706a7761627663666e706e6a6b6c", "9316c80801623cc2734af74bec42cf4dbaa3f6d5", 100,
      "82fb44a521448d5aac94b5158ead1e4dcd7363081a747b9f7626752bda2d" },
    { "687361767679766f636c6f79757a746c736e6975", "612cc61df3cf2bdb36e10c4d8c9d73192bddee05", 100,
      "f8ec2b0ac817896ac8189d787c6424ed24a6d881436687a4629802c0ecce" },
    { "6561696d72627a70636f706275736171746b6d77", "45248f9d0cebcb86a18243e76c972a1f3b36772a", 100,
      "c9a0b2622f13916036e29e7462e206e8ba5b50ce9212752eb8ea2a4aa7b40a4cc1bf" },
    { "67777278707178756d7364736d626d6866686d666463766c63766e677a6b6967", "a39b76c6eec8374a11493ad08c246a3e40dfae5064f4ee3489c273646178", 1000,
      "4c9db7ba24955225d5b845f65ef24ef1b0c6e86f2e39c8ddaa4b8abd26082d1f350381fadeaeb560dc447afc68a6b47e6ea1e7412f6cf7b2d82342fccd11d3b4" },
    { "70617373", "01020304", 1,
      "d54fc7b6916f7af26115b80ba435e66293bf935ee8cf3c0d6fb954b986e68a48" },
};

const pbkdf2_vector pbkdf2_sha256_vectors[] = {
    { "78797a", "0001020304050607", 10000,
      "defd2987fa26a4672f4d16d98398432ad95e896bf619f6a6b8d4ed1faf98e8b531b39ffb66966d0e115a6cd8e70b72d0" },
};

const pbkdf2_vector pbkdf2_sha384_vectors[] = {
    { "78797a", "0001020304050607", 10000,
      "47a3ae920b24edaa2bb53155808554b13fab58df62b81f043d9812e9f2881164df20bbffa54e5ee2489fa183b6718a74" },
};

const pbkdf2_vector pbkdf2_sha512_vectors[] = {
    { "78797a", "0001020304050607", 10000,
      "daf8a734327745eb63d19054dbd4018a682cef11086a1bfb63fdbc16158c2f8b0742802f36aef1b1df92accbea5d31a5" },
};

const hkdf_vector hkdf_sha1_vectors[] = {
    { "0b0b0b0b0b0b0b0b0b0b0b",
      "000102030405060708090a0b0c",
      "f0f1f2f3f4f5f6f7f8f9",
      "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896" },
    { "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
      "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
      "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
      "0bd770a74d1160f7c9f12cd5912a06ebff6adcae899d92191fe4305673ba2ffe8fa3f1a4e5ad79f3f334b3b202b2173c486ea37ce3d397ed034c7f9dfeb15c5e927336d0441f4c4300e2cff0d0900b52d3b4" },
    { "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
      "",
      "",
      "0ac1af7002b3d761d1e55298da9d0506b9ae52057220a306e07b6b87e8df21d0ea00033de03984d34918" },
    { "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
      "",
      "",
      "2c91117204d745f3500d636a62f64f0ab3bae548aa53d423b0d1f27ebba6f5e5673a081d70cce7acfc48" },
    { "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
      "",
      "",
      "2c91117204d745f3500d636a62f64f0ab3bae548aa53d423b0d1f27ebba6f5e5673a081d70cce7acfc488a0dc93c1b3737f2dc25d2a85d4ade9547e4384a4c8f2d4731040fa89cf505b01b342ee9c909a37d2024216050a6ba93f7d6f708467bf697106fe1260e282f420e055b0d7e55c44922b63d5baa91ea19f855d9b1a167e6be7328d47610e88207149b0fc1ea4ec5f7ded74dcc872a5aac9361f5f2fa00178ff55b48fbb9b1fea2abcc7f7c43a5e91c308be86b161c46fd661cd12acedccfb0ddc2ef901e26ddca2647c711bb6f8820580e0c514cba5f3a144b2c024831270fdf6724f61dc8eb71052c547d043cb58c295751b34856384e0816867e1e77d226b41778af3aa00d0710de15cb11e96bd25de2ee12869a9a4564ab9da6ee12ff2895d551f8dd372fea0589e0524cf80e9bf7bcb4678b08be26ac49d17b9d0c9fb9e39da66fcaae10f740ae5c5867139ca7649efa03bf8c2d8531b3a5e905a4aca44c63fead60a32ce76ef1f682353fe1b851dcc8527ebb50fd3f31a8ce2b4950cad9b2c3e6ffa4496cb33051e779218b2e2d3c41e293d73154f513076ac5eccc134fdee79d3de7368da961042eb1e745ccc4b164d1f83c51f8f59d3b86d4f54b4f37076b7908a5800475008f2c416fa9f9398e0bbe677936e3c51696a5ac110f65896880ae79c9b1cef9ca16f63310c84485958587e7305bcc9f7157b45414ac4bc0339bc42efc3a2da19d1d5455ebd8d49773701796a9addf90f1ab2b4f9fa2d0d357245a4ed19226ee1b445a8b03067c78e74f5617ab36593d89c9f94ea8f66952dc0b4acb89e273fd21b0884ca39a4584830214c502c23ee506eb7c295430582ca196c4a130f0b16ca7d4b48a7863062d8ff3984d4388dba9f517552ff9d9e289ed19ed7b7e13bb00c2fc3c2f8a710d60810fc22a9878f599fe39d8018227cee8a88e4e8431670d7f6432a782fb953c1ff1e8413c16a32133e7679b77d8c7bd506cbd5b89e7b7d5b90f0586064e07fbb55a113f208be5a6678727e079efc6bacd0612288edff6a443ca4ca2a807fcf4feb50ce2ab1fc368f54d269ff945c3af7393fafb1213d20f2222ca5bc96308dac5fee44310e9415d6bccdc9542863a6976f203719063fa8c22db25c7f76869f7de37dc8355b95cd696c5e51258df38bacc4a3443dbf5cc4c676af82e4f4e80cb73e78996acd23ec7a09ba66c3109dc63f29730be179ab192b77347d82980891ad07fd93114180919a1dacfe495540d4a4f95372ba11993306a054359abff784d2405f574e2a5f25ca8523f7191cbb5ab81ae99f27f5fd5440c39eb551f332ac98043a6f25018e5b4ee3ce3eee12e23074536e12093e0daa8e55f593cfa24da319763b1e3b5925320c7b2d141bcb1909a0a7d47d57b3cf31d8297e96d001d202c5ff3d83364dd0a33775d02efe9a0681ef36266fa2b36a79856bd4fefd5c0b274edae7b667a1d4b8952a6d191162ba1a45e3f737a787ccafda164c47f01fcc689d8b6ea6653583d9d24783a92e7271c47722cbd0a4e407d8af9e8641818926d3420668be4a27831699382ac1381c79634b1b0b73110ebe7052c14a14523272d850874d1e7fb491b17f40bb25393b7f62a158d710470d4af8db14f9db63c6a2c32953a38d40a0ee776daa3e1114a0c9ccf85895de9ba68d37f430f55a9a367775587704e89fab814cb07dcbbb039882fcd0fa870662ecda9a13c94b565a70df3df85c29f1f83696e6efad1a78f6f80a55a5187ea1e90d518c4d6cb933fe450ed23584ed01f4b4d37645df6775017d0d5babaf3e8bf2316d23c8092f0ab6ee80f73dbb1cdda496d60dffdddbcd09e82480a275ad8c4bdcdde5700530ad795c6f2c4d211ac45342354d289dce3b0123397f924f1863edd5d48f63c2da949e8dbacb6879f21783a4ab14f4175558260cb896c4ba250ba69409e749761fa5cfa21db5443c90531b4ae1a7d79910472cedd13fc22b94cb7416b6f5a8946beee4f558173a8b97512e199a3266581c67f519e9462542090fd7095c8647e62fb32878ac3304167d4e1d107171bd55b6fffcaea69444e38ff17423984e99b3104d5906ae5b19eaaabac9f18ff6368254f860af16c166aa97179c91ecde3c28f0c84d09e13bbdc60a4db606297f4cfcac91e0ddb0d77fa9e2e13535889cb47339accf52f179625229a81146f85d79f13d11af3b68f1bb7049054d224c48ee4ad053d601113f919d4ee6fb0552ef7ff00a7bee11f94ff2600883d4f0308a3948467ad44b9ea854d103f142a5776e4edaccbe7a5977ccabb52f4bfa55f6c58fcbc6ae08948599d736df90e4ae8a89ad6d1e231495162b42e1f98269e3ed6322cf6651cd3d3700c6dd8d632e8cc49fbd38230ab96a8ccc1df203c41caf08ef63dddacf6b2ec49f94da62afba689f0eb53099f44749149cd864128944f4e149410008c5a852fe2912c1555defc3fb85b9b1892a45f80a40f7b4f174f2680fa66add352d6628ba47d65c4bc57893ed4abfb346a2fc1fc9a4b0f0257364fbff9b4880a00bdf67dbbe8cf5599811bc61b3788e47890826527444290f6779e54d4d528684e4ab264f2470e2f0b253375c0fdc296d72697597b0f3223a24ad95ae43b9d894f18dc586b9652ea34332c100d709999931feb0a3a4126096d3685c61cc4e14dd33666f25553d03b8b0293e97ac1b6bfe4d72b65879050d78152b04512b38b15df0d0928b4ebc22e527c936b4fdf45987e7bb7d5556f65892706b2d2bd77125415390472448ae6569dc70df331aa1d095f0ceedfbd428c7fefd3b3168eed72af47304988749b1cc7f8f5725b6734809bc49f4577f34d081ae9fe305cb03da81601c3a74d2005862b696aad09f40e517bbb49524a3dc90035d7e7a744a13c3d59498711e7e764e5bc18bf4c7aef61b1b518f6dcf69ea9e2a598cf413e7a6702439b4e959b5b5731d6a1dfe7ad3df7b75e5a4279dbdcc462938b5dda04174cb3c544f2f689d5dfa3d9baf8459798d0473ee17c761a11626fb1db62b709ad27db8e53894980e42b47df56ffeaff14c09fb24e271a7f917a54d49c2841d4386ba0c92342df6493e9fa00b631270734ee74c94873fdd360a162497710139516db158d725aae7a6cd9c6beda743d8b055274f8edf38f873a15fa1fa0934d8216b8915a7a5fcf61f38717cf987c436485e866d10c2d5ec858ccf65cc4966c6c76b09943c2a5637ba66be1e3698f854451c3bd06e36dc4bbc90fc4eae4a96955ca46afd80b4d5b2df7a0ae1b3ff26eda5d2e69f69bac9c5dc565b6f3d42dc9d5e900482c3b3dff0acb7b12de00c73544f24875a2870d6e96f2f61ba5bfc232d6f5d644d3362e7080c453aaf1a2b1c6a10e0c2d70c24a0a31c9d7dbeb5d24186d6ead9c0f34a24a59f5d1cc84385f49b38ac4a0b97527fa1077724b999ff392b3b016da554bde873a084c7a1dc01a47ba275a34ac43d200467018cf5071a7ce7814f4dd894a595e2d50770286ca8d80985389a0c5a71de4f297f62b5d079dffd2f9518624ecbd89ded019bac7a5cf35aede18097fcf8a2acd6da5380dec5d8f5e973635e7bf37f352aede55eebbda83921951d9f8599d6ab8e912f601f6f596cf2bbba10d15da78e88640d7b4b6bc56a734b606544ae6afccc684afb7230081e5165584400754ecf7da6d2bcbfd574a0335103ac19f7afb22ba465d19363022e500f75cb8343485f1cdf616c6c1cda0a270604fb3aaa03426c469f9645c7698eb04928390d5cf9801733015672f7ead1bbb27f3bfd222c1c1e6ed9734858c09f45e8108ba24934469a052379c4b7a572f214d7535b34195ca670ae8717eda11ca7244275848f4713addfd61ba26fc327f333fbf2ad4032b72c6e678f6cb79638f79b0231af6f39942401fdc41bd027d1f0a1e3ea88b0852c6ae49e6e8d01d22f07f4369af96f0154fc389dbe92d75a714564dcac6fcbe60db3dc744a1c1324f9f23a0de54a60392700271172cd3a8e54b2fcddef99f4054272db5e5ee4e6d11bb349a0b5cd29ba9d7c90dbda861b48853cfe6f23099278ba36f864329b01dbf8d22244e91397faeaeac9320a5a1f5b210c6e9e7ef5fc4dcf4ee1440072e98f4c7dca601708b2d52a1d7f32d3f050af50e8e68d1b46ff1b57b5e5f8d485b008e7d950a47d562f901b096c9f409c949a3b1891d51b8e00a1284ace61c1aba0edb5a77369eab074ab30afecc8d3e86ed306f2971e411a84fcf5c9df5a3194ae736f7dfd7ee31326b1fe197a5743d9f44ba4255571bee880cc920531dad222dda0b6a7838460f3252dcebfe48e976cd4459ad32e6b5205e1a2dd69dfde3366599e46f51e34243e2ac464e2203e8afcdb05b1b91fe097b8fed1e9a554ee7876c793077bb1fc044488e5b4d77e150753401d2219032b79828fead9a760e3aa2b24a462236cbfe3d0ff8ea9027a19262af5dd1dc2f78935d6a89d3c07cb22781b47b89663ba54205dec4cad7da56551606ab1d146086cffba64dc1db9e86eccaaee909e9134b368ee03d9272d47b7cdaf9f90b9487e4869b8796aa7d9d6cbc16d28a0fc6c2ea1e9771b215895a8623addc2bb5cb29f9aa8e1eece41642ba486e950830278c9320bd13cf9e89bf9eb0de658c68aec91833365bae6bb68c7d75815aba9c9f8ee86c70f1a884738bb3d492b30f551282455aadc662227963fae28a0ac917ce08b6a2fc75f5de2360c338d1bdbfed38bb2e08d993bf74b2d0878f4e09559f31676d75093d414076d8900dfbe37bf3c2aceb2f2913251cdb59884e54890bfb35beca7e4f05ffbe34a958ffb39ffa7f724afe1e500c57044845a30d7e14775d3018b2091cedf99ed8483a1e152ec09f2b57cf43545ab9781c857181b29ec862ba1382e84fdecddb6c64d66affbee679ab95d52a9b54f871e856173e75b3e25aad4b60300466208d26abfc36222000087dea1dc9f03b3a17616bb0fe898cf01564035282ea87c44344147b7a6763a7600e8e29cd2297660b61aef3b70d636b8328355fdde56058473b4667ed0f57b519d872ae2f9b7f4b04deb8a76325ba5d37d6478969b7412c4f4ae4fb8378bb7d5ff021ea2eaeecc69376b9fe09179d74b50dd437473fbad3d5c5e876b7c1319cdefb9977316e755d9e0aca9c0b457320ac3fe671fd3a086febd1f8b5fdf1e3b57568cc9255c7e3a3a74d6e21bee2e26e090f83bcf83d2ad21c31b56dd3db6b1747c0b0840267ac31e53aa6a2cab3d355a2c70775ec59856e3d1f9ca9d23ed7c98d97e874dedaedf5623d594a1a3cc6f27783f9add8e433b72efb52fc9c0c8cd8c077a9b995e7453171944d0138325125172139ccd6f4a559586e68dd221b465b17f8e8a6f6bbbe0545c3b6ee9d8da9a74832f42280382430016d64cc964bdf5291453a39d097cfb90e32d02d07b4dbae5c77350106fa2d4d2a523240b5c39d6f429b8a39b286bb804cd373de84127bc4daf727863b86365ca470c96f4bb24365bb3153ace43726507fc1c121b9425e6010664c43b991ec9996d924925d961555226fffe30f4a3c9b80465f7bf9858790a1c9fc74ea830bebe75ae0d18ac1077b518813af8c881345f75a39ceb12dce8eaf3b5e2ceae94cdb5751c9701bb941c6e79a77b05b13ad6569b1b2e603b157e2bee4476d691ae1c6a7770df2a9f7f81589b10effb94f1cb677d86a71d9d70251f682f1594b070a6985713254e86b0ec0073f32f29c18f7cbd31edf286ccff8a18ec19afb8c3a33259403701a43a0b4eeb8994f2b50eac5512c45f90075faa935c3aff125c9161445f8daee7847bc108a82f5154f59653cd1c4042c067fe4c6ba0b98f36f43dbc60c5801dbf94d0bbf07c26969deb0de0a989eb423432493abf51dbacf620fb12927fe507c9698238aad98bf5f38023e5ace6930168ca44300f97a6a4b408aff60de6163d6b52a025978a8798ee48fc5a06ae219327a88c60b9cc05aac615724b9bd132dee2a03e72edae32f9195c06ebcde2d88138298d28870315fd62312c220f0df4e17bc23ef68894f21807e97ee280aa4eb2e167b9bdd1c0fcba5bc99807d53bd5395e7988e27bd68ac0f766ab1be00d3290bd2ac3ec7c16d2b70b72f5014247b82fff5908ab5f0c7565bc375f4385206d09f92aa4525ccb7a8c3bd9ae1a40590149cc3da82a65f7a5316295128b028b40715be74b5253e90b22de2e720e484d53f7f499db42b37f30e51a0c8f49a297ea6457895d00e0e19c258bb5024ccd2a4df5bec734e3668cd216bfc1fcefc16ff895fa6dfce233edabcf73ad84569dc43a277a70291aab37839f0d3291df2ddb4ab0cfd1ac3c985f5cb2f831c9882035defd9ad7323e8a0ddccb2b0e58bc630f6f1cb0e85400b8bc5e303e3b66e7b64014d1d86846bd7bcae937193c49853912574cddf67b9764b57ec4308a0dbca0a6cebb006770558822b276a5a33cac0f5e16202d2fb9e27a57f258af6198fbf59ee48b8cdff1707e2cad77938a66aeb9eb9f397bf53e7594e1970c178e2947e6722d8a630d7bae714adf080fc065a0ee99deea77996e9ab1a7b50a017d36242fbe6e9e1d1b7e2633d8f3456dfff5826b7572194aca22973773116aec807967452f5659396c77dbd385d4d0a4d2ce6b5d6710c8e3db5ca43c18d43eb1e030d41543b1a04aad3a09aa0900444dc4053a538a7db1b881494f6dd3ccaac638426153a850922e5f069ea0c1c26ec32d5a483a441c448b8f6e0586f2cb85075663c0a399dda97e2e687b09633d57f42644c3dc14c48e21fc63a7435df197c3f7f1035df164c19a3fd6c0febe4fa1e61c03dd15d80e29b16d28432619c55827c76087c5c57b3200494aa56780670f4384e6e3190e6eac31868c1854ba5474c1eacc425758e8ab75fab283fdf3718b3e190bcb32d2d61f7d6968e3d3189dfb9ddcc3b7fe94de1a402e480c2b72ed819753f0f4a7ff1c010d4669ae6e36887f12c4436f2ea27a417e2d9ee7b25278b948c238bfeecc1492874800f1ad776b845f38be98a390103269e71d0ad2e4c660424eafeecc9706b447e7673f105a9115592eb6d030d019f8ba3a4d4ffb90ff64eea4280b1449c51233ab808f296cec7c12dc559c2c02bb11cfe84feb025d97bb94a3ad9097d0678ab371735c3914797c27c891bccaa7f1808c73ba20389c0a4767acb053b3fd95380a256094f9a6cde58550311" },
};

const hkdf_vector hkdf_sha256_vectors[] = {
    { "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
      "000102030405060708090a0b0c",
      "f0f1f2f3f4f5f6f7f8f9",
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" },
    { "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
      "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
      "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
      "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87" },
    { "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
      "",
      "",
      "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8" },
};

const hkdf_vector hkdf_sha512_vectors[] = {
    { "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
      "000102030405060708090a0b0c",
      "f0f1f2f3f4f5f6f7f8f9",
      "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb" },
    { "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
      "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
      "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
      "ce6c97192805b346e6161e821ed165673b84f400a2b514b2fe23d84cd189ddf1b695b48cbd1c8388441137b3ce28f16aa64ba33ba466b24df6cfcb021ecff235f6a2056ce3af1de44d572097a8505d9e7a93" },
    { "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
      "",
      "",
      "f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90fff22d04836d0e2343bac" },
    { "0b0b0b0b0b0b0b0b0b0b0b",
      "000102030405060708090a0b0c",
      "f0f1f2f3f4f5f6f7f8f9",
      "7413e8997e020610fbf6823f2ce14bff01875db1ca55f68cfcf3954dc8aff53559bd5e3028b080f7c068" },
    { "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
      "",
      "",
      "1407d46013d98bc6decefcfee55f0f90b0c7f63d68eb1a80eaf07e953cfc0a3a5240a155d6e4daa965bb" },
};

const hkdf_vector hkdf_extract_sha1_vectors[] = {
    { "0b0b0b0b0b0b0b0b0b0b0b",
      "000102030405060708090a0b0c",
      "",
      "9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243" },
    { "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
      "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
      "",
      "8adae09a2a307059478d309b26c4115a224cfaf6" },
    { "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
      "",
      "",
      "da8c8a73c7fa77288ec6f5e7c297786aa0d32d01" },
    { "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
      "",
      "",
      "2adccada18779e7c2077ad2eb19d3f3e731385dd" },
};

const hkdf_vector hkdf_extract_sha256_vectors[] = {
    { "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
      "000102030405060708090a0b0c",
      "",
      "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5" },
    { "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
      "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
      "",
      "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244" },
    { "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
      "",
      "",
      "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04" },
};

const hkdf_vector hkdf_extract_sha512_vectors[] = {
    { "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
      "000102030405060708090a0b0c",
      "",
      "665799823737ded04a88e47e54a5890bb2c3d247c7a4254a8e61350723590a26c36238127d8661b88cf80ef802d57e2f7cebcf1e00e083848be19929c61b4237" },
    { "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
      "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
      "",
      "35672542907d4e142c00e84499e74e1de08be86535f924e022804ad775dde27ec86cd1e5b7d178c74489bdbeb30712beb82d4f97416c5a94ea81ebdf3e629e4a" },
    { "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
      "",
      "",
      "fd200c4987ac491313bd4a2a13287121247239e11c9ef82802044b66ef357e5b194498d0682611382348572a7b1611de54764094286320578a863f36562b0df6" },
    { "0b0b0b0b0b0b0b0b0b0b0b",
      "000102030405060708090a0b0c",
      "",
      "67409c9cac28b52ee9fad91c2fda999f7ca22e3434f0ae772863836568ad6a7f10cf113bfddd560129a594a8f52385c2d661d785d29ce93a11400c920683181d" },
    { "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
      "",
      "",
      "5346b376bf3aa9f84f8f6ed5b1c4f489172e244dac303d12f68ecc766ea600aa88495e7fb605803122fa136924a840b1f0719d2d5f68e29b242299d758ed680c" },
};

const hkdf_vector hkdf_expand_sha1_vectors[] = {
    { "9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243",
      "",
      "f0f1f2f3f4f5f6f7f8f9",
      "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896" },
    { "8adae09a2a307059478d309b26c4115a224cfaf6",
      "",
      "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
      "0bd770a74d1160f7c9f12cd5912a06ebff6adcae899d92191fe4305673ba2ffe8fa3f1a4e5ad79f3f334b3b202b2173c486ea37ce3d397ed034c7f9dfeb15c5e927336d0441f4c4300e2cff0d0900b52d3b4" },
    { "da8c8a73c7fa77288ec6f5e7c297786aa0d32d01",
      "",
      "",
      "0ac1af7002b3d761d1e55298da9d0506b9ae52057220a306e07b6b87e8df21d0ea00033de03984d34918" },
    { "2adccada18779e7c2077ad2eb19d3f3e731385dd",
      "",
      "",
      "2c91117204d745f3500d636a62f64f0ab3bae548aa53d423b0d1f27ebba6f5e5673a081d70cce7acfc48" },
};

const hkdf_vector hkdf_expand_sha256_vectors[] = {
    { "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
      "",
      "f0f1f2f3f4f5f6f7f8f9",
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" },
    { "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
      "",
      "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
      "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87" },
    { "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
      "",
      "",
      "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8" },
};

const hkdf_vector hkdf_expand_sha512_vectors[] = {
    { "665799823737ded04a88e47e54a5890bb2c3d247c7a4254a8e61350723590a26c36238127d8661b88cf80ef802d57e2f7cebcf1e00e083848be19929c61b4237",
      "",
      "f0f1f2f3f4f5f6f7f8f9",
      "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb" },
    { "35672542907d4e142c00e84499e74e1de08be86535f924e022804ad775dde27ec86cd1e5b7d178c74489bdbeb30712beb82d4f97416c5a94ea81ebdf3e629e4a",
      "",
      "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
      "ce6c97192805b346e6161e821ed165673b84f400a2b514b2fe23d84cd189ddf1b695b48cbd1c8388441137b3ce28f16aa64ba33ba466b24df6cfcb021ecff235f6a2056ce3af1de44d572097a8505d9e7a93" },
    { "fd200c4987ac491313bd4a2a13287121247239e11c9ef82802044b66ef357e5b194498d0682611382348572a7b1611de54764094286320578a863f36562b0df6",
      "",
      "",
      "f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90fff22d04836d0e2343bac" },
    { "67409c9cac28b52ee9fad91c2fda999f7ca22e3434f0ae772863836568ad6a7f10cf113bfddd560129a594a8f52385c2d661d785d29ce93a11400c920683181d",
      "",
      "f0f1f2f3f4f5f6f7f8f9",
      "7413e8997e020610fbf6823f2ce14bff01875db1ca55f68cfcf3954dc8aff53559bd5e3028b080f7c068" },
    { "5346b376bf3aa9f84f8f6ed5b1c4f489172e244dac303d12f68ecc766ea600aa88495e7fb605803122fa136924a840b1f0719d2d5f68e29b242299d758ed680c",
      "",
      "",
      "1407d46013d98bc6decefcfee55f0f90b0c7f63d68eb1a80eaf07e953cfc0a3a5240a155d6e4daa965bb" },
};

template <typename HashT, size_t N>
void check_pbkdf2(HashT const& hash, const pbkdf2_vector (&vs)[N], const char* name)
{
    for (auto const& v : vs) {
        SCOPED_TRACE(std::string{ name } + " salt=" + v.salt);
        auto password = from_hex(v.password);
        auto salt = from_hex(v.salt);
        const size_t size = std::string_view{ v.out }.size() / 2;
        DATAFORGE_TEST(int8 | pbkdf2(hash, salt, v.iterations, size) | base16l, password, std::string_view{ v.out });
        EXPECT_EQ(to_hex(pbkdf2(hash, password, salt, v.iterations, size)), v.out);
    }
}

enum class hkdf_kind { full, extract, expand };

template <typename HashT, size_t N>
void check_hkdf(HashT const& hash, const hkdf_vector (&vs)[N], hkdf_kind kind, const char* name)
{
    for (auto const& v : vs) {
        SCOPED_TRACE(std::string{ name } + " secret=" + v.secret);
        auto secret = from_hex(v.secret);
        auto salt = from_hex(v.salt);
        auto info = from_hex(v.info);
        const size_t size = std::string_view{ v.out }.size() / 2;
        const std::string_view out{ v.out };
        switch (kind) {
        case hkdf_kind::full:
            DATAFORGE_TEST(int8 | hkdf(hash, salt, info, size) | base16l, secret, out);
            EXPECT_EQ(to_hex(hkdf(hash, secret, salt, info, size)), out);
            break;
        case hkdf_kind::extract:
            DATAFORGE_TEST(int8 | hkdf_extract(hash, salt) | base16l, secret, out);
            EXPECT_EQ(to_hex(hkdf_extract(hash, secret, salt)), out);
            break;
        case hkdf_kind::expand:
            DATAFORGE_TEST(int8 | hkdf_expand(hash, info, size) | base16l, secret, out);
            EXPECT_EQ(to_hex(hkdf_expand(hash, secret, info, size)), out);
            break;
        }
    }
}

}

void pbkdf2_test()
{
    check_pbkdf2(sha1, pbkdf2_sha1_vectors, "PBKDF2-HMAC-SHA-1");
    check_pbkdf2(sha256, pbkdf2_sha256_vectors, "PBKDF2-HMAC-SHA-256");
    check_pbkdf2(sha384, pbkdf2_sha384_vectors, "PBKDF2-HMAC-SHA-384");
    check_pbkdf2(sha512, pbkdf2_sha512_vectors, "PBKDF2-HMAC-SHA-512");

    // RFC 6070 (PBKDF2-HMAC-SHA-1; the 16777216-iteration vector is left out for time)
    DATAFORGE_TEST(int8 | pbkdf2(sha1, "salt"sv, 1, 20) | base16l, "password"sv, "0c60c80f961f0e71f3a9b524af6012062fe037a6"sv);
    DATAFORGE_TEST(int8 | pbkdf2(sha1, "salt"sv, 2, 20) | base16l, "password"sv, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"sv);
    DATAFORGE_TEST(int8 | pbkdf2(sha1, "salt"sv, 4096, 20) | base16l, "password"sv, "4b007901b765489abead49d926f721d065a429c1"sv);
    DATAFORGE_TEST(int8 | pbkdf2(sha1, "saltSALTsaltSALTsaltSALTsaltSALTsalt"sv, 4096, 25) | base16l, "passwordPASSWORDpassword"sv,
        "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"sv);
    DATAFORGE_TEST(int8 | pbkdf2(sha1, "sa\0lt"sv, 4096, 16) | base16l, "pass\0word"sv, "56fa6aa75548099dcc37d7f03425e0c3"sv);

    // RFC 7914 section 11 (PBKDF2-HMAC-SHA-256)
    DATAFORGE_TEST(int8 | pbkdf2(sha256, "salt"sv, 1, 64) | base16l, "passwd"sv,
        "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
        "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"sv);
    EXPECT_EQ(to_hex(pbkdf2(sha256, "Password"sv, "NaCl"sv, 80000, 64)),
        "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
        "a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d");

    // any hash: the key over several blocks equals the blocks computed one by one (T_i from INT(i))
    {
        auto k = pbkdf2(sha3_256, "pw"sv, "salt"sv, 3, 100);
        ASSERT_EQ(k.size(), 100u);
        EXPECT_EQ(to_hex(std::span{ k }.first(32)), to_hex(pbkdf2(sha3_256, "pw"sv, "salt"sv, 3, 32)));
        EXPECT_EQ(to_hex(std::span{ k }.first(7)), to_hex(pbkdf2(sha3_256, "pw"sv, "salt"sv, 3, 7)));
        DATAFORGE_TEST(int8 | pbkdf2(streebog512, "salt"sv, 2, 70) | base16l, "pw"sv,
            std::string_view{ to_hex(pbkdf2(streebog512, "pw"sv, "salt"sv, 2, 70)) });
    }

    // the password in pieces, and two passwords through one converter
    {
        std::vector<unsigned char> pw(100);
        for (size_t i = 0; i < pw.size(); ++i) pw[i] = static_cast<unsigned char>(i * 3);
        auto expected = to_hex(pbkdf2(sha256, pw, "salt"sv, 10, 40));
        for (size_t chunk : { 1, 7, 64, 100 }) {
            EXPECT_EQ(push_chunked(int8 | pbkdf2(sha256, "salt"sv, 10, 40), pw, chunk), expected) << "chunk " << chunk;
        }
        std::vector<unsigned char> out;
        quark_push_iterator it{ int8 | pbkdf2(sha256, "salt"sv, 10, 16), std::back_inserter(out) };
        (it << "password"sv).finish();
        (it << "other"sv).finish();
        EXPECT_EQ(to_hex(out), to_hex(pbkdf2(sha256, "password"sv, "salt"sv, 10, 16)) + to_hex(pbkdf2(sha256, "other"sv, "salt"sv, 10, 16)));
    }

    // a derived key, then the cipher with it
    {
        auto key = pbkdf2(sha256, "correct horse battery staple"sv, "salt"sv, 1000, 32);
        std::vector<unsigned char> iv(16, 0);
        std::string ct;
        (quark_push_iterator{ int8 | aes(128, key, cbc(iv, padding_type::pkcs)) / int8 | base16l, std::back_inserter(ct) } << "secret"sv).finish();
        std::string pt;
        (quark_push_iterator{ base16l | int8 / aes(128, key, cbc(iv, padding_type::pkcs)) | int8, std::back_inserter(pt) } << ct).finish();
        EXPECT_EQ(pt, "secret");
    }

    // errors
    EXPECT_THROW_PREFIX((void)pbkdf2(sha256, "pw"sv, "salt"sv, 0, 32), "pbkdf2: the iteration count must be at least 1");
    EXPECT_THROW_PREFIX((void)pbkdf2(sha256, "pw"sv, "salt"sv, 1, 0), "pbkdf2: the key size must be positive");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | pbkdf2(sha256, "salt"sv, 0, 32), from_hex("00"), 1), "pbkdf2: the iteration count must be at least 1");
    pull_expect_error(int8 | pbkdf2(sha256, "salt"sv, 1, 0), from_hex("00"), "pbkdf2: the key size must be positive");
    if constexpr (sizeof(size_t) > 4) {
        EXPECT_THROW_PREFIX((void)push_chunked(int8 | pbkdf2(sha1, "salt"sv, 1, size_t{ 0xffffffff } * 20), from_hex("00"), 1), "pbkdf2: the key is too long");
    }
}

// Botan src/tests/data/kdf/kdf2.vec: KDF2 = Hash(secret || counter || salt), the counter from 1
struct kdf2_vector { bool sha256; std::string_view secret, info, out; };
const kdf2_vector kdf2_vectors[] = {
    { false, "fd7a43ea8a443c580c0de618ecc013704505eff8b5a4a9", "bf0b2ecd1724a348211d8c0ca7", "79" },
    { false, "26e7cf534daf8f9243c5ce3297d807d1c6b4f0cab16ab5ced3c737", "8ad8f6", "4a" },
    { false, "1ec869f1476b8c7c537e8b1ac4411a10332a7dd06645c835ebbb3cefd570a9", "f338", "f04dcd7617d96283e463511a1a9313006eb6bd4e" },
    { false, "ca7c0f8c3ffa87a96e1b74ac8e6af594347bb40a", "", "744ab703f5bc082e59185f6d049d2d367db245c2" },
    { false, "0499b502fc8b5bafb0f4047e731d1f9fd8cd0d8881", "", "03c62280c894e103c680b13cd4b4ae740a5ef0c72547292f82dc6b1777f47d63ba9d1ea732dbf386" },
    { false, "032e45326fa859a72ec235acff929b15d1372e30b207255f0611b8f785d764374152e0ac009e509e7ba30cd2f1778e113b64e135cf4e2292c75efe5288edfda4", "", "0e6a26eb7b956ccb8b3bdc1ca975bc57c3989e8fbad31a224655d800c46954840ff32052cdf0d640562bdfadfa263cfccf3c52b29f2af4a1869959bc77f854cf15bd7a25192985a842dbff8e13efee5b7e7e55bbe4d389647c686a9a9ab3fb889b2d7767d3837eea4e0a2f04b53ca8f50fb31225c1be2d0126c8c7a4753b0807" },
    { true, "032e45326fa859a72ec235acff929b15d1372e30b207255f0611b8f785d764374152e0ac009e509e7ba30cd2f1778e113b64e135cf4e2292c75efe5288edfda4", "", "10a2403db42a8743cb989de86e668d168cbe6046e23ff26f741e87949a3bba1311ac179f819a3d18412e9eb45668f2923c087c1299005f8d5fd42ca257bc93e8fee0c5a0d2a8aa70185401fbbd99379ec76c663e9a29d0b70f3fe261a59cdc24875a60b4aacb1319fa11c3365a8b79a44669f26fba933d012db213d7e3b16349" },
    { true, "032e45326fa859a72ec235acff929b15d1372e30b207255f0611b8f785d764374152e0ac009e509e7ba30cd2f1778e113b64e135cf4e2292c75efe5288edfda4", "", "10a2403db42a8743cb989de86e668d168cbe6046e23ff26f741e87949a3bba1311ac179f819a3d18412e9eb45668f2923c087c1299005f8d5fd42ca257bc93e8fee0c5a0d2a8aa70185401fbbd99379ec76c663e9a29d0b70f3fe261a59cdc24875a60b4aacb1319fa11c3365a8b79a44669f26fba933d012db213d7e3b16349" },
    { true, "032e45326fa859a72ec235acff929b15d1372e30b207255f0611b8f785d764374152e0ac009e509e7ba30cd2f1778e113b64e135cf4e2292c75efe5288edfda4", "", "10a2403db42a8743cb989de86e668d168cbe6046e23ff26f741e87949a3bba1311ac179f819a3d18412e9eb45668f2923c087c1299005f8d5fd42ca257bc93e8fee0c5a0d2a8aa70185401fbbd99379ec76c663e9a29d0b70f3fe261a59cdc24875a60b4aacb1319fa11c3365a8b79a44669f26fba933d012db213d7e3b16349" },
};

void hkdf_test()
{
    check_hkdf(sha1, hkdf_sha1_vectors, hkdf_kind::full, "HKDF-SHA-1");
    check_hkdf(sha256, hkdf_sha256_vectors, hkdf_kind::full, "HKDF-SHA-256");
    check_hkdf(sha512, hkdf_sha512_vectors, hkdf_kind::full, "HKDF-SHA-512");
    check_hkdf(sha1, hkdf_extract_sha1_vectors, hkdf_kind::extract, "HKDF-Extract-SHA-1");
    check_hkdf(sha256, hkdf_extract_sha256_vectors, hkdf_kind::extract, "HKDF-Extract-SHA-256");
    check_hkdf(sha512, hkdf_extract_sha512_vectors, hkdf_kind::extract, "HKDF-Extract-SHA-512");
    check_hkdf(sha1, hkdf_expand_sha1_vectors, hkdf_kind::expand, "HKDF-Expand-SHA-1");
    check_hkdf(sha256, hkdf_expand_sha256_vectors, hkdf_kind::expand, "HKDF-Expand-SHA-256");
    check_hkdf(sha512, hkdf_expand_sha512_vectors, hkdf_kind::expand, "HKDF-Expand-SHA-512");

    // RFC 5869 A.1 written out: PRK and OKM
    {
        auto ikm = from_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        auto salt = from_hex("000102030405060708090a0b0c");
        auto info = from_hex("f0f1f2f3f4f5f6f7f8f9");
        auto prk = hkdf_extract(sha256, ikm, salt);
        EXPECT_EQ(to_hex(prk), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        EXPECT_EQ(to_hex(hkdf_expand(sha256, prk, info, 42)),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    }

    // KDF2 and KDF3 of ANSI X9.44
    for (auto const& v : kdf2_vectors) {
        const size_t n = v.out.size() / 2;
        if (v.sha256) EXPECT_EQ(to_hex(kdf2(sha256, from_hex(v.secret), n, from_hex(v.info))), v.out);
        else EXPECT_EQ(to_hex(kdf2(sha1, from_hex(v.secret), n, from_hex(v.info))), v.out);
    }
    // KDF3: RFC 9690 Appendix D (Z of 384 bytes) is in the RSA test; the definition written out here
    {
        const auto z = from_hex("00112233445566778899"), info = from_hex("abcdef");
        auto h = [&](std::string_view first) {
            std::vector<unsigned char> m = from_hex(first);
            m.insert(m.end(), z.begin(), z.end());
            m.insert(m.end(), info.begin(), info.end());
            return push_chunked(int8 | sha256, m, 64);
        };
        EXPECT_EQ(to_hex(kdf3(sha256, z, 40, info)), (h("00000001") + h("00000002")).substr(0, 80));
        EXPECT_EQ(to_hex(kdf2(sha256, z, 32)), push_chunked(int8 | sha256, from_hex("0011223344556677889900000001"), 64));
    }
    EXPECT_THROW_PREFIX((void)kdf2(sha256, "z"sv, 0), "kdf: the key size must be positive");

    // the longest key (255 digests), and one byte more
    EXPECT_EQ(hkdf(sha256, "ikm"sv, "salt"sv, "info"sv, 255 * 32).size(), 255u * 32);
    EXPECT_THROW_PREFIX((void)hkdf(sha256, "ikm"sv, "salt"sv, "info"sv, 255 * 32 + 1), "hkdf: the key is too long, 255 digests at most");
    EXPECT_THROW_PREFIX((void)hkdf_expand(sha256, "prk"sv, "info"sv, 0), "hkdf: the key size must be positive");
    pull_expect_error(int8 | hkdf(sha256, "salt"sv, "info"sv, 255 * 32 + 1), from_hex("00"), "hkdf: the key is too long");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | hkdf_expand(sha256, "info"sv, 0), from_hex("00"), 1), "hkdf: the key size must be positive");

    // another hash; IKM in pieces; two secrets through one converter
    {
        std::vector<unsigned char> ikm(77);
        for (size_t i = 0; i < ikm.size(); ++i) ikm[i] = static_cast<unsigned char>(i ^ 0x5a);
        auto expected = to_hex(hkdf(sha3_512, ikm, "salt"sv, "info"sv, 200));
        for (size_t chunk : { 1, 13, 77 }) {
            EXPECT_EQ(push_chunked(int8 | hkdf(sha3_512, "salt"sv, "info"sv, 200), ikm, chunk), expected) << "chunk " << chunk;
        }
        std::vector<unsigned char> out;
        quark_push_iterator it{ int8 | hkdf(sha256, "salt"sv, "info"sv, 10), std::back_inserter(out) };
        (it << "a"sv).finish();
        (it << "b"sv).finish();
        EXPECT_EQ(to_hex(out), to_hex(hkdf(sha256, "a"sv, "salt"sv, "info"sv, 10)) + to_hex(hkdf(sha256, "b"sv, "salt"sv, "info"sv, 10)));
    }
}


// KDF_GOSTR3411_2012_256 and KDF_TREE_GOSTR3411_2012_256 (RFC 7836 A.1.1), KExp15 / KImp15 (R 1323565.1.017-2018
// example for Magma, as in gost-engine test_tls12additional.c)
void gost_kdf_test()
{
    const auto k = from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto label = from_hex("26bdb878"), seed = from_hex("af21434145656378");
    EXPECT_EQ(to_hex(kdf_gostr3411_2012_256(k, label, seed)), "a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9");
    EXPECT_EQ(to_hex(kdf_tree_gostr3411_2012_256(k, label, seed, 64)),
        "22b6837845c6bef65ea71672b265831086d3c76aebe6dae91cad51d83f79d16b074c9330599d7f8d712fca54392f4ddde93751206b3584c8f43f9e6dc51531f9");
    EXPECT_EQ(to_hex(kdf_tree_gostr3411_2012_256(k, label, seed, 32)), to_hex(kdf_gostr3411_2012_256(k, label, seed)));
    EXPECT_NE(to_hex(kdf_tree_gostr3411_2012_256(k, label, seed, 64, 2)), to_hex(kdf_tree_gostr3411_2012_256(k, label, seed, 64, 1)));
    EXPECT_EQ(kdf_tree_gostr3411_2012_256(k, label, seed, 40).size(), 40u);
    EXPECT_THROW_PREFIX((void)kdf_tree_gostr3411_2012_256(k, label, seed, 0), "kdf_tree: the key size must be positive");
    EXPECT_THROW_PREFIX((void)kdf_tree_gostr3411_2012_256(k, label, seed, 32, 5), "kdf_tree: the counter size must be 1 to 4 bytes");
    EXPECT_THROW_PREFIX((void)kdf_tree_gostr3411_2012_256(k, label, seed, 256 * 32, 1), "kdf_tree: the key is too long for the counter");

    const auto key = from_hex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef");
    const auto k_enc = from_hex("202122232425262728292a2b2c2d2e2f38393a3b3c3d3e3f3031323334353637");
    const auto k_mac = from_hex("08090a0b0c0d0e0f0001020304050607101112131415161718191a1b1c1d1e1f");
    const auto iv4 = from_hex("67bed654");
    const auto exported = kexp15(gost_kexp_cipher::magma, key, k_enc, k_mac, iv4);
    EXPECT_EQ(to_hex(exported), "cfd5a12d5b81b6e1e99c916d07900c6ac12703fb3abded55567bf3742c899c755dafe7b42e3a8bd9");
    EXPECT_EQ(kimp15(gost_kexp_cipher::magma, exported, k_enc, k_mac, iv4), key);
    // Kuznyechik: the key and a 16-byte MAC
    const auto iv8 = from_hex("0123456789abcdef");
    const auto ek = kexp15(gost_kexp_cipher::kuznyechik, key, k_enc, k_mac, iv8);
    EXPECT_EQ(ek.size(), 48u);
    EXPECT_EQ(kimp15(gost_kexp_cipher::kuznyechik, ek, k_enc, k_mac, iv8), key);
    auto bad = ek;
    bad[40] ^= 1;
    EXPECT_THROW_PREFIX((void)kimp15(gost_kexp_cipher::kuznyechik, bad, k_enc, k_mac, iv8), "kimp15: integrity check failed");
    EXPECT_THROW_PREFIX((void)kimp15(gost_kexp_cipher::magma, exported, k_mac, k_enc, iv4), "kimp15: integrity check failed");
    EXPECT_THROW_PREFIX((void)kexp15(gost_kexp_cipher::kuznyechik, key, k_enc, k_mac, iv4), "kexp15: wrong IV size, 8 bytes expected");
    EXPECT_THROW_PREFIX((void)kexp15(gost_kexp_cipher::magma, key, std::span{ k_enc }.first(16), k_mac, iv4), "kexp15: the keys must be 32 bytes");
    EXPECT_THROW_PREFIX((void)kimp15(gost_kexp_cipher::magma, std::span{ exported }.first(8), k_enc, k_mac, iv4), "kimp15: the exported key is too short");
}

}

#endif
