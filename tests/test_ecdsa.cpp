/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// ECDSA and ECDH: P-256, P-384, P-521, secp256k1, brainpoolP256r1 / P384r1 / P512r1
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/hashes/sha1.hpp"
#include "dataforge/hashes/sha2.hpp"
#include "dataforge/pubkey/ecdsa.hpp"
#include "dataforge/pubkey/keys.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

namespace {

enum class ec_curve_id { p256, p384, p521, secp256k1, brainpool_p256r1, brainpool_p384r1, brainpool_p512r1 };

// calls f with the curve tag
template <typename F>
void with_curve(ec_curve_id id, F&& f)
{
    switch (id) {
    case ec_curve_id::p256: f(ec_p256); break;
    case ec_curve_id::p384: f(ec_p384); break;
    case ec_curve_id::p521: f(ec_p521); break;
    case ec_curve_id::secp256k1: f(ec_secp256k1); break;
    case ec_curve_id::brainpool_p256r1: f(ec_brainpool_p256r1); break;
    case ec_curve_id::brainpool_p384r1: f(ec_brainpool_p384r1); break;
    case ec_curve_id::brainpool_p512r1: f(ec_brainpool_p512r1); break;
    }
}

// calls f with the hash quark of the name
template <typename F>
void with_hash(std::string_view name, F&& f)
{
    if (name == "SHA-1" || name == "sha1") f(sha1);
    else if (name == "SHA-224" || name == "sha224") f(sha224);
    else if (name == "SHA-256" || name == "sha256") f(sha256);
    else if (name == "SHA-384" || name == "sha384") f(sha384);
    else if (name == "SHA-512" || name == "sha512") f(sha512);
    else ADD_FAILURE() << "unknown hash " << name;
}

struct ecdsa_rfc_key { const char* x; const char* u; };
struct ecdsa_rfc_sig { const char* hash; const char* msg; const char* rs; };
struct ecdsa_ref_vector { ec_curve_id curve; const char* hash; const char* x; const char* u; const char* msg; const char* rs; };
struct ec_ossl_vector { ec_curve_id curve; const char* da; const char* pa; const char* pb; const char* shared; const char* msg; const char* sig; };

// RFC 6979 A.2.5 - A.2.7: the key, U, and the signatures r || s of "sample" and "test"
// RFC 6979 A.2.4 (P-224)
const ecdsa_rfc_key p224_rfc_key{ "f220266e1105bfe3083e03ec7a3a654651f45e37167e88600bf257c1",
    "0400cf08da5ad719e42707fa431292dea11244d64fc51610d94b130d6ceeab6f3debe455e3dbf85416f7030cbd94f34f2d6f232c69f3c1385a" };
const ecdsa_rfc_sig p224_rfc_sigs[] = {
    { "SHA-1", "sample", "22226f9d40a96e19c4a301ce5b74b115303c0f3a4fd30fc257fb57ac66d1cdd83e3af75605dd6e2feff196d30aa7ed7a2edf7af475403d69" },
    { "SHA-224", "sample", "1cdfe6662dde1e4a1ec4cdedf6a1f5a2fb7fbd9145c12113e6abfd3ea6694fd7718a21053f225d3f46197ca699d45006c06f871808f43ebc" },
    { "SHA-256", "sample", "61aa3da010e8e8406c656bc477a7a7189895e7e840cdfe8ff42307babc814050dab5d23770879494f9e0a680dc1af7161991bde692b10101" },
    { "SHA-384", "sample", "0b115e5e36f0f9ec81f1325a5952878d745e19d7bb3eabfaba77e953830f34ccdfe826ccfdc81eb4129772e20e122348a2bbd889a1b1af1d" },
    { "SHA-512", "sample", "074bd1d979d5f32bf958ddc61e4fb4872adcafeb2256497cdac30397a4ceca196c3d5a1ff31027b33185dc8ee43f288b21ab342e5d8eb084" },
    { "SHA-1", "test", "deaa646ec2af2ea8ad53ed66b2e2ddaa49a12efd8356561451f3e21c95987796f6cf2062ab8135271de56ae55366c045f6d9593f53787bd2" },
    { "SHA-224", "test", "c441ce8e261ded634e4cf84910e4c5d1d22c5cf3b732bb204dbef019902f42847a63bdc5f6046ada114953120f99442d76510150f372a3f4" },
    { "SHA-256", "test", "ad04dde87b84747a243a631ea47a1ba6d1faa059149ad2440de6fba6178d49b1ae90e3d8b629be3db5683915f4e8c99fdf6e666cf37adcfd" },
    { "SHA-384", "test", "389b92682e399b26518a95506b52c03bc9379a9dadf3391a21fb0ea4414a718ed3249ff6dbc5b50c27f71f01f070944da22ab1f78f559aab" },
    { "SHA-512", "test", "049f050477c5add858cac56208394b5a55baebbe887fdf765047c17c077eb13e7005929cefa3cd0403c7cdcc077adf4e44f3c41b2f60ecff" },
};
// OpenSSL 3.5: P-224 keys (compressed and uncompressed public keys: p = 1 mod 4) and DER signatures of "sample" (SHA-256)
struct p224_ossl { std::string_view compressed, uncompressed, sig; };
const p224_ossl p224_ossl_keys[] = {
    { "03f2efe7ed4c7423ca235fe5d4f13c05a5b332602311c98603002092ba", "04f2efe7ed4c7423ca235fe5d4f13c05a5b332602311c98603002092baae515f8e3ecb0e232f21e4d374d6399159fe251f05b8e482f2aa50d5", "303d021c7762fabb3686fdf21f74e99f1400fb78caea5bf63ac66a776b51d591021d00a0ed8c4f759a614e482ffd04045c24215335041be23e156af7b9e59c" },
    { "03050351d77693f42e0865e6595b0bda5b5b151b19e6647d3e380418e9", "04050351d77693f42e0865e6595b0bda5b5b151b19e6647d3e380418e9e4d77222936aa545c385e677973959b42ecf0d8f8e5b08ac3fab5a15", "303c021c776e1689cbd0c73cbb3545c71323571f292089783dba7bf8f5f2876e021c76e7750caf0806306d347cd544625a8d29c70ed635d731da169fffab" },
    { "02a974ceb444eb08d98d013e1a7ab41a6bad52bfdb82cc00cbd0d15d61", "04a974ceb444eb08d98d013e1a7ab41a6bad52bfdb82cc00cbd0d15d61e03676cbc7ddd6999c8da0440bc5574e65fc9271b85d7070ee71a24c", "303c021c6297544674118ce443c95e5ca8f16f6412c82f58689f3233b1d1abfd021c10364259f531889e64bb296cff2f92332ce4a39e4649848883b292a2" },
    { "021f93a5b809d3339e1c0728058bbf97683dbf025d20d7de687231e52b", "041f93a5b809d3339e1c0728058bbf97683dbf025d20d7de687231e52b2a53de9932ae2a8e4f231cd06d5c2c254349a3af206d35159768ea92", "303d021d00ce0f3d6891a9ee12a51cecf39ede4019690564b0a2a6b066193c0fb0021c78cd844c9c613cc492d9f22421e90fca1d9b9f30f469723c71ef7654" },
};
const ecdsa_rfc_key p256_rfc_key{ "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299" };
const ecdsa_rfc_sig p256_rfc_sigs[] = {
    { "SHA-1", "sample", "61340c88c3aaebeb4f6d667f672ca9759a6ccaa9fa8811313039ee4a35471d326d7f147dac089441bb2e2fe8f7a3fa264b9c475098fdcf6e00d7c996e1b8b7eb" },
    { "SHA-224", "sample", "53b2fff5d1752b2c689df257c04c40a587fababb3f6fc2702f1343af7ca9aa3fb9afb64fdc03dc1a131c7d2386d11e349f070aa432a4acc918bea988bf75c74c" },
    { "SHA-256", "sample", "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8" },
    { "SHA-384", "sample", "0eafea039b20e9b42309fb1d89e213057cbf973dc0cfc8f129edddc800ef77194861f0491e6998b9455193e34e7b0d284ddd7149a74b95b9261f13abde940954" },
    { "SHA-512", "sample", "8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f002362ab1adbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe" },
    { "SHA-1", "test", "0cbcc86fd6abd1d99e703e1ec50069ee5c0b4ba4b9ac60e409e8ec5910d81a8901b9d7b73dfaa60d5651ec4591a0136f87653e0fd780c3b1bc872ffdeae479b1" },
    { "SHA-224", "test", "c37edb6f0ae79d47c3c27e962fa269bb4f441770357e114ee511f662ec34a692c820053a05791e521fcaad6042d40aea1d6b1a540138558f47d0719800e18f2d" },
    { "SHA-256", "test", "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083" },
    { "SHA-384", "test", "83910e8b48bb0c74244ebdf7f07a1c5413d61472bd941ef3920e623fbccebeb68ddbec54cf8cd5874883841d712142a56a8d0f218f5003cb0296b6b509619f2c" },
    { "SHA-512", "test", "461d93f31b6540894788fd206c07cfa0cc35f46fa3c91816fff1040ad1581a0439af9f15de0db8d97e72719c74820d304ce5226e32dedae67519e840d1194e55" },
};

const ecdsa_rfc_key p384_rfc_key{ "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
    "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc138015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720" };
const ecdsa_rfc_sig p384_rfc_sigs[] = {
    { "SHA-1", "sample", "ec748d839243d6fbef4fc5c4859a7dffd7f3abddf72014540c16d73309834fa37b9ba002899f6fda3a4a9386790d4eb2a3bcfa947beef4732bf247ac17f71676cb31a847b9ff0cbc9c9ed4c1a5b3facf26f49ca031d4857570ccb5ca4424a443" },
    { "SHA-224", "sample", "42356e76b55a6d9b4631c865445dbe54e056d3b3431766d0509244793c3f9366450f76ee3de43f5a125333a6be0601229da0c81787064021e78df658f2fbb0b042bf304665db721f077a4298b095e4834c082c03d83028efbf93a3c23940ca8d" },
    { "SHA-256", "sample", "21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33bde1e888e63355d92fa2b3c36d8fb2cdf3aa443fb107745bf4bd77cb3891674632068a10ca67e3d45db2266fa7d1feebefdc63eccd1ac42ec0cb8668a4fa0ab0" },
    { "SHA-384", "sample", "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe4699ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8" },
    { "SHA-512", "sample", "ed0959d5880ab2d869ae7f6c2915c6d60f96507f9cb3e047c0046861da4a799cfe30f35cc900056d7c99cd7882433709512c8cceee3890a84058ce1e22dbc2198f42323ce8aca9135329f03c068e5112dc7cc3ef3446defceb01a45c2667fdd5" },
    { "SHA-1", "test", "4bc35d3a50ef4e30576f58cd96ce6bf638025ee624004a1f7789a8b8e43d0678acd9d29876daf46638645f7f404b11c7d5a6326c494ed3ff614703878961c0fde7b2c278f9a65fd8c4b7186201a2991695ba1c84541327e966fa7b50f7382282" },
    { "SHA-224", "test", "e8c9d0b6ea72a0e7837fea1d14a1a9557f29faa45d3e7ee888fc5bf954b5e62464a9a817c47ff78b8c11066b24080e7207041d4a7a0379ac7232ff72e6f77b6ddb8f09b16cce0ec3286b2bd43fa8c6141c53ea5abef0d8231077a04540a96b66" },
    { "SHA-256", "test", "6d6defac9ab64dabafe36c6bf510352a4cc27001263638e5b16d9bb51d451559f918eedaf2293be5b475cc8f0188636b2d46f3becbcc523d5f1a1256bf0c9b024d879ba9e838144c8ba6baeb4b53b47d51ab373f9845c0514eefb14024787265" },
    { "SHA-384", "test", "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023dbddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e06a739f040649a667bf3b828246baa5a5" },
    { "SHA-512", "test", "a0d5d090c9980faf3c2ce57b7ae951d31977dd11c775d314af55f76c676447d06fb6495cd21b4b6e340fc236584fb277976984e59b4c77b0e8e4460dca3d9f20e07b9bb1f63beefaf576f6b2e8b224634a2092cd3792e0159ad9cee37659c736" },
};

const ecdsa_rfc_key p521_rfc_key{ "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75caa896eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b83538",
    "0401894550d0785932e00eaa23b694f213f8c3121f86dc97a04e5a7167db4e5bcd371123d46e45db6b5d5370a7f20fb633155d38ffa16d2bd761dcac474b9a2f5023a400493101c962cd4d2fddf782285e64584139c2f91b47f87ff82354d6630f746a28a0db25741b5b34a828008b22acc23f924faafbd4d33f81ea66956dfeaa2bfdfcf5" };
const ecdsa_rfc_sig p521_rfc_sigs[] = {
    { "SHA-1", "sample", "00343b6ec45728975ea5cba6659bbb6062a5ff89eea58be3c80b619f322c87910fe092f7d45bb0f8eee01ed3f20babec079d202ae677b243ab40b5431d497c55d75d00e7b0e675a9b24413d448b8cc119d2bf7b2d2df032741c096634d6d65d0dbe3d5694625fb9e8104d3b842c1b0e2d0b98bea19341e8676aef66ae4eba3d5475d5d16" },
    { "SHA-224", "sample", "01776331cfcdf927d666e032e00cf776187bc9fdd8e69d0dabb4109ffe1b5e2a30715f4cc923a4a5e94d2503e9acfed92857b7f31d7152e0f8c00c15ff3d87e2ed2e0050cb5265417fe2320bbb5a122b8e1a32bd699089851128e360e620a30c7e17ba41a666af126ce100e5799b153b60528d5300d08489ca9178fb610a2006c254b41f" },
    { "SHA-256", "sample", "01511bb4d675114fe266fc4372b87682baecc01d3cc62cf2303c92b3526012659d16876e25c7c1e57648f23b73564d67f61c6f14d527d54972810421e7d87589e1a7004a171143a83163d6df460aaf61522695f207a58b95c0644d87e52aa1a347916e4f7a72930b1bc06dbe22ce3f58264afd23704cbb63b29b931f7de6c9d949a7ecfc" },
    { "SHA-384", "sample", "01ea842a0e17d2de4f92c15315c63ddf72685c18195c2bb95e572b9c5136ca4b4b576ad712a52be9730627d16054ba40cc0b8d3ff035b12ae75168397f5d50c6745101f21a3cee066e1961025fb048bd5fe2b7924d0cd797babe0a83b66f1e35eeaf5fde143fa85dc394a7dee766523393784484bdf3e00114a1c857cde1aa203db65d61" },
    { "SHA-512", "sample", "00c328fafcbd79dd77850370c46325d987cb525569fb63c5d3bc53950e6d4c5f174e25a1ee9017b5d450606add152b534931d7d4e8455cc91f9b15bf05ec36e377fa00617cce7cf5064806c467f678d3b4080d6f1cc50af26ca209417308281b68af282623eaa63e5b5c0723d8b8c37ff0777b1a20f8ccb1dccc43997f1ee0e44da4a67a" },
    { "SHA-1", "test", "013bad9f29abe20de37ebeb823c252ca0f63361284015a3bf430a46aaa80b87b0693f0694bd88afe4e661fc33b094cd3b7963bed5a727ed8bd6a3a202abe009d036701e9bb81ff7944ca409ad138dbbee228e1afcc0c890fc78ec8604639cb0dbdc90f717a99ead9d272855d00162ee9527567dd6a92cbd629805c0445282bbc916797ff" },
    { "SHA-224", "test", "01c7ed902e123e6815546065a2c4af977b22aa8eaddb68b2c1110e7ea44d42086bfe4a34b67ddc0e17e96536e358219b23a706c6a6e16ba77b65e1c595d43cae17fb0177336676304fcb343ce028b38e7b4fba76c1c1b277da18cad2a8478b2a9a9f5bec0f3ba04f35db3e4263569ec6aade8c92746e4c82f8299ae1b8f1739f8fd519a4" },
    { "SHA-256", "test", "000e871c4a14f993c6c7369501900c4bc1e9c7b0b4ba44e04868b30b41d8071042eb28c4c250411d0ce08cd197e4188ea4876f279f90b3d8d74a3c76e6f1e4656aa800cd52dbaa33b063c3a6cd8058a1fb0a46a4754b034fcc644766ca14da8ca5ca9fde00e88c1ad60ccba759025299079d7a427ec3cc5b619bfbc828e7769bcd694e86" },
    { "SHA-384", "test", "014bee21a18b6d8b3c93fab08d43e739707953244fdbe924fa926d76669e7ac8c89df62ed8975c2d8397a65a49dcc09f6b0ac62272741924d479354d74ff6075578c0133330865c067a0eaf72362a65e2d7bc4e461e8c8995c3b6226a21bd1aa78f0ed94fe536a0dca35534f0cd1510c41525d163fe9d74d134881e35141ed5e8e95b979" },
    { "SHA-512", "test", "013e99020abf5cee7525d16b69b229652ab6bdf2affcaef38773b4b7d08725f10cdb93482fdcc54edcee91eca4166b2a7c6265ef0ce2bd7051b7cef945babd47ee6d01fbd0013c674aa79cb39849527916ce301c66ea7ce8b80682786ad60f98f7e78a19ca69eff5c57400e3b3a0ad66ce0978214d13baf4e9ac60752f7b155e2de4dce3" },
};

// the reference implementation of RFC 6979 (checked against the vectors above) on the other curves
const ecdsa_ref_vector ecdsa_ref_vectors[] = {
    { ec_curve_id::secp256k1, "sha256", "9081e74075ffb40ea47431de61daac7b8f6b0384361b244d085a9a3848b4f59d",
        "0480a0fb090dcce1b42c0354cdbbc027d9ab7997645bc3de0d9e89ec323c4c648e55bad2fff6b5ab96736961e867257bb1279533f0de3bb474ad4accd9278943ed",
        "73616d706c65",
        "4b2c71074bb0c38d4cd66aaf6415e7932f61ac41799b0576b474ad05a27f7b95976bf3bb2948bd82dcb5dd38b117c0f198a1b3667e0401bf6f1600396e57ae23" },
    { ec_curve_id::secp256k1, "sha512", "8b076a3a0d5d66fdd54910958d01a797bb943c3dd0b2555c0dafbec49b55ecd1",
        "049d74cd3652e1c51e58a1918cea66f5fb741f7e8b9e0ca747caef3a847054034b1c8616d407e2609c598799e4b14929d4d43f4cd7186f3b6497c9305772aadd69",
        "6a5d671bfd54259e30e1a3b21e016962e98fa3418cbd9d91858bc7a8270d8b7ed1b8145caa96ec618465f565f23e457b6423832cc369bf1a7f678afb78b7baa5ea685771407576fb16a6fcc7bcf3477faa5cb2f50f834b3f8d90723e3dff94c0bba3cace",
        "68e56fdfdd3b07b8695265e8c69bf09fa7364d6e5590a22fc25152c9ef10fbf27ed0e6957fec8dfce15c5efee92c9cca4cd5b9bb1063c5cc34967c26954efa42" },
    { ec_curve_id::brainpool_p256r1, "sha256", "47028082cef9b3ffca8feb00ac4258b0cb1ff192b59a6c3d924cbed331089ade",
        "0410125727f546b106ba27a019a24db8acc25fcaa74c63e733e58822aad45c1fdf5a3e587f20c96a3f406c3bc40f670b57323137c35dffbe5696fbf4efd499249b",
        "73616d706c65",
        "311f760d2ea6bce8dad6188586d0aa04bbcbbb9e9b82409d78d1b4d8bdd13d9252668dcb246e2790d3702542d1ccd998c0f8e0236ea05e8be382801fc10dae75" },
    { ec_curve_id::brainpool_p256r1, "sha512", "5954f3ee7e1d425be0f50abc5d0455a7f397a6ad779b945da8b9a5a69b1ab055",
        "049498cf23c4e813943ff1120e4ca0dde06f93416a7a6ab95e7ee83a5ccfaf0a0208de3d267572a91a9da1632deaeffeeaae31daf79548221ed9b2b87f74e4c9a1",
        "066c89b2781da17d785232a7c8896b9185ef5b957d48021ae5b419b6428bfcb9b3416a0b92c7b5d29f8f6dc6dc278fdfd7776a55f32373c53002bbf30a3fc5034f9a430bf7aa18ee3286644b1fd12b68465af8d85c99de7228d3d9c4e5028d10084a692c",
        "8a53ee0c3606eb260742f523c9972445ea193bf8a93ce35776300f19be25fb7b6bc241b199c0211f507a374bb49161d314b0fa936276a6dabb92a55e326069ba" },
    { ec_curve_id::brainpool_p384r1, "sha256", "06668565e8a23e6af26d322cb262c033ecf9ab6edbb0748b1857fb65e7d52132e8c7a8bbf0ccee230c8cf3a48979f9be",
        "0425c81695c52dd7ec0397fa2fbc9392f861b928e7a1bb259878b8a54472d8e52d8d6b12e43aac02db81f8e2d3b22f3e537eecaa88f18b35eea8f3b5213e27c36411ae5c72e03b9d6a62413f3b9f252157d86d65f389e18b9c6e6e3aa32d63bd6d",
        "73616d706c65",
        "274961f914abf07f0585852f24cb43cdf1cb1390bc0da6d8050cf874d907bee8494a1ee9c6887ae78f03fd54b031406f0cbd413fd824dcd5da0fd4a467f4078d196a14da357106ab468ff06a106e551b4fa1a183b16aa06c297f6d4d828c62db" },
    { ec_curve_id::brainpool_p384r1, "sha512", "834ebbdd3997d1d1ab11822d395c609e17040439da4a8d07f72aa1974b4fcb6863f7a6f55ca3772416447c1105632efa",
        "0447e76c0b7e6ad58ebd1c192271a6cc04f91a998ac8940312be5e3d75c18cad2a1aafbea3f28387e946cd4c967b13fced4f8eb5990cbc7a2efeb8edd8bd7ab97eb0a73c7efcd7a55cb1b0867f238d917196fd135350141a8c378163027a7f0b06",
        "30eb2eaf4e4e4c06c742d32c1841d1e989999dd7a27580909521a1cdd05c23b67ab7150555dfb564653c83e578fb08657ee4aab72e14af3ef6610a0ce028aa4c24d5d2745f4926fdda8e14093b4647156c43b6efc1729b5f0622d2184e673610eda7cb67",
        "4822647a8eca1972f4e4d2d1a1768b106b7b5171508aca3f74a2177cc8d5bc220822576f8827cae56d6f5bd8fa014d7835524d2b777a33a99dce60988c8340c100b22d9c87b70f107e141ec9331a5b26a6c1cde59e5b1ab83664c2b74d5d8554" },
    { ec_curve_id::brainpool_p512r1, "sha256", "0c24e937f7bfe07c1b73c8ca368a44a98f767bf9740beec401465e37b8986e80152ec9e8e62fcc2915faa6a1589472a65806c4145bc746fc46d056a21127626a",
        "044930dfc320e0ba7c91f0ac7eec02e72257041aeb8187d6dd929a5102f871adf28a2ac4df3c4f88d894b78d51d19718cee14d05a6bae91864eaf281245776236e585eba75a2287ea72d9dcb3c959c6a463a8054251e685b7ca9e6133403df53f63809078dd12ee17b7cff4d8a58e1a2389c06363ec6ad9710660f735dd63e7768",
        "73616d706c65",
        "16a0960d30c141ddb2e1dfe59655e0c13760910bb025e7e9f5298d7e6af665e12f7f22f85dd19cb099632295ca86e49579738c29d23b9ddc1ef812f046ccba725ec0bb9c8cdef9f7275cfe6028bf0e7a98eca79fc09d77ba0f38340f303fac2913620da3fa2f1c1baa153dc04d5b739c5db1445df1a3814e392baa0508e7346e" },
    { ec_curve_id::brainpool_p512r1, "sha512", "8a70875af8b63a3a7e64bcdf2324b1a7f048c7232dade706201aee609a3902596f3d7a59ea1028c557fbfe3a5d2222b24f645ca9017a9cd63c0e205ca26e886f",
        "049a47d12fbce0a42095fb7e47e1bc3b6794e345ef7c7595c072aee3183c5e77b765bf003e23677f4c6f5e1f75cdb8823a99772fe7fa5350b797bd316237d66f506113994df448695416d14a59e10826b2f249d7d2bda6ac6ee9ea859913d33c1679ede210acc5882faa1b8e89482e975a95b72ebcb2dd8b70e915f638f073651e",
        "d609026c462af1b41dbef2055d8cb449fb3500bba2175ea3e589835ff590412f4cff82ab77794e38c09198997443d5b834920a0ef604a8c508aa12f1b048d1f89fb8fc5baabbcbc4fc1c27b84143e29859fdc4e9ded4bb2abae751e42c957cfdc5a86fa4",
        "623f3b93efc4a85e39e929e65d907e522c7777c9692dc82356b91ef24c413a90250cb5020836b388469dc79d3d928369d13791557c46ebf7f22a8078a8848fba4e11a6ca7146e611e3328925de646b114bb21c368c099c556db2a6535c733b7db5f639b9c93dddcd999b758cac0789ac3da4fb2bcbb37768708802b36f0aa471" },
    { ec_curve_id::p521, "sha256", "00932c7400bddbc8eca2510072c3b545cef7a319f6a6b72b7a7b8a35966f2af52ef6ef25c80d01d10b810d47d5bd6a95d83539cc22a6a739483d30b67456299c0d9b",
        "04019b904dd068d225efdd2dfa666ac2387e32d7257ed13ed394c7a375c20407c0ff2dd4604a3715d34ac2bb5a34ddf8917e2963c3fc04d0145dc0d12126d2838b21e5012e59863cba65590ee6342068581619e5f8f6ea7e849b89b2b5edde3fa2c8724eff4e4d3bf7a30e2edbc09a6511607482beb63ef69ca54feb677858cd652da2ed32",
        "73616d706c65",
        "007f668fee80821cd11582b65e907004a635e3208344016301b465d41f31518e191db99c523c192386349a5bd7e2a59e76ad56184ce38a6177b481c385ea1042188501876041051b5200dc0132011b0d64ebfe7bcd556635edcbdb15a3b58a762ef3211f46a05d0dd3ab7a929b0733ba9f3baef3b7dfc8a39752ad32af2f44c5fb8397c4" },
    { ec_curve_id::p521, "sha512", "0180615067801549dc7639348067a44291731d5d44a30e5976add8e7273f5f7c0d03ea772b47606dc67f261217ebeb65447338818bcc19948c4e82d38dec4c4b0e43",
        "04012a9d8b9e2bef5fe044ba7c32ea7a8c1bafe422fdc673244c6a83dadef8509e2afd49860ca95fb8c0dafa8507c85193d5e75fa7c011796f4eeafbe7f2e710f5e92300a64e94100d73474ed8cfb282d9455d9250068d1ee2a3d855d0f5d08de306a4a87f1bb21b4438147a8418c48e0d307226a81f20f8d4923efed31cbc7dfa884fe249",
        "ee95bc1eabd22aba113e89562669f848140185f8d2999ed5ab9fc6aa6f28512af8b69d7adcd8725b3659ac7e65780d9b1e3a3824c3214ef3232d4752880b6659ffd662a721164f77bf3c0c96279734a3edf7d342d27f5213620f4cfa855f4ab4c2ec10ed",
        "00672af4e5535c7259def220ecb48947072dd05ec0ad666f9c62c13a162350a8804a45a31db6de0a26b7a307788a4071c71bcde5d66583f05fe20150415381d0f45100c3889e8d66f0e54e605b503f195c18623e4a9f04287bc11f08b52dbe6cfec71a93a6f7b49fa4975e49503608187edf873e6ef3bba88e61b0d972510d9f8c4e5012" },
};

// OpenSSL 3.5: the keys of ecparam -genkey, pkeyutl -derive (a with b), dgst -sha256 -sign (a, DER, a random k)
const ec_ossl_vector ec_ossl_vectors[] = {
    { ec_curve_id::p256, "d0028525cf7e3c89b8805e4ad99c9c137588a06febf7b8f4b6069663fe4c85e4",
        "04652f78dd7e3b29d4ed22e55d915dbee9dd947cdb26eaeb48a57da88a37b72a8d11815f8fa37dab7516f0eb16d47427de4818463129b7ea7be7bc5dde0b95be36",
        "046a7924b0baaee26b11a731f309a31224714b7fab0aad928129611efcf9db33c97d36d998ec127c3cb2c5e341941d5119f1af654e82a3551573c1f7a32dee064f",
        "1ffe7a8067e4a26fa8b701b43b76eb72d444ffd633faa891c007a592bd60fc30",
        "2291d8cdc310411e7ec27378a661c935187c07e4d5636e9bc3c400b27244b8cd3a97f11ae651070506a68a02f0e161af37f86cb9078738c370f07e8d3b583bad38c275f34aed056ad6ea8eeca4",
        "30440220335041470ae32a4ef9758a0772db86c6d2d9c2888132fe2e88763458f40694ad022002a200090abc4aed0f4f4308fd0bd8579fda3c8f06ab37cca235d312b88e4d64" },
    { ec_curve_id::p384, "72aaa40ad4bd1ec7646d39dc1dcbe1b2792b8e2e44c630a0aa84125b424b919d7ca9c964e1ec9846a371d173bc54b404",
        "0402b2d31168d0b1fa3212e9a8d4e4c592c81376d7946e3a55cb20ab1b10de1ac6b9149cdd2f7c7077a6a1a538e44f0195c609267f030adc4b26c9597b61347510dace4907012002f8d2d450116d56a576b28600e78929012a420745d148fd3800",
        "04ade017a53053cb91e9a9d721c8ec6e9eb1501b24cbad405e8e5e0c1a8d8914d495e3cb1e452c244dd45f3b379e56684245161ea861a3ff4027cf8e731386baa88b75d9145967e08e6545b2df7cea160bd6a655dd72c9d13c34fd3dad8647d5fd",
        "1eb097aef53dc02e20e77682dd44b5cf88c9cb448cbdf61214ff35aec858b9ae2aef0e087ac657f5db007f1583358598",
        "192fa1feb9dc4b1ebe55e5b8f9b680eff76c81d4e9ab304d4896f9e17fd8f0816496da087a3ebecc676aaa2c5d8ce1b3c6acbc5f1670a9821bc72985d7645e7dbb07780b4eb4d9fb9d979464a5",
        "30660231008429479f4937a0f0a51d1d3ae6b42153ae05fa1efdd98632bcd9d3b8eb9f2a5979ef1bd0fc20b72c2c7116f9b8468fb5023100957d160baf2e747048963cb10b3eb6b9ef202129b2efd519f2cc62ead97b592b79bd622837469b8b6d8cd9040fc17840" },
    { ec_curve_id::p521, "01d74032bd0576118ef7659a5c09db2ef4598f9daffb2d6661e843532828e41622564d1b4ad8a1dddd93f7a23d164b3f0103ad9c66381bafc577d71aacdf53cb4350",
        "0401ef88f4fcbb2c4afd83c853ad46fd56493acc3a6b1d1ee3b9bc8afb2578d2ea894ab4b5752418bfa04823667d01eabd3054207d3871697dc04ef78a6f6b8078ca17000479927405b63c91c1f50e24a6519465a251635334c0db69ec65075896e556f4f8e262a4afa69e4584a8498b44bed2a1d5bb0cffe094d17b0f1397cb489d79b416",
        "0400d308abbb39bc75b53a3f3f09e0d92a4ea9226eecbcb0621fd0bce423c02758d99824eaeb1d3986890323e98d9638101193fe822d08eb26f4beaa8f5e125cc8a4a901d338f2377690e47369426b0453388e4c85af2f89e999be054cadc672eee4927c1d6451fc5e8acd8c8186ecec2d5cbf22a9801ffc6d3ebed471a53bfecaebfc7c92",
        "008adfabf4467d6168f7d0c8aad52d0ae52bbd3a9791d127f2f2bd663f08472391625fa7dbdfa41e9df7452dfb45099fa29e088c6d980c63821ea99923fb5b7e1010",
        "2b2b803afb03c5338aebdc8c3b678358f3d8935a75e844a88c9bf5ba0162c8dbd2f4e2f0bd83cf2184c78f346df30e7bde5d918d33f081697cd05b6a5800898a9fc99c54759907cd3aa22d8c95",
        "3081880242013a613bc3453e965188241407c101d2b87ef21a96eaba2b86c48d6be496374618ef05127b9f79d921cb52756361c203364845d3d8708cf77e047bfbb3f165e75a8b024200dadb6748b628e45dade2d0786a80dc37fc7d414fa88bc8f08e41cbbc0a4e2402a6dd5995bdc84f5334f79beb5e72069cd303de1c857a731f75979f303713f330c6" },
    { ec_curve_id::secp256k1, "d254f4168899b4783a3bb5651a5a031c3c6d76eaa46b02889be5d1cfe9306e40",
        "04eed0dc07285c3551e8f05cab44708921718f6434525ac44db71756c98adae6bbbec21761e0123d52dd99f406a18a320fc910bd3e45ef1fd8509cfe5aee6d9e5f",
        "043cc86def520cc119b00f4917534189706d5adbba3f9c9973e1f261036e1596a2e6f202203637fccb15821a3288b8b0d4e8dca17a4f5c84cc1b5e82263ed14565",
        "5c3af8e77acb2d239f46912409b14f65351b579dbba3e986d0963da8b75e3ead",
        "2edc17cc8dccd9d1ee4108d7f1ac1215de047303c1c1473f441ccc9f2f584a112a284187f32ba845a5b64b74b3527f791d064f62576bcb30421b40e6ba82fa35f79b6ed1f9053904652509b8f5",
        "3045022100bf2dd3dc66b39e1246d78a39ff160407a1514eff375b8913da39103691e02aeb0220736bdcea352f57de1833a372f998b9f0599bd8caa7e24bb8905c5efbaf1b369d" },
    { ec_curve_id::brainpool_p256r1, "a890cfb3261e11c92dfabd2b5cc0749aed2e89bcf4fb38857facc013f2a2eb6d",
        "0437d64921429501b6854756f002ccab6aae98a6afb624a3c66b320a325f1394c534a1a7b5a27736b9eaa95849195001929f8235addf9bcb7ce301659cb669a1e3",
        "046d9db0c377552eb405b2e00db7eb8f1651dbc6428a0d2f619c28a4b12bcf6ab04904c435b576c7b70b3ec0910512f60ec4e50635560386192ebd82596cb8e8c5",
        "7c03730ccfa319efd47f43dc1c78ebd25971dbca3afda5815da694f9c5a325eb",
        "2972b481ad6d8bd538faf9a1ccb184733986a60765ac93cd52a8a16d0fbc4c20f736e00c4e12db134feaf04cbe286a904021028fe0d90997d137f6e691752bd3dedef9c7b49f82096033581934",
        "304402203cf23ee703a1f4dc9239f76a499617d9b8d9924e5a4c4c30eb54feafa5f2433902205357eecbc46bd585d2cd0be854685b83b7657d5544fdd544adf1774d59b785de" },
    { ec_curve_id::brainpool_p384r1, "6526a2f5ac288a8bf7c4767c019b9c60edf57758a42661f06d151a123f2816a951cca2c823d716eaf984ee016549da28",
        "0407712cba1b2971a52eca08e898f7fcdc055c0c41dc2c946e07ebeb6941baacc7074a9aca4221b7dd175bfd2742ade2dd1469b05da627484961302b70b25158dd6a4985bfc7eb3a5670b39a02120be597163ffcd53b0ed2644f370254a976b36b",
        "0464274d37c617a7fbdd40c565f0f6f79d66332f8d62093ab123f2b9eb8facb600bf6330d70af513b8120a07d9d761c77620e2749affd111022d9b7b6400abf4410da836922618f3dd38b24ebdc18da9d82df511516254140ca1ef747169b9c2c8",
        "73406b01c51ead1d0de0e3ff48987f222ccce671d94a85d809fde0b582bca204c7db5e06dcad042df10c9a1c158bdcb7",
        "92ace56e97317e1af0aa634b817f04539cdf66e648042833db53cffc90c822566d3644ac18d661ee8c58eae1d6af887cc4fc883c10b90a15222b2ae9893644c2559981d7415e56571d4a3cdef1",
        "3064023012e7a58614f90b9597a94b0aadd8180cb3336225a49aa189163059a48115636bfad286d8924a769e417f43b8b9ba13d50230689d7b1bff288d9d15903890f14cdfe5a66fc32c6c974c827229a397b63890e0785d9da554fe07496ff2bf8932a051a5" },
    { ec_curve_id::brainpool_p512r1, "9dde99633c36e0ca6ec6d56ae9bdfa8cc3095eb82d865674b2a5489715e4ab30339d56d72ac3333526214deb3ab7f4062ba90ea5dfd0a64775b0ea8892276204",
        "0413f6da2231a5205670e7726d8027e171e79b8db012c666e3d385aed91b0e4905ddb0f56645759a96dcd7ad8d55fc00d198797678e68be654229fa7ddfc5c2e063dc4da9f9337a858b528a72101f2820972412bec7cacfa61a7bbfb17d6b383682b6d6c5a29b01c1edf900133f0df7f332b93bace98e0a06844716c49f7825ec5",
        "04072612d62e5c9bcf9cc3e5184be46761df8712e48b287de45d4d95f66919f8f29a18e8c6eaec2b29ca5c9181c0512046cd2571720ecb957ccc94d2cda5642b0d82bc1f7af6cb2bbdbd233885ac37091fdb91441982e57e972803848fc2c6d80e119915061322438eed5a5115513710299ad84e72ad6c5255102f54103b37a96f",
        "558932c12235fa80f299723f8df8d587f295e42d0000b39faaf70a68c52c43abf41e24c100361084613852ef2f8a59acfd9448cdd64528ba0a8fd589961a6a28",
        "9ac7f4b7e37d22948dc51a520a681261ddfdc925d420571d9d96c8ed6013928c399014f3445de44b9088ec1d75e5461bc90bd34b039dab0317691dd3e2ca0a303dc9fc966b291d732aae3d28be",
        "30818602410083f40cfd3a6ef4b2199d69935e79951a4575e5d555f106d3a48edd68c7f8d109230264efc48bede8959c9041d89e1a70e2b94c3ee57a9504fbc76c513467b72d0241009abd8c53de590a3afa047cb30d7c8c3a6050ce54927a8e6d10e0125ccec7a07a38b16ebcad05bbd0db2371bff84cc5458cb02733a6c75bff308d31d571526cd4" },
};


// a deterministic signature r || s: the quark (chunked), the function, the verification, both limb types
template <typename TagT, typename HashT>
void check_signature(TagT const& tag, HashT const& hash, std::vector<unsigned char> const& x, std::vector<unsigned char> const& u,
    std::vector<unsigned char> const& msg, std::string const& rs)
{
    using raw = std::integral_constant<ecdsa_signature_format, ecdsa_signature_format::raw>;
    EXPECT_EQ(push_chunked(int8 | ecdsa_sign(tag, x, hash, raw::value), msg, 5), rs);
    EXPECT_EQ(to_hex(ecdsa_sign_message(tag, x, msg, hash, raw::value)), rs);
    EXPECT_TRUE(ecdsa_verify_message(tag, u, msg, from_hex(rs), hash, raw::value));
    EXPECT_EQ(push_chunked(int8 | ecdsa_verify(tag, u, from_hex(rs), hash, raw::value), msg, 3), "");
    auto m2 = msg;
    m2.push_back(1);
    EXPECT_FALSE(ecdsa_verify_message(tag, u, m2, from_hex(rs), hash, raw::value));
    // DER
    const auto der = ecdsa_sign_message(tag, x, msg, hash);
    EXPECT_TRUE(ecdsa_verify_message(tag, u, msg, der, hash));
    EXPECT_FALSE(ecdsa_verify_message(tag, u, msg, der, hash, raw::value));
    // 32-bit limbs
    auto const& c32 = TagT::template curve<std::uint32_t>();
    using elem32 = typename std::remove_cvref_t<decltype(c32)>::elem;
    ecdsa_detail::hasher<cvt_start_quark_t<HashT>> h{ as_start(hash) };
    h.input(msg.data(), msg.size());
    const auto e = h.digest();
    const auto sig = ecdsa_detail::sign_digest(c32, as_start(hash), elem32::from_be(x.data(), x.size()), e, {});
    EXPECT_EQ(to_hex(ecdsa_detail::encode_signature(c32, sig, ecdsa_signature_format::raw)), rs);
    typename std::remove_cvref_t<decltype(c32)>::affine q;
    ASSERT_TRUE(c32.decode(q, u));
    EXPECT_TRUE(ecdsa_detail::verify_digest(c32, q, e, sig));
}

template <typename TagT>
void check_rfc(TagT const& tag, ecdsa_rfc_key const& key, std::span<const ecdsa_rfc_sig> sigs)
{
    const auto x = from_hex(key.x), u = from_hex(key.u);
    EXPECT_EQ(to_hex(ec_public_key(tag, x)), key.u);
    for (auto const& s : sigs) {
        SCOPED_TRACE(s.rs);
        const std::string_view m = s.msg;
        with_hash(s.hash, [&](auto const& hash) { check_signature(tag, hash, x, u, { m.begin(), m.end() }, s.rs); });
    }
}

}

void ecdsa_test()
{
    // RFC 6979
    check_rfc(ec_p224, p224_rfc_key, p224_rfc_sigs);
    for (auto const& k : p224_ossl_keys) {
        // the compressed point: the square root modulo p = 1 (mod 4) by Tonelli-Shanks
        const auto c = from_hex(k.compressed), u = from_hex(k.uncompressed);
        const std::vector<unsigned char> sample{ 's', 'a', 'm', 'p', 'l', 'e' };
        EXPECT_TRUE(ecdsa_verify_message(ec_p224, c, sample, from_hex(k.sig), sha256));
        EXPECT_TRUE(ecdsa_verify_message(ec_p224, u, sample, from_hex(k.sig), sha256));
        EXPECT_EQ(to_hex(public_key_from_der(ec_p224, public_key_to_der(ec_p224, c))), k.compressed); // the form is kept
    }
    check_rfc(ec_p256, p256_rfc_key, p256_rfc_sigs);
    check_rfc(ec_p384, p384_rfc_key, p384_rfc_sigs);
    check_rfc(ec_p521, p521_rfc_key, p521_rfc_sigs);
    // the other curves (the reference of RFC 6979)
    for (auto const& v : ecdsa_ref_vectors) {
        SCOPED_TRACE(v.rs);
        with_curve(v.curve, [&](auto const& tag) {
            EXPECT_EQ(to_hex(ec_public_key(tag, from_hex(v.x))), v.u);
            with_hash(v.hash, [&](auto const& hash) { check_signature(tag, hash, from_hex(v.x), from_hex(v.u), from_hex(v.msg), v.rs); });
        });
    }
    // OpenSSL: the public key, ECDH, the signature
    for (auto const& v : ec_ossl_vectors) {
        SCOPED_TRACE(v.sig);
        with_curve(v.curve, [&](auto const& tag) {
            const auto da = from_hex(v.da), pa = from_hex(v.pa), pb = from_hex(v.pb), msg = from_hex(v.msg), sig = from_hex(v.sig);
            EXPECT_EQ(to_hex(ec_public_key(tag, da)), v.pa);
            EXPECT_EQ(to_hex(ecdh(tag, da, pb)), v.shared);
            // a compressed and an x || y public key
            const auto pac = ec_public_key(tag, da, true);
            EXPECT_EQ(pac.size(), (pa.size() + 1) / 2);
            EXPECT_EQ(to_hex(std::span{ pac }.subspan(1)), to_hex(std::span{ pa }.subspan(1, pac.size() - 1)));
            EXPECT_TRUE(ecdsa_verify_message(tag, pa, msg, sig, sha256));
            EXPECT_TRUE(ecdsa_verify_message(tag, pac, msg, sig, sha256));
            EXPECT_TRUE(ecdsa_verify_message(tag, std::span{ pa }.subspan(1), msg, sig, sha256));
            EXPECT_EQ(push_chunked(int8 | ecdsa_verify(tag, pa, sig, sha256), msg, 10), "");
            // a random k: another signature each time, both verify
            const auto s1 = ecdsa_sign_message(tag, da, msg, sha256, ecdsa_signature_format::der, [](unsigned char* p, size_t n) {
                static std::mt19937 g{ 5 };
                for (size_t i = 0; i < n; ++i) p[i] = static_cast<unsigned char>(g());
            });
            EXPECT_TRUE(ecdsa_verify_message(tag, pac, msg, s1, sha256));
            EXPECT_NE(s1, ecdsa_sign_message(tag, da, msg, sha256));
            // the pull iterator
            std::vector<unsigned char> out;
            quark_pull_iterator it{ int8 | ecdsa_sign(tag, da, sha256), std::span<const unsigned char>{ msg } };
            for (auto sp = *it; !sp.empty(); sp = *(++it)) out.insert(out.end(), sp.begin(), sp.end());
            EXPECT_EQ(out, ecdsa_sign_message(tag, da, msg, sha256));
            // ECDH of random keys
            const auto k1 = ec_generate_private_key(tag), k2 = ec_generate_private_key(tag);
            EXPECT_EQ(ecdh(tag, k1, ec_public_key(tag, k2, true)), ecdh(tag, k2, ec_public_key(tag, k1)));
        });
    }

    // errors
    const auto& v = ec_ossl_vectors[0]; // P-256
    const auto da = from_hex(v.da), pa = from_hex(v.pa), msg = from_hex(v.msg), sig = from_hex(v.sig);
    const auto n = from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    EXPECT_THROW_PREFIX((void)ec_public_key(ec_p256, std::span{ da }.first(31)), "p256: wrong private key size, 32 bytes expected");
    EXPECT_THROW_PREFIX((void)ec_public_key(ec_p256, std::vector<unsigned char>(32)), "p256: wrong private key, it must be in [1, n - 1]");
    EXPECT_THROW_PREFIX((void)ec_public_key(ec_p256, n), "p256: wrong private key, it must be in [1, n - 1]");
    EXPECT_THROW_PREFIX((void)ec_public_key(ec_p521, da), "p521: wrong private key size, 66 bytes expected");
    auto badpub = pa;
    badpub.back() ^= 1;
    EXPECT_THROW_PREFIX((void)ecdh(ec_p256, da, badpub), "p256: wrong public key");
    EXPECT_THROW_PREFIX((void)ecdsa_verify_message(ec_p256, badpub, msg, sig, sha256), "p256: wrong public key");
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | ecdsa_verify(ec_p256, badpub, sig, sha256), msg, 3), "p256: wrong public key");
    EXPECT_THROW_PREFIX((void)ecdh(ec_secp256k1, da, pa), "secp256k1: wrong public key");  // a P-256 point
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | ecdsa_sign(ec_p256, std::span{ da }.first(3), sha256), msg, 3), "p256: wrong private key size");
    auto badsig = sig;
    badsig[10] ^= 1;
    EXPECT_FALSE(ecdsa_verify_message(ec_p256, pa, msg, badsig, sha256));
    EXPECT_THROW_PREFIX((void)push_chunked(int8 | ecdsa_verify(ec_p256, pa, badsig, sha256), msg, 3), "ecdsa: signature verification failed");
    EXPECT_FALSE(ecdsa_verify_message(ec_p256, pa, msg, std::span{ sig }.first(sig.size() - 1), sha256));
    EXPECT_FALSE(ecdsa_verify_message(ec_p256, pa, msg, std::vector<unsigned char>(64), sha256, ecdsa_signature_format::raw));
    // r = n, s = n: out of range
    auto rn = n;
    rn.insert(rn.end(), n.begin(), n.end());
    EXPECT_FALSE(ecdsa_verify_message(ec_p256, pa, msg, rn, sha256, ecdsa_signature_format::raw));
    // s and n - s both verify (no low-s normalization)
    const auto raw = ecdsa_sign_message(ec_p256, da, msg, sha256, ecdsa_signature_format::raw);
    auto const& c = ec_p256_t::curve();
    using elem = std::remove_cvref_t<decltype(c)>::elem;
    elem s = elem::from_be(raw.data() + 32, 32), ns;
    ecc_detail::sub(ns, c.fn().modulus(), s);
    auto flipped = raw;
    ns.to_be(flipped.data() + 32, 32);
    EXPECT_TRUE(ecdsa_verify_message(ec_p256, pa, msg, flipped, sha256, ecdsa_signature_format::raw));
    // a digest computed elsewhere
    const auto d = from_hex("af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf"); // SHA-256("sample")
    EXPECT_EQ(to_hex(ecdsa_sign_digest(ec_p256, from_hex(p256_rfc_key.x), d, sha256, ecdsa_signature_format::raw)), p256_rfc_sigs[2].rs);
    EXPECT_TRUE(ecdsa_verify_digest(ec_p256, from_hex(p256_rfc_key.u), d, from_hex(p256_rfc_sigs[2].rs), ecdsa_signature_format::raw));
}

}

#endif
