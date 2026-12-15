/*=============================================================================
    Copyright (c) 2026 Alexander Pototskiy

    Use, modification and distribution is subject to the Boost Software
    License, Version 1.0. (See accompanying file LICENSE_1_0.txt or copy at
    http://www.boost.org/LICENSE_1_0.txt)
==============================================================================*/
// The hybrid key exchanges of TLS 1.3 (RFC 10024): X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 and
// OpenSSL's X448MLKEM1024, against OpenSSL 3.5; X-Wing against the vectors of its draft
#include "test_common.hpp"
#include "test_cipher_utils.hpp"

#include "dataforge/pubkey/hybrid_kem.hpp"
#include "dataforge/pubkey/keys.hpp"
#include "dataforge/pubkey/xwing.hpp"

#if DATAFORGE_TEST_FULL_SUITE

namespace dataforge {

namespace {

// OpenSSL 3.5.9 (EVP_PKEY_encapsulate) to the public key of a fixed private key: its ciphertext and secret
struct ossl_hybrid { std::string_view group, priv, ct, secret; };
const ossl_hybrid ossl_hybrid_vectors[] = {
    { "x25519mlkem768",
            "0a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c33"
            "3a41484f565d646b727980878e959ca3",
            "2a5f44abdf250e3b94fb1f4445b179dc22ac407599b18ff39b5c829634e637888b5e718ed7230365e94e9ba0958019e42e7706704e4231836e42b548a3784e6dc0ee027d4833003c3a73e0a23cdfbaf6"
            "07b1d25dd5378e7a2925420ba8c853531ed668c724d6862e298e2aefd6713593898511839607ca252fec23c4f9089a7af40ec4ea7c3a78dab2c1e33b8753aab8e810114d58aa7d7c97b3988f948c48c7"
            "3702e165534c99edb17e0314b87491ffc1152ba97da1e596ee310c9e1554cea4ad6197fbfa9a8adc1be6856c3f193768bd138bc4db1d6233dab153e3de380995bdf28f1dd865501f005ba705f3544258"
            "800041bbfa3587a03787f90b8b412854de5d8d12b152ab545a03c054a613f84278796c7e6cfafbe0dd5859c4c0c054c191cc262ae7f6cd0d7efcd7a407554c09a70ee38cc6e55cdf7f7e1d734ddc6915"
            "940f0aff8d3a33853738b783e48a9d12e8f73f74914018ae32ca38ffdb2baf636836972361b36f77f5d42d455d836fec053ca6621788d0adc55d397666c2b0782e9469dfd96e98da05a9080a80c9e52b"
            "b98e410ad385ac6507287c8c67e3e318fb3b2268a56367e8e63be73938d5600e980d53ed8aa78c0a4d80b5e8d91a4b393c71d97de53d7316335c95fbbf9ff80cb75def4cf7d3d4caac8ba7b057fceda4"
            "382e3dfb7ad758607e21190ed53a9fee204b29fc1c74ed09608911e3520c26d01846365e8c0ff263a533db25869960c5654448b7cd04caf7cda05586c1efb1bc3ff64ac56cc579747af738abf8a10d60"
            "295b14ee7304c0629ac485a32c4473810b5c7f0ed323bdc2e601c9eb7d5ceeee2d3f62e4a8f16ba361bbdf0cd563d8e6e1594f02ff003506ea0bfe324d91b4a81822c7dad2a6112d753f67218db5a6e4"
            "77f2dbcddb0c35bbb6a038447e7920c6553f663986274cae60cdb99520dcfbb2876328c477b28e66160318a36bc96059e87f62791dfd20792575a34314f20ee1c8e029b1a9aa3edc5edb0592f9a94b38"
            "dc38c48b8f8289039d5f2cf718f2c5c8cd774d7c6782a790975524f0e1c0012d9f9e7d2b4b10fa73cd4bffda65bd779574e66b3717e1ccf0a840f78c2dd301ca8a01a7f76c213c412a1dd852efd995a8"
            "db45ff97e4908b9d96f292d7ff70fc18f35436d5d3f03f6831e643a6b6d93119c663ef7718d0533c93ac767de15cbde4dd328faf769310614b56bcb14eeb17a400e8b67e403a5442ac4f64e9941c6427"
            "613b5afd12c642e24abe26b1cc726caaa88e54485b5a30e7c69637551e10b842984c487bbb41f32353eefd639a0303ec213071bb002e3c674fb1278cf5a4a033fb047d2909ec4fa7441bf145c7721c9f"
            "823f77b4b864e604ad147fcf4b38b2aff15b70fe4609ac2d615504cd0368c267fbd20d9e2b6d3a833f504b8ebf7f2b79d137be5e6ee2b2078220a3d325e04d0e2d6acee6315367c90639185305b7b48d"
            "97124c27acac62570519380530e56900c06368b918fb4fb3927e1d6dd26d73f599e0e69faa675c15dfb5cbeb326c5d590ede01666a58d918b00184a49d5d27e8d71d101bfdc90ebd1b5f539ccf3ced34",
            "0de30f76c82e2592c34f56c8d9e1344934fadcfc00a2478e392dac4b642b09c2e1520a4ffc739a675e61293870f30a2e499f89ed2526abaf4d8d6893869c5510" },
    { "secp256r1mlkem768",
            "cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca30a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c53"
            "5a61686f767d848b9299a0a7aeb5bcc3",
            "04b594bf542aff3a8c867ac42cf3b532ac154385dba3aee5eaea7d96ba98b9c4068774d6d21e3bfe5884cb6e48a36e2fffc80443cef7a7734b247cd904af1c0891cbe42dfe22bc9f7695891739e40a74"
            "7bb77a5c6f1534fa4f2e008dd537682ff473af988912fbe247f3bda82565c97c7b6c5448281e92d3978f9531e762182e3bccbe0a35ec0e96da139b73b278f18460e873372f2833e922c075898b80e8d1"
            "c376342ba7df2f26375e1cd0586ee7de3fa00ed449d84a0677cfd3d2bd93b5b99f4df0cac9b972b6f2bec0503d89c8c1e78147bdb43ee9a570b69f19829dd3334bcf601f423ba1041e500c82e9e06fe3"
            "ffc6048edf6da1a143f5f0dc8c78bc966e7f31abbe6aaaed5558f63eca40c98e3007fcd4f108c8d80b133c8cea6b611a185d50e338dd069baa57801effaea4124f0f79f58c2ea2c0d639c9d8614cbbeb"
            "526e12ad051307a3cfe21e5f81d97b3fa39e7d62fccaa09c5033ff8c1d6f4a2ce53eae121f8e8ef60bfaa7cc953e6ea791ecddf6727268229211c8a3a4c8869b67236a54a43d37c723af22fcaddec3fe"
            "e530d613f8ce6b6869715df15c8940b80cf596b9232ad395b813fcc06e6b3d8fd954d88d48405eaac86e6f3e16ddade06682e95eab62f0cfd2df9840e651fa68d5fbdbfee961710d6f88763aac9559d1"
            "d84dd59259ad35af5a40a2efaf16eaea941943439bc5ff7ac83f9083b7eee0e3b5ffb29f98a57719be0b004f2c87c4e80760b3b9d2633d4e86b171c7698339bded8f492aedcf6ba1e593d6105bcd7e4f"
            "1665e20a85482e28fc30979b6a30d47bb8ab4b2521dd3cfb5f2a642971296133defcd5a080d080d929339e6859471fee72e0db9ced3cca8e88b1d0819bfa76db9c5fca25ba8b1262885e56e31821e0a9"
            "96cf71a3b8253d9ccb4c9d255ea69e0d7961f8cfd184c5d25f702cf0abe9563a87e5ddaecf34a5cd52783c45a12fc4c9b1f214e38f4fec2a456de564b20604f89f5c83914deace74f9d777850aa7e5dc"
            "ce0e5ab0765786306b91c3fd3ebc2433c75612210dcd3b816dd87c6e807a7fd710a15e9e0c6c3bf87698d07e307597ea7dbb14e326e030d87bc22637e85411bc84b8e7dcc9c16314dc147ba0dbaba4c5"
            "f9ba86f4d2340c1b85cb8e4fa350afef5c60e3d79b27e281b1d149e7c4b12ccf2032b4fc994f148af773afa1840afcb7dc8afc61535e22c6847e96043b8de94c994144083f7c7ceac0e057acc8c83ac3"
            "a7edd3eaf57deca58f93d6db197455a049de88560640370d6f3bd7ca3677241a10e120feef62cc16e3c1e902c7ff8fa69cee16d106a0da98881073b913e0daa1fa168fbba61c0b3d6a99f66c7e61cc56"
            "0f461bf25b39e1e999cdbb48c7ab192e32eb354ab4577930f444d985be8bf09a3f514b06e538252334d3af9cd3318396eb2cf3cfa8207a25bb0cf6d2d97de540f050025e72b690f8529d03c2977a4e98"
            "991945aab74aae9c66e128be007fe67c6ab606d9c9c18832490a187a9f6ccf35aed43be6a7bfae707fb7960de10e670e9d2706ee1f26e421a68a856cb1b0955e3b566434e10d992324b9d08a7b432c77"
            "53e20b2b0654efcef8edefc0bbd9cee285d13622fc438384bb38fff523dc732d82",
            "e446699cf3e3b4eefa818fdb28119077990f82a912871daae3c09bafef1023520fa5a2b4fea35523f2d15c6090d2d8af14d4dd4b20ba3210a317fc07b03dfb56" },
    { "secp384r1mlkem1024",
            "cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c130a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3"
            "eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3",
            "0443dc0cd8fff4e13ee358df4cba10ac75d75b145d9c2e2d83fe8ccfa4e7b12c4db7e75bc3f78c466bca7d52eae5f54784e2003be2ef061958be9e1e5f03555a3220cb8551d1ac7e6bcf533294fc8895"
            "91d3e667d3b3bffb841ae0798c97fedb3ab8b23016e979afdcc413705b95da42eda099b0b85815a934af8155c16f5a00665ce8cd28ff206d6a9bfae14306745f52aab93399f47fd5920b7e9ba68a5017"
            "ebc552f41643fc77a7bad7c192f28fea066f9a2cad0d5d5e508cf040c48291d0af9332e0eb6b4c3a059d17b9669b349dfb40748f01cfcd4f084a466e840ae8f679a799ddaaa531b423e0ae39f88d73b5"
            "8d4cfd23dbbcd59c5e4b413dee795f369296d73f59c83da42f971b35dfb899f608ff56a376385376f98586bde07b83e3cc7cb710c15605b8dbd041c4e1ea8d5d416504d7e4aae1442f8dc521d72a42b7"
            "23c5bad153d760d30bdd926ddfc31392b402a6bd39de0ee3dd40e1db5e7147efc6092be89c9025f828c5ee175489fb2cd2e42a6c6b399972860b6535cc5b564c74bdee2a92a6fb74e593703c4235ca62"
            "fcac5279b8b67ad1d65329396cc795a6634e9b1e8fab96a4f6723907d07a0b15c27c491c1b469cf984df7b2abb1f90844d1b0b8ae17330e9790c105f3eaed3d683edd54bc99ff0b613209d625c6b820f"
            "76895cd67fd87be8cd52ca0bcb7cef455a175b845f18ce55a3cea77b4194fb61aecd5937474ee3e17a7153020f4387b8d6ec42bcf24ed95b3fb664ca4f8874ec05a7048be38d8a65afe87ec47dcac077"
            "299034a6ecebee42137d64821b36b920415321db64082d4f167ba0806fb5125413fb2d0fe1d5393411f936fe77e22c2b8e9d63cf2e1fc47f1803c00965d22acde1937dce0ed5b1c1db86b06443267d28"
            "632a3ed14fc2b5153cbd42825a89b4f8600098a105397a8d9cba1c7f93c7545e691e87a0815a5b6dd9cd6e96fae1d67511f627df5e2290b9ed05b9fafc4c0f26cfcaf992cb8f8197fa0906c06af1d42c"
            "23fd053a0e84413078ccb42e0205b5f9d8ef0851f9de91b5b78279a8845aa6ecccd9d6b96d791a3a25561f5363221790f0a258894c59d3f219208b101183bbad8d6d1a8497c6d276b16a6e14893fb626"
            "4354c3474927a62bce98a7f17cff2f7f574df669c4b833073fcc42a1ba4e903e355931b67764e7ec674fbc5de7f7d94f02c57987026314762fd3b94912ef840b2d77e2c09d25a0013888986a4ba676e0"
            "3e04891166397d3fffece3adeac36e1a5076de0bf43fd9af85e1d6a6a6a12111dde5333413f67305011b8b29a4086a677a969de8670170e2c907e6e0787e53cffd73dc32471beb9bf193e0a10ed46492"
            "3cad6d41f8f7b9e586265a12fd88cc595db62bb966106d6147b119a2466474d8d24ceaf7d621cdd1624f54297d4db20e7c8297c704579b10558c85e2a65b190f322fc16ab7a04b1f09009e273605c217"
            "4d7185e287a7c7be4351252683fadd5799f32a014651883e00566036d7a566ff7a884c51df013d9105a49825276c5017695999682dc73cf1fab9bb5dcf66d715792ad18d99eac75a9914630203342f9e"
            "fc0ef3d0ad07e693db550132ea9338e58bb7d3e8ec57e235f641f69a6fbb73849db8d2139b918ebc967d03fe2684327983137ae86723fffb268c16f6474110dd49b0fc6c2292e47f6f39719e48257c7b"
            "5d8daedb79d15f8e1a7b36835d99c32deb306f85c6127024af04f1b4656a8e3c008b4555f0a7cdca8dad4db4f56922ffae6e3dc1250b8992546d492f1b7c9d761d2c2b3d9d8fc937833a14ce230cbda7"
            "8d94b43416198d2fd317ac407d34684dcde48c093551c854a697f91d9c713c6a55fcee80c930a546c1576a250e56db20a5dde133df5cfe7400d4eb053770367c4160da9e40d94d86e2c6255697f3133e"
            "6c976384ab0175cbeb48bec2d888f5b81ecf8ab1aa3f66e5773491d4407097450f174649e656f9a4825c414472d73fb201d2f04f0c3c914754fcdde287c6947972fc4d40b6e4e135fa12608750a7a09a"
            "03b61880948a702553cad6a72fdd60a5916c3eab74a302195c8b0441a7733ded944fc4f52f1f47f42d84041d718a6c2434b1c2f5e1d4436c1367349570c77081d6cc05485d3645f29b686ec2702ddccd"
            "2c346eb6fba330d1a61a1ea02ea255fa93505fe2f0206b4ce9fe4b6d0b49b0614806a559c3a6643ac119163fa1e5b4fa7ee2bd93083d5c85ed7d79e012d45ee83c3d1be93eb5b459771edc1554fa3250"
            "a3c8f057b84bf04d777b62602d3d5e36e04fa5aabf4e40a63d39e9e6ee4aeaf74b384ca21ee6dfdb53646733322d257604c8bb6e5f6e4035c88c3c33d051d169fb",
            "c795d5aee5bdc2250e822114061311dd84091507f441c79036ed6479be879408f3a4c0958b16b700e4b66fff867929816e2a2786e785371ef6a8ea4e183126da8d0f8b45e6e8f22fcdf95aa98684881e" },
    { "x448mlkem1024",
            "0a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c33"
            "3a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b",
            "dae887069d693995806252d1013281997ce9bb175f23fcb5bb8c4a67996cd67cc78958af4dd3ae195d71616d6b61ad84a7d1ca57595223fa90e4dd2c3257f0611043bb8f7873175f1d2598407fdfdb8e"
            "b95b3954146c8f21307cdbea26a4788b01dabba6726b5fb8b646f2ed4ce4df3beb1897f651d89acf9b0cc1b681281fa7162e5271418d0410476c719f49455a64fa8071593437f4cc23c6054f3a067bc7"
            "d8f5b20b86a0b128281330716c4b2aadbf0e6409d982de2a1dfe0974971578ca4bdeea3d9207f5e17d631b924b8ce469aa89143f3487874193389aa9b38db8ce3362f7b5654f42a84c049deaf1fd38a8"
            "a7d507cf4e64796202f88cb971dc978c8e2cdd1fe82420e4320ffb11c80ae6183ee20b2af4f2e52caf03f1f86071446eafc2b448daf1819af910d553c8b66dee95a6d6b328bd5654c09c32521da02a09"
            "d719df10b3e911e2546be788338fda41ffacfbd1b71d49fe5550d72e4173fb6bcaf0c2c8ea12d3000bd2bee83300d214180af8a8c5748f85a9dd24140e6b93e8f6c87a3b8f32e3eab6a999c38113d83f"
            "e04818e52b6a3057511afa276c66c87201c94a5afb31e0c4174f7da1a6c304d742caece31348dd8d399d1f66714e9851de18a3dab94f85c138b89d38acfe8f6b991b6aaa222624953b8b7203a1310b69"
            "13da52e7b6594094cf82b0209206df5e464dd0cf025a0ee78058272a0feeb573722ee4a4aa98b53c0bd37076e54760c755a4caa2b601a3cdd54e516730253ca70edfe737aab233e08b277be849900d98"
            "2d7de4727cf881a80941593ee35a254363fc07ec22285f0e6fe7487f73518316672c05429208800f374d05a8a8a629550ba58cb63fb4f0e2ecacab8c774de94007d68786b98888ae53f8317b10d97115"
            "3f57bf3be1a1e942bed9541baec03ef713c1bcce12fa928e4118f20d7ca389bb5e472afbad2e402a1613a9af6a95bfb1831c39e0ae84d9a16088a0a1a9c8cfa618a40c6a91877e194caf1c5b1bb588ce"
            "92568353359fe43acc9db539854123ebfb1f0841960113684e6c4a868424064103dc2185560632fcf7cec99b2dac3d9b4f74fb47e557c422a86ca60e6ad14587677f9c6eb380be29c651894e807d070e"
            "17523fa254a114fe34c2e952374806f2a30a981d93ed69c97141c0160187ed72de88be43d85feec4c06339cd63965313ffa86b5731536ae4f306e6cfd42497187cb73cfa6a4bb569373c217e09461985"
            "4e600639f4fa1f78711ae560068cb66e86b5bd324e9a2997b2cc20453fd31fe226ddbbc2aa3ef4f24f2412e207b8dc05dbb0843167f956d86548ca8b62ba547a8e569cf7a6e71fd440c68e4c65e9ec0d"
            "0e4a3fcc5af1183696568118f8f0fbd48a2c41521fad630c668fa57edee65f21f2bed9f2fea98db3194243abf16062e23efd8b46ce2db0e21fcc331f9b8d44d79faa2f11bc6ad48fd2d13ae3d057d737"
            "b0b1ac0621d8a139852c766822f6a7ae3fc9ee86dcbc6158285f4cfff6e72fca0a17f15036a0eeb290a40b171b0db56d57fd09e017169e03f709b32d394dd0d2ffb3e11c280cd99243607e3cf0ad5258"
            "9419865da2e2afbeced32166f9bb1a12dc4e06be26cedab59b8a92f2ae2dcc0070c44108be57c4c927366d694a0b998965ec711aa70355034d3f9c4e70c3c2d1fe5187320a7d18d1dc9fdf54b569bec5"
            "82b6fa45751995b465bab53826e6a7345053a3b216965c080e8f80a644b61320e59881de0e834bbc426d6fadb3b9b3457253a95f118f5afb4f1edca303fca5d96f4a5cc5006c8aac9083e6df6f56a9a4"
            "00236658a9556db9262cee48ae8e2f3d8943f560c7b2637d7aa0887f753ac39b4854d23adfa90025ba92cc0f96954e9a500a0fc2ee2763bbedc87d9f9214faf12fd8ebf6010c73b9edc0959c22444f7f"
            "e8e81aa6dd9be2884d188b7e0468eca08a1c92409ae198fcae7a756c5e7fd989ba568d5a8f1dc62669370cfc0f74e40b4166b2cb357ff698ade5019cbd1a331bc6079f5fa21d093644e3614f1fde8830"
            "9bf2de92c8fc10c5da01485f3267e1adc7a6f68acc2f583b1f770e2768c64cc6bd185f5c46ec919cd540aaa61f449c3545c2b2a99f3721f6fd642b6c4f1ab2d90037077d9193586e789c25bac1d445db"
            "8b3539d802d731730ae29aa2c90a6add26381da80fd710f8938cd3ff379cf3af2862e645066f731be089de2d7ce3440fbbdec0d03b6812929fa755c0265b0d22e0d88e608558189bb55e42171972e1b5"
            "cc77f0c17383ca0b98e18350979adffe5bc0f6f1b5a63fc1",
            "a50f0dff6eddb7bd8c992690b148e6a05034d2cea9b55448d19a6204ec4ba7262757062a732040b0b8aa3f3b578a09ec9807a965f88b698bae38a315101f7ec327b793934f0e7c4ea0a20046f138bd74"
            "71e095d04687d83d" },
};

// X-Wing: the test vectors of draft-connolly-cfrg-xwing-kem (spec/test-vectors.json of its repository)
struct xwing_vector { std::string_view seed, pk, eseed, ct, ss; };
const xwing_vector xwing_vectors[] = {
    { "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
            "e2236b35a8c24b39b10aa1323a96a919a2ced88400633a7b07131713fc14b2b5b19cfc3da5fa1a92c49f25513e0fd30d6b1611c9ab9635d7086727a4b7d21d34244e66969cf15b3b2a785329f61b096b"
            "277ea037383479a6b556de7231fe4b7fa9c9ac24c0699a0018a5253401bacfa905ca816573e56a2d2e067e9b7287533ba13a937dedb31fa44baced40769923610034ae31e619a170245199b3c5c39864"
            "859fe1b4c9717a07c30495bdfb98a0a002ccf56c1286cef5041dede3c44cf16bf562c7448518026b3d8b9940680abd38a1575fd27b58da063bfac32c39c30869374c05c1aeb1898b6b303cc68be45534"
            "6ee0af699636224a148ca2aea10463111c709f69b69c70ce8538746698c4c60a9aef0030c7924ceec42a5d36816f545eae13293460b3acb37ea0e13d70e4aa78686da398a8397c08eaf96882113fe4f7"
            "bad4da40b0501e1c753efe73053c87014e8661c33099afe8bede414a5b1aa27d8392b3e131e9a70c1055878240cad0f40d5fe3cdf85236ead97e2a97448363b2808caafd516cd25052c5c362543c2517"
            "e4acd0e60ec07163009b6425fc32277acee71c24bab53ed9f29e74c66a0a3564955998d76b96a9a8b50d1635a4d7a67eb42df5644d330457293a8042f53cc7a69288f17ed55827e82b28e82665a86a14"
            "fbd96645eca8172c044f83bc0d8c0b4c8626985631ca87af829068f1358963cb333664ca482763ba3b3bb208577f9ba6ac62c25f76592743b64be519317714cb4102cb7b2f9a25b2b4f0615de31decd9"
            "ca55026d6da0b65111b16fe52feed8a487e144462a6dba93728f500b6ffc49e515569ef25fed17aff520507368253525860f58be3be61c964604a6ac814e6935596402a520a4670b3d284318866593d1"
            "5a4bb01c35e3e587ee0c67d2880d6f2407fb7a70712b838deb96c5d7bf2b44bcf6038ccbe33fbcf51a54a584fe90083c91c7a6d43d4fb15f48c60c2fd66e0a8aad4ad64e5c42bb8877c0ebec2b5e387c"
            "8a988fdc23beb9e16c8757781e0a1499c61e138c21f216c29d076979871caa6942bafc090544bee99b54b16cb9a9a364d6246d9f42cce53c66b59c45c8f9ae9299a75d15180c3c952151a91b7a107724"
            "29dc4cbae6fcc622fa8018c63439f890630b9928db6bb7f9438ae4065ed34d73d486f3f52f90f0807dc88dfdd8c728e954f1ac35c06c000ce41a0582580e3bb57b672972890ac5e7988e7850657116f1"
            "b57d0809aaedec0bede1ae148148311c6f7e317346e5189fb8cd635b986f8c0bdd27641c584b778b3a911a80be1c9692ab8e1bbb12839573cce19df183b45835bbb55052f9fc66a1678ef2a36dea7841"
            "1e6c8d60501b4e60592d13698a943b509185db912e2ea10be06171236b327c71716094c964a68b03377f513a05bcd99c1f346583bb052977a10a12adfc758034e5617da4c1276585e5774e1f3b9978b0"
            "9d0e9c44d3bc86151c43aad185712717340223ac381d21150a04294e97bb13bbda21b5a182b6da969e19a7fd072737fa8e880a53c2428e3d049b7d2197405296ddb361912a7bcf4827ced611d0c7a7da"
            "104dde4322095339f64a61d5bb108ff0bf4d780cae509fb22c256914193ff7349042581237d522828824ee3bdfd07fb03f1f942d2ea179fe722f06cc03de5b69859edb06eff389b27dce598445702162"
            "23593d4ba32d9abac8cd049040ef6534",
            "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
            "b83aa828d4d62b9a83ceffe1d3d3bb1ef31264643c070c5798927e41fb07914a273f8f96e7826cd5375a283d7da885304c5de0516a0f0654243dc5b97f8bfeb831f68251219aabdd723bc6512041acba"
            "ef8af44265524942b902e68ffd23221cda70b1b55d776a92d1143ea3a0c475f63ee6890157c7116dae3f62bf72f60acd2bb8cc31ce2ba0de364f52b8ed38c79d719715963a5dd3842d8e8b43ab704e47"
            "59b5327bf027c63c8fa857c4908d5a8a7b88ac7f2be394d93c3706ddd4e698cc6ce370101f4d0213254238b4a2e8821b6e414a1cf20f6c1244b699046f5a01caa0a1a55516300b40d2048c77cc73afba"
            "79afeea9d2c0118bdf2adb8870dc328c5516cc45b1a2058141039e2c90a110a9e16b318dfb53bd49a126d6b73f215787517b8917cc01cabd107d06859854ee8b4f9861c226d3764c87339ab16c3667d2"
            "f49384e55456dd40414b70a6af841585f4c90c68725d57704ee8ee7ce6e2f9be582dbee985e038ffc346ebfb4e22158b6c84374a9ab4a44e1f91de5aac5197f89bc5e5442f51f9a5937b102ba3beaebf"
            "6e1c58380a4a5fedce4a4e5026f88f528f59ffd2db41752b3a3d90efabe463899b7d40870c530c8841e8712b733668ed033adbfafb2d49d37a44d4064e5863eb0af0a08d47b3cc888373bc05f7a33b84"
            "1bc2587c57eb69554e8a3767b7506917b6b70498727f16eac1a36ec8d8cfaf751549f2277db277e8a55a9a5106b23a0206b4721fa9b3048552c5bd5b594d6e247f38c18c591aea7f56249c72ce7b117a"
            "fcc3a8621582f9cf71787e183dee09367976e98409ad9217a497df888042384d7707a6b78f5f7fb8409e3b535175373461b776002d799cbad62860be70573ecbe13b246e0da7e93a52168e0fb6a9756b"
            "895ef7f0147a0dc81bfa644b088a9228160c0f9acf1379a2941cd28c06ebc80e44e17aa2f8177010afd78a97ce0868d1629ebb294c5151812c583daeb88685220f4da9118112e07041fcc24d5564a99f"
            "dbde28869fe0722387d7a9a4d16e1cc8555917e09944aa5ebaaaec2cf62693afad42a3f518fce67d273cc6c9fb5472b380e8573ec7de06a3ba2fd5f931d725b493026cb0acbd3fe62d00e4c790d965d7"
            "a03a3c0b4222ba8c2a9a16e2ac658f572ae0e746eafc4feba023576f08942278a041fb82a70a595d5bacbf297ce2029898a71e5c3b0d1c6228b485b1ade509b35fbca7eca97b2132e7cb6bc465375146"
            "b7dceac969308ac0c2ac89e7863eb8943015b24314cafb9c7c0e85fe543d56658c213632599efabfc1ec49dd8c88547bb2cc40c9d38cbd3099b4547840560531d0188cd1e9c23a0ebee0a03d5577d66b"
            "1d2bcb4baaf21cc7fef1e03806ca96299df0dfbc56e1b2b43e4fc20c37f834c4af62127e7dae86c3c25a2f696ac8b589dec71d595bfbe94b5ed4bc07d800b330796fda89edb77be0294136139354eb8c"
            "d37591578f9c600dd9be8ec6219fdd507adf3397ed4d68707b8d13b24ce4cd8fb22851bfe9d632407f31ed6f7cb1600de56f17576740ce2a32fc5145030145cfb97e63e0e41d354274a079d3e6fb2e15",
        "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384" },
    { "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
            "0333285fa253661508c9fb444852caa4061636cb060e69943b431400134ae1fbc02287247cb38068bbb89e6714af10a3fcda6613acc4b5e4b0d6eb960c302a0253b1f507b596f0884d351da89b01c355"
            "43214c8e542390b2bc497967961ef10286879c34316e6483b644fc27e8019d73024ba1d1cc83650bb068a5431b33d1221b3d122dc1239010a55cb13782140893f30aca7c09380255a0c621602ffbb6a9"
            "db064c1406d12723ab3bbe2950a21fe521b160b30b16724cc359754b4c88342651333ea9412d5137791cf75558ebc5c54c520dd6c622a059f6b332ccebb9f24103e59a297cd69e4a48a3bfe53a595855"
            "9e840db5c023f66c10ce23081c2c8261d744799ba078285cfa71ac51f44708d0a6212c3993340724b3ac38f63e82a889a4fc581f6b8353cc6233ac8f5394b6cca292f892360570a3031c90c4da3f02a8"
            "95677390e60c24684a405f69ccf1a7b95312a47c844a4f9c2c4a37696dc10072a87bf41a2717d45b2a99ce09a4898d5a3f6b67085f9a626646bcf369982d483972b9cd7d244c4f49970f766a22507925"
            "eca7df99a491d80c27723e84c7b49b633a46b46785a16a41e02c538251622117364615d9c2cdaa1687a860c18bfc9ce8690efb2a524cb97cdfd1a4ea661fa7d08817998af838679b07c9db8455e2167a"
            "67c14d6a347522e89e8971270bec858364b1c1023b82c483cf8a8b76f040fe41c24dec2d49f6376170660605b80383391c4abad1136d874a77ef73b440758b6e7059add20873192e6e372e069c22c542"
            "5188e5c240cb3a6e29197ad17e87ec41a813af68531f262a6db25bbdb8a15d2ed9c9f35b9f2063890bd26ef09426f225aa1e6008d31600a29bcdf3b10d0bc72788d35e25f4976b3ca6ac7cbf0b442ae3"
            "99b225d9714d0638a864bda7018d3b7c793bd2ace6ac68f4284d10977cc029cf203c5698f15a06b162d6c8b4fd40c6af40824f9c6101bb94e9327869ab7efd835dfc805367160d6c8571e3643ac70cba"
            "d5b96a1ad99352793f5af71705f95126cb4787392e94d808491a2245064ba5a7a30c066301392a6c315336e10dbc9c2177c7af382765b6c88eeab51588d01d6a95747f3652dc5b5c401a23863c7a0343"
            "737c737c99287a40a90896d4594730b552b910d23244684206f0eb842fb9aa316ab182282a75fb72b6806cea4774b822169c386a58773c3edc8229d85905abb87ac228f0f7a2ce9a497bb5325e17a6a8"
            "2777a997c036c3b862d29c14682ad325a9600872f3913029a1588648ba590a7157809ff740b5138380015c40e9fb90f0311107946f28e5962e21666ad65092a3a60480cd16e61ff7fb5b44b70cf12201"
            "878428ef8067fceb1e1dcb49d66c773d312c7e53238cb620e126187009472d41036b702032411dc96cb750631df9d99452e495deb4300df660c8d35f32b424e98c7ed14b12d8ab11a289ac63c50a24d5"
            "2925950e49ba6bf4c2c38953c92d60b6cd034e575c711ac41bfa66951f62b9392828d7b45aed377ac69c35f1c6b80f388f34e0bb9ce8167eb2bc630382825c396a407e905108081b444ac8a07c250737"
            "6a750d18248ee0a81c4318d9a38fc44c3b41e8681f87c34138442659512c41276e1cc8fc4eb66e12727bcb5a9e0e405cdea21538d6ea885ab169050e6b91e1b69f7ed34bcbb48fd4c562a576549f85b5"
            "28c953926d96ea8a160b8843f1c89c62",
            "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdefaee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
            "c93beb22326705699bbc3d1d0aa6339be7a405debe61a7c337e1a91453c097a6f77c130639d1aaeb193175f1a987aa1fd789a63c9cd487ebd6965f5d8389c8d7c8cfacbba4b44d2fbe0ae84de9e96fb1"
            "1215d9b76acd51887b752329c1a3e0468ccc49392c1e0f1aad61a73c10831e60a9798cb2e7ec07596b5803db3e243ecbb94166feade0c9197378700f8eb65a43502bbac4605992e2de2b906ab30ba401"
            "d7e1ff3c98f42cfc4b30b974d3316f331461ac05f43e0db7b41d3da702a4f567b6ee7295199c7be92f6b4a47e7307d34278e03c872fb48647c446a64a3937dccd7c6d8de4d34b9dea45a0b065ef15b9e"
            "94d1b6df6dca7174d9bc9d14c6225e3a78a58785c3fe4e2fe6a0706f3365389e4258fbb61ecf1a1957715982b3f1844424e03acd83da7eee50573f6cd3ff396841e9a00ad679da92274129da277833d0"
            "524674feea09a98d25b888616f338412d8e65e151e65736c8c6fb448c9260fa20e7b2712148bcd3a0853865f50c1fc9e4f201aee3757120e034fd509d954b7a749ff776561382c4cb64cebcbb6aa82d0"
            "4cd5c2b40395ecaf231bde8334ecfd955d09efa8c6e7935b1cb0298fb8b6740be4593360eed5f129d59d98822a6cea37c57674e919e84d6b90f695fca58e7d29092bd70f7c97c6dfb021b9f87216a627"
            "1d8b144a364d03b6bf084f972dc59800b14a2c008bbd0992b5b82801020978f2bdddb3ca3367d876cffb3548dab695a29882cae2eb5ba7c847c3c71bd0150fa9c33aac8e6240e0c269b8e295ddb7b77e"
            "9c17bd310be65e28c0802136d086777be5652d6f1ac879d3263e9c712d1af736eac048fe848a577d6afaea1428dc71db8c430edd7b584ae6e6aeaf7257aff0fd8fe25c30840e30ccfa1d95118ef0f665"
            "7367e9070f3d97a2e9a7bae19957bd707b00e31b6b0ebb9d7df4bd22e44c060830a194b5b8288353255b52954ff5905ab2b126d9aa049e44599368c27d6cb033eae5182c2e1504ee4e3745f51488997b"
            "8f958f0209064f6f44a7e4de5226d5594d1ad9b42ac59a2d100a2f190df873a2e141552f33c923b4c927e8747c6f830c441a8bd3c5b371f6b3ab8103ebcfb18543aefc1beb6f776bbfd5344779f4aa23"
            "daaf395f69ec31dc046b491f0e5cc9c651dfc306bd8f2105be7bc7a4f4e21957f87278c771528a8740a92e2daefa76a3525f1fae17ec4362a2700988001d860011d6ca3a95f79a0205bcf634cef373a8"
            "ea273ff0f4250eb8617d0fb92102a6aa09cf0c3ee2cad1ad96438c8e4dfd6ee0fcc85833c3103dd6c1600cd305bc2df4cda89b55ca237a3f9c3f82390074ff30825fc750130ebaf13d0cf7556d2c52a9"
            "8a4bad39ca5d44aaadeaef775c695e64d06e966acfcd552a14e2df6c63ae541f0fa88fc48263089685704506a21a03856ce65d4f06d54f3157eeabd62491cb4ac7bf029e79f9fbd4c77e2a3588790c71"
            "0e611da8b2040c76a61507a8020758dcc30894ad018fef98e401cc54106e20d94bd544a8f0e1fd0500342d123f618aa8c91bdf6e0e03200693c9651e469aee6f91c98bea4127ae66312f4ae3ea155b67",
        "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150" },
    { "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
            "36244278824f77c621c660892c1c3886a9560caa52a97c461fd3958a598e749bbc8c7798ac8870bac7318ac2b863000ca3b0bdcbbc1ccfcb1a30875df9a76976763247083e646ccb2499a4e4f0c9f412"
            "5378ba3da1999538b86f99f2328332c177d1192b849413e65510128973f679d23253850bb6c347ba7ca81b5e6ac4c574565c731740b3cd8c9756caac39fba7ac422acc60c6c1a645b94e3b6d21485eba"
            "d9c4fe5bb4ea0853670c5246652bff65ce8381cb473c40c1a0cd06b54dcec11872b351397c0eaf995bebdb6573000cbe2496600ba76c8cb023ec260f0571e3ec12a9c82d9db3c57b3a99e8701f78db4f"
            "abc1cc58b1bae02745073a81fc8045439ba3b885581a283a1ba64e103610aabb4ddfe9959e7241011b2638b56ba6a982ef610c514a57212555db9a98fb6bcf0e91660ec15dfa66a67408596e9ccb9748"
            "9a09a073ffd1a0a7ebbe71aa5ff793cb91964160703b4b6c9c5390842c2c905d4a9f88111fed57874ba9b03cf611e70486edf539767c7485189d5f1b08e32a274dc24a39c918fd2a4dfa946a8c897486"
            "f2c974031b2804aabc81749db430b85311372a3b8478868200b40e043f7bf4a1c3a08b0771b431e342ee277410bca034a0c77086c8f702b3aed2b4108bbd3af471633373a1ac74b128b148d1b9412aa6"
            "6948cac6dc6614681fda02ca86675d2a756003c49c50f06e13c63ce4bc9f321c860b202ee931834930011f485c9af86b9f642f0c353ad305c66996b9a136b753973929495f0d8048db75529edcb49359"
            "04797ac66605490f66329c3bb36b8573a3e00f817b3082162ff106674d11b261baae0506cde7e69fdce93c6c7b59b9d4c759758acf287c2e4c4bfab5170a9236daf21bdb6005e92464ee8863f845cf37"
            "978ef19969264a516fe992c93b5f7ae7cb6718ac69257d630379e4aac6029cb906f98d91c92d118c36a6d16115d4c8f16066078badd161a65ba51e0252bc358c67cd2c4beab2537e42956e08a39cfccf"
            "0cd875b5499ee952c83a162c68084f6d35cf92f71ec66baec74ab87e2243160b64df54afb5a07f78ec0f5c5759e5a4322bca2643425748a1a97c62108510c44fd9089c5a7c14e57b1b77532800013027"
            "cff91922d7c935b4202bb507aa47598a6a5a030117210d4c49c174700550ad6f82ad40e965598b86bc575448eb19d70380d465c1f870824c026d74a2522a799b7b122d06c83aa64c0974635897261433"
            "914fdfb14106c230425a83dc8467ad8234f086c72a47418be9cfb582b1dcfa3d9aa45299b79fff265356d8286a1ca2f3c2184b2a70d15289e5b202d03b64c735a867b1154c55533ff61d6c2962770118"
            "48143bc85a4b823040ae025a29293ab77747d85310078682e0ba0ac236548d905a79494324574d417c7a3457bd5fb5253c4876679034ae844d0d05010fec722db5621e3a67a2d58e2ff33b432269169b"
            "51f9dcc095b8406dc1864cf0aeb6a2132661a38d641877594b3c51892b9364d25c63d637140a2018d10931b0daa5a2f2a405017688c991e586b522f94b1132bc7e87a63246475816c8be9c62b731691a"
            "b912eb656ce2619225663364701a014b7d0337212caa2ecc731f34438289e0ca4590a276802d980056b5d0d316cae2ecfea6d86696a9f161aa90ad47eaad8cadd31ae3cbc1c013747dfee80fb35b5299"
            "f555dcc2b787ea4f6f16ffdf66952461",
            "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
            "0d2e38cbf17a2e2e4e0c87a94ca1e7701ae1552e02509b3b00f9c82c39e3fd435b05b91275f47abc9f1021429a26a346598cd6cd9efdc8adc1dbc35036d0290bf89733c835309202232f9bf652ea82f3"
            "d49280d6e8a3bd3135fb883445ab5b074d949c5350c7c7d6ac59905bdbfce6639da8a9d4b390ecc1dd05522d2956f2d37a05593996e5cb3fd8d5a9eb52417732e1ebf545588713b4760227115aab7ada"
            "178dadbca583b26cfedba2888a0c95b950bf07f750d7aa8103798aa3470a042c0105c6a037de2f9ebc396021b2ba2c16aba696fbac3454dc8e053b8fa55edd45215eeb57a1eab9106fb426b375a9b9e5"
            "c3419efc7610977e72640f9fd1b2ec337de33c35e5a7581b2aae4d8ee86d2e0ebf82a1350714de50d2d788687878a19644ae4e3175e8d59dc90171b3badeff65aeaf600e5e5483a3595fdeb40cbafcbd"
            "040c29a2f6900533ae999d24f54dfcef748c30313ca447cdddfa57ad78eaa890e90f3f7bf8d116968a5713cc75fd0408f36364fa265c5617039304eaeac4cbee6fc49b9fe2276768cdbec2d73a507b54"
            "3cc028dc1b154b7c2b0412254c466a94a8d6ea3a47e1743469bd45c08f54cf965884be3696e961741ede16e3b1bc4feb93faaef31d911dc0cb3fa90bcda991959a9d2cbc817a5564c5c01177a59e9577"
            "589ea344d60cf5b0aa39f31863febd54603ca87ad2363c766642a3f52557bcd9e4c05a87665842ba336b83156a677030f0bad531a8387a1486a599caa748fcea7bdc1eb63f3cdb97173551ab7c1c36b6"
            "9acbbdb2ff7a1e7bc70439632ddc67b97f3da1f59b3c1588515957cb8a2f86ab635ce0a78b7cdf24eac3445e8fc8b79ba04da9e903f49a7d912c197a84b4cfabc779b97d24788419bcf58035db99717e"
            "db9fd1c1df8c4005f700eabba528ddfcbaeda6dd30754f795948a34c9319ab653524b19931c7900c4167988af52292fe902e746b524d20ceffb4339e8f5535f41cf35f0f8ea8b4a7b949c5d2381116b1"
            "46e9b913a83a3fa1c65ff9468c835fe4114554a6c66a80e1c9a6bb064b380be3c95e5595ec979bf1c85aa938938e3f10e72b0c87811969e8ab0d83de0b0604c4016ac3a015e19514089271bdc6ebf2ec"
            "56fab6018e44de749b4c36cc235e370da8466dbdc253542a2d704eb3316fd70d5d238cb7eaaf05966d973f62c7ef43b9a806f4ed213ac8099ea15d61a902444160883f6bf441a3e1469945c9b79489ea"
            "18390f1ebc83caca10bdb8f2429877b52bd44c94a228ef91c392ef5398c5c83982701318ccedab92f7a279c4fddebaa7fe5e986c48b7d8135b3fe4cd15be2004ce73ff86b1e55f8ecd6ba5b8114315f8"
            "e716ef3ab0a64564a4644651166ebd68b1f783e2e443dbccadfe189368647629f1a12215840b7f1d026de2f665c2eb023ff51a6df160912811ee03444ae4227fb941dc9ec4f31b445006fd384de5e60e"
            "0a5061b50cb1202f863090fc05eb814e2d42a03586c0b56f533847ac7b8184ce9690bc8dece32a88ca934f541d4cc520fa64de6b6e1c3c8e03db5971a445992227c825590688d203523f527161137334",
        "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f" },
};
// the keypair of the draft's X.509 example (private key 00 01 ... 1f)
const char xwing_private_pem[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MDQCAQAwDQYLKwYBBAGD5i2ByHoEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ\n"
    "GhscHR4f\n"
    "-----END PRIVATE KEY-----\n";
const char xwing_public_pem[] =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIE1DANBgsrBgEEAYPmLYHIegOCBMEAb1QJigoOZBFGYUtpYLpg2GA9YvRH+atJ\n"
    "m0e9aQbMQLBh2GNKPoiQbyhJWOdEHKbHJcu5cJW3ZxpGK2aByeZYC7yNYLFJ+mAm\n"
    "EEOvu6UvIFpgKDhIUVlq3zcavqmNM0c4PSu2c0OPZ4NhK/hwFPe5Gol0AmU0XfZ5\n"
    "NARz0cTBdohuXim48Fi7fHNTFmhs/1w764wmHLAJcKacGvzFS5TLhuHOY7pjbjlc\n"
    "pFEB4hx70EwxPqGa8kFB79KtREFqJbpPZZEO99iAnDCT8EqvAOPNluNcSqPIAsGK\n"
    "1vOdpLS42YyL15Atg6B7pFOWZ0pgJDyrk+gP2bHId3N2qcwNb6EV4mOTgLnGvnhI\n"
    "vRNYjGRwOgU10ZoPgWM6l2oKEFtm7ihdD9JV6CwDMZJfQ4O278dh72CZI1oLmHJj\n"
    "WKqdAbi4llGfkhR0u3wUuyIlK1wvENQSRsmyPnZEhJNn9UGhX2O8koo5u3vHPwe2\n"
    "ZcSWu2VYyPRUiacuxLrNNOnFlMM4cbcj8DSV6ItDkasm5DBD3rYRezkZ5FxMGxar\n"
    "KOR93XI2Y4VHZhkvwYBspwq7eGy9swky5oyKNwvPsHmDoBLDJmuT76YmV/S4ODdM\n"
    "sLuV4OwGVBsHZdmc8VO8a5YTXKeApVs2R3ieMZFeRig8+ce7boRT+2aCEFFB8dwN\n"
    "ANhe7XA7bGyWH3nIRSdrQkiUnAZ4LlE+spkbldlgQuOMvto1JEmytQhOvaUiamIG\n"
    "QAeJEwowlkSYSLYp/upKLCp0PEoN3Jyz89Z2/FY3MbJsShpm3IRZFwBW1XaX8UQ7\n"
    "gamjRBK7e/BfMydXWlkR3TAdYFOGfzwwgHEfG/EVh7C7KYQnayaF53ViEOSz+JVT\n"
    "hCMeVYxvUQyR4PxWtdGIX/KUnpWka8G+4fpx9QJ+EMRDsOkdD9dED0Z6JyISEuiP\n"
    "XGumQpbK4NIHv8YPiMfPtcRaoYOdGMs3xFhD5UJqSpDIArZCj5U8NZxKwGA0UvrA\n"
    "tzYeL9NdzIhakhRdT8oBWPG31wtLzRGOSipBVEON8xDESpobmepBWQcmeoiwYkJB\n"
    "V5wXIvRu1hwuPspUXJlwUXF1OZuADbJdo5WT0GSQ1xQsAOiNLbBH6YmL23rLftkH\n"
    "9uMEFswN5UokLAohJjAvXVTIW8Zqwvg8eXlFtQZ8qkK9LgwZypdQblB6sKXJ9WM3\n"
    "CEmcGfJK7FE705A6XXO27EmR98cuuZHBw3iJgFyx6jigzAIXayfFjWOM5aMmaEV8\n"
    "+bm+AnygIUBXlxcl1UEC6JlnFusq2CNFO2BbhVNwsbIbOTLN7UFgqplzx+uuWsR2\n"
    "TZTPfMlQbwd7rXMBLbtKyBQKOHRkEuszyVFFliBfcHY1hiIX2bYJGMYmjZNEkVuE\n"
    "eiR2waJw8VSlyEI0FlrPyGk5hwLOqemgfnsOmeqb3LeEH+nA+iXIM4CSVho+3dxw\n"
    "AfR4rWV4GmAkqtFl2baXmtrESKRGL1ZGhVJ/diQ0/ppCWoRDe0VzkuyoDJE1BhUe\n"
    "OhMjnzQvynZVtuquhFoiHOs+Z/VjnGGT9v3u9X45m4CLfzqitXQKre2QFj3F13XJ\n"
    "+vfx+9B12rNE6dfRRmRygfu6ezxWyv1YM7epMOxCBufDptd2T+gdeg==\n"
    "-----END PUBLIC KEY-----\n";

template <typename F>
void with_group(std::string_view g, F&& f)
{
    if (g == "x25519mlkem768") f(x25519_mlkem768);
    else if (g == "secp256r1mlkem768") f(secp256r1_mlkem768);
    else if (g == "secp384r1mlkem1024") f(secp384r1_mlkem1024);
    else if (g == "x448mlkem1024") f(x448_mlkem1024);
    else ADD_FAILURE() << g;
}

template <typename TagT>
void hybrid_round_trip(TagT const& tag)
{
    using kem = typename TagT::kem_type;
    using part = typename TagT::part_type;
    SCOPED_TRACE(TagT::name);
    const auto priv = hybrid_kem_generate_private_key(tag);
    EXPECT_EQ(priv.size(), TagT::private_key_size);
    const auto pub = hybrid_kem_public_key(tag, priv);
    EXPECT_EQ(pub.size(), TagT::public_key_size);
    const auto r = hybrid_kem_encapsulate(tag, pub);
    EXPECT_EQ(r.ciphertext.size(), TagT::ciphertext_size);
    EXPECT_EQ(r.shared_secret.size(), TagT::shared_secret_size);
    EXPECT_EQ(hybrid_kem_decapsulate(tag, priv, r.ciphertext), r.shared_secret);
    EXPECT_NE(hybrid_kem_encapsulate(tag, pub).shared_secret, r.shared_secret);

    // the parts in the order of the group: the ML-KEM key and the classical key
    const std::span<const unsigned char> p{ priv }, k{ pub }, c{ r.ciphertext }, s{ r.shared_secret };
    const size_t cl = part::private_size;
    const auto kem_priv = TagT::kem_first ? p.first(64) : p.subspan(cl);
    const auto classical_priv = TagT::kem_first ? p.subspan(64) : p.first(cl);
    const auto ek = TagT::kem_first ? k.first(kem::public_key_size) : k.subspan(part::share_size);
    EXPECT_EQ(to_hex(ek), to_hex(ml_kem_public_key(kem{}, kem_priv)));
    const auto ct = TagT::kem_first ? c.first(kem::ciphertext_size) : c.subspan(part::share_size);
    const auto kem_secret = TagT::kem_first ? s.first(32) : s.subspan(part::secret_size);
    EXPECT_EQ(to_hex(kem_secret), to_hex(ml_kem_decapsulate(kem{}, kem_priv, ct)));
    const auto peer = TagT::kem_first ? c.subspan(kem::ciphertext_size) : c.first(part::share_size);
    const auto classical_secret = TagT::kem_first ? s.subspan(32) : s.first(part::secret_size);
    EXPECT_EQ(to_hex(classical_secret), to_hex(part::secret(classical_priv, peer)));

    // the expanded ML-KEM key in place of the seed
    std::vector<unsigned char> expanded;
    const auto dk = ml_kem_expanded_private_key(kem{}, kem_priv);
    if constexpr (TagT::kem_first) { expanded = dk; expanded.insert(expanded.end(), classical_priv.begin(), classical_priv.end()); }
    else { expanded.assign(classical_priv.begin(), classical_priv.end()); expanded.insert(expanded.end(), dk.begin(), dk.end()); }
    EXPECT_EQ(hybrid_kem_public_key(tag, expanded), pub);
    EXPECT_EQ(hybrid_kem_decapsulate(tag, expanded, r.ciphertext), r.shared_secret);

    // errors
    const std::string name = TagT::name;
    EXPECT_THROW_PREFIX((void)hybrid_kem_encapsulate(tag, k.first(k.size() - 1)), name + ": wrong public key size");
    EXPECT_THROW_PREFIX((void)hybrid_kem_decapsulate(tag, priv, c.first(c.size() - 1)), name + ": wrong ciphertext size");
    EXPECT_THROW_PREFIX((void)hybrid_kem_public_key(tag, p.first(p.size() - 1)), name + ": wrong private key size");
    auto bad = pub;
    const size_t at = TagT::kem_first ? 0 : part::share_size;
    bad[at] = 0xff; bad[at + 1] |= 0x0f; // a 12-bit value of 4095 in ek
    EXPECT_THROW_PREFIX((void)hybrid_kem_encapsulate(tag, bad), std::string(kem::name) + ": wrong public key (the modulus check failed)");
    // the classical share: zero (X25519, X448: the all-zero secret), not an uncompressed point, not on the curve
    bad = pub;
    const size_t sh = TagT::kem_first ? kem::public_key_size : 0;
    std::fill(bad.begin() + sh, bad.begin() + sh + part::share_size, static_cast<unsigned char>(0));
    if constexpr (part::share_size == 32) {
        EXPECT_THROW_PREFIX((void)hybrid_kem_encapsulate(tag, bad), "x25519: the shared secret is zero");
    } else if constexpr (part::share_size == 56) {
        EXPECT_THROW_PREFIX((void)hybrid_kem_encapsulate(tag, bad), "x448: the shared secret is zero");
    } else {
        EXPECT_THROW_PREFIX((void)hybrid_kem_encapsulate(tag, bad), name.substr(0, 9) == "secp256r1" ? "p256: wrong public key (an uncompressed point expected)" : "p384: wrong public key (an uncompressed point expected)");
        bad = pub;
        bad[5] ^= 1; // y no longer of x
        EXPECT_THROW_PREFIX((void)hybrid_kem_encapsulate(tag, bad), name.substr(0, 9) == "secp256r1" ? "p256: wrong public key" : "p384: wrong public key");
    }
}

void xwing_checks()
{
    for (auto const& v : xwing_vectors) {
        const auto seed = from_hex(v.seed), eseed = from_hex(v.eseed);
        const auto pk = xwing_public_key(seed);
        EXPECT_EQ(to_hex(pk), v.pk);
        const auto r = xwing_encapsulate(pk, [&](unsigned char* p, size_t n) { ASSERT_EQ(n, 64u); std::copy(eseed.begin(), eseed.end(), p); });
        EXPECT_EQ(to_hex(r.ciphertext), v.ct);
        EXPECT_EQ(to_hex(r.shared_secret), v.ss);
        EXPECT_EQ(to_hex(xwing_decapsulate(seed, from_hex(v.ct))), v.ss);
    }
    // random keys, the key formats of the draft's example
    const auto sk = xwing_generate_private_key();
    const auto pk = xwing_public_key(sk);
    const auto r = xwing_encapsulate(pk);
    EXPECT_EQ(r.ciphertext.size(), xwing_t::ciphertext_size);
    EXPECT_EQ(xwing_decapsulate(sk, r.ciphertext), r.shared_secret);
    EXPECT_NE(xwing_encapsulate(pk).shared_secret, r.shared_secret);
    std::vector<unsigned char> seq(32);
    for (size_t i = 0; i < seq.size(); ++i) seq[i] = static_cast<unsigned char>(i);
    EXPECT_EQ(private_key_to_pem(xwing_key, seq), xwing_private_pem);
    EXPECT_EQ(public_key_to_pem(xwing_key, xwing_public_key(seq)), xwing_public_pem);
    EXPECT_EQ(private_key_from_pem(xwing_key, xwing_private_pem), seq);
    key_info info = read_private_key(pem_decode(xwing_private_pem, "PRIVATE KEY"));
    EXPECT_EQ(info.algorithm, "x-wing");
    EXPECT_EQ(info.public_key, xwing_public_key(seq));
    // errors
    const std::span<const unsigned char> c{ r.ciphertext }, k{ pk };
    EXPECT_THROW_PREFIX((void)xwing_decapsulate(sk, c.first(c.size() - 1)), "x-wing: wrong ciphertext size");
    EXPECT_THROW_PREFIX((void)xwing_encapsulate(k.first(k.size() - 1)), "x-wing: wrong public key size");
    EXPECT_THROW_PREFIX((void)xwing_public_key(std::span{ sk }.first(31)), "x-wing: wrong private key size");
    auto bad = pk;
    bad[0] = 0xff; bad[1] |= 0x0f;
    EXPECT_THROW_PREFIX((void)xwing_encapsulate(bad), "ml-kem-768: wrong public key (the modulus check failed)");
    // a damaged ML-KEM ciphertext: the implicit rejection gives another secret, not an error
    auto bad_ct = r.ciphertext;
    bad_ct[3] ^= 1;
    EXPECT_NE(xwing_decapsulate(sk, bad_ct), r.shared_secret);
}

}

void hybrid_kem_test()
{
    for (auto const& v : ossl_hybrid_vectors) {
        with_group(v.group, [&](auto tag) {
            SCOPED_TRACE(v.group);
            EXPECT_EQ(to_hex(hybrid_kem_decapsulate(tag, from_hex(v.priv), from_hex(v.ct))), v.secret);
        });
    }
    hybrid_round_trip(x25519_mlkem768);
    hybrid_round_trip(secp256r1_mlkem768);
    hybrid_round_trip(secp384r1_mlkem1024);
    hybrid_round_trip(x448_mlkem1024);
    EXPECT_EQ(x25519_mlkem768.tls_group, 0x11ECu);
    xwing_checks();
}

}

#endif
