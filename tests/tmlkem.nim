import std/unittest

import nimcypher/algos/mlkem as mlkemAlgo
import vectorutils

proc filled(seed: int): array[64, byte] =
  for i in 0 ..< 64:
    result[i] = byte((seed + i * 7) mod 256)

proc msg32(seed: int): array[32, byte] =
  for i in 0 ..< 32:
    result[i] = byte((seed + i * 13) mod 256)

proc hex(s: string): seq[byte] = hexToBytes(s)

test "mlkem sizes":
  check mlkemAlgo.mlkemEkSize(mlkemAlgo.mk512) == 800
  check mlkemAlgo.mlkemDkSize(mlkemAlgo.mk512) == 1632
  check mlkemAlgo.mlkemCtSize(mlkemAlgo.mk512) == 768
  check mlkemAlgo.mlkemEkSize(mlkemAlgo.mk768) == 1184
  check mlkemAlgo.mlkemDkSize(mlkemAlgo.mk768) == 2400
  check mlkemAlgo.mlkemCtSize(mlkemAlgo.mk768) == 1088
  check mlkemAlgo.mlkemEkSize(mlkemAlgo.mk1024) == 1568
  check mlkemAlgo.mlkemDkSize(mlkemAlgo.mk1024) == 3168
  check mlkemAlgo.mlkemCtSize(mlkemAlgo.mk1024) == 1568
  check mlkemAlgo.mlkemSsSize(mlkemAlgo.mk512) == 32
  check mlkemAlgo.mlkemSsSize(mlkemAlgo.mk768) == 32
  check mlkemAlgo.mlkemSsSize(mlkemAlgo.mk1024) == 32

test "mlkem roundtrip all parameter sets":
  for param in [mlkemAlgo.mk512, mlkemAlgo.mk768, mlkemAlgo.mk1024]:
    let (ek, dk) = mlkemAlgo.mlkemKeyPair(param, filled(3))
    check ek.len == mlkemAlgo.mlkemEkSize(param)
    check dk.len == mlkemAlgo.mlkemDkSize(param)
    let (ct, ss) = mlkemAlgo.mlkemEncaps(param, ek, msg32(9))
    check ct.len == mlkemAlgo.mlkemCtSize(param)
    check mlkemAlgo.mlkemDecaps(param, dk, ct) == ss

test "mlkem tampered ciphertext implicitly rejects":
  for param in [mlkemAlgo.mk512, mlkemAlgo.mk768, mlkemAlgo.mk1024]:
    let (ek, dk) = mlkemAlgo.mlkemKeyPair(param, filled(11))
    let (ct, ss) = mlkemAlgo.mlkemEncaps(param, ek, msg32(21))
    var bad = ct
    bad[0] = bad[0] xor 1
    let rejected = mlkemAlgo.mlkemDecaps(param, dk, bad)
    check rejected != ss
    check rejected.len == 32

test "mlkem wrong decapsulation key gives different secret":
  let (ek, _) = mlkemAlgo.mlkemKeyPair(mlkemAlgo.mk768, filled(5))
  let (_, dkWrong) = mlkemAlgo.mlkemKeyPair(mlkemAlgo.mk768, filled(6))
  let (ct, ss) = mlkemAlgo.mlkemEncaps(mlkemAlgo.mk768, ek, msg32(4))
  check mlkemAlgo.mlkemDecaps(mlkemAlgo.mk768, dkWrong, ct) != ss

test "mlkem bad lengths raise":
  let (ek, dk) = mlkemAlgo.mlkemKeyPair(mlkemAlgo.mk512, filled(1))
  let (ct, _) = mlkemAlgo.mlkemEncaps(mlkemAlgo.mk512, ek, msg32(2))
  expect(ValueError):
    discard mlkemAlgo.mlkemEncaps(mlkemAlgo.mk512, ek[0 ..< 10], msg32(2))
  expect(ValueError):
    discard mlkemAlgo.mlkemDecaps(mlkemAlgo.mk512, dk[0 ..< 10], ct)
  expect(ValueError):
    discard mlkemAlgo.mlkemDecaps(mlkemAlgo.mk512, dk, ct[0 ..< 10])

test "mlkem deterministic key generation":
  let (ek1, dk1) = mlkemAlgo.mlkemKeyPair(mlkemAlgo.mk768, filled(42))
  let (ek2, dk2) = mlkemAlgo.mlkemKeyPair(mlkemAlgo.mk768, filled(42))
  check ek1 == ek2
  check dk1 == dk2

test "mlkem openssl vector ML-KEM-768":
  # Generated with python cryptography on OpenSSL from seed 00..63: the
  # public key pins key generation, and decapsulating the stored
  # ciphertext pins K-PKE decryption plus the FO transform.
  let seed = block:
    var s: array[64, byte]
    for i in 0 ..< 64:
      s[i] = byte(i)
    s
  let (ek, dk) = mlkemAlgo.mlkemKeyPair(mlkemAlgo.mk768, seed)
  let ekExpected = hex(
    "298aa10d423c8dda069d02bc59e6cdf03a096b8b3da4cab9b80ca4a14907672c" &
    "cef1ec4faf234a0bc5b7e9d473f2b3133b3b26a1d175cb67a7805919699c02f7" &
    "6531b99c5f89180704bb4ca4535c5b8972679c660a07c5e514b87009c862eb8f" &
    "5157695efb3fc40a9def6b81c1cc02a249ae4f094ad0d9bd3485c1c1c6808052" &
    "0a7c8c632032cee738154e5c5176c07da56024776a430fe76eacf665a3f7b832" &
    "102215bc82f10939c8355704336a8fac1d81e4bb0485aa5d7c74d6b59bbe5c5e" &
    "972a0d8bac411b55b5d5557cd680a1a8f71b4eb86bc48c9a0509731a54bd9d72" &
    "90b27963e4372dc9b199cfdcac0b01acd28a62395112e4c43648d622c48c8234" &
    "d01440e8cc376c927f23a5afc9ac0474c662274e424525c8552ece3b3fe26516" &
    "de901bc7d515bde89558e626c95c80b93342f8010004f39e6c6c94871c5e344c" &
    "ab3966c835f9a96a59afd31c40286b38b1c1a78470bab947518934453ce86736" &
    "a919f1f5a6d510a86f5454fc3980cb5c765bd2bd5f7b36b1410d6635c8ceb47c" &
    "4dda0d76a28eac939c71c3024804866c71626658442163c2c22117e50acefce6" &
    "378a985652302a4ef0c2ce0cc716b7796e2b6b2e3777dfa1ac3da259a31b5a9b" &
    "530f8cb638a81a62ac301849abaf95a7301bda30068909bfdb7e67dbccbb38a5" &
    "551a25b1a3a0f685748ad5753d8880f0016c627486166384c5571fe236590036" &
    "4d038311e2d875db366686932b5ec602430a369e87a6ef5c338786657825bd4c" &
    "057aceb923eb0935e6905e63b4ced7f80857a773dd64b150d26612ea9ac12052" &
    "db2017bf1843ccb4b3281b690dc728adfa85c00281b8e3c09287335f856b4fc2" &
    "892f69a2f57921ada01914c40988662d57769662a786351b9b66493dab79594d" &
    "986de2100d65ba0ff4ea58b81538d24a4435a258fac25404aa7f41f658b13850" &
    "65e158dcb60115732720f40459aaac15e406953a90ac52997d1ccd070060efc6" &
    "5db9e653354467fad56ec713c86e7540c423acf2669f52fa6f4ac6888d871ef3" &
    "e847c029a8aafbb92e17b24aa079b1f419ba6175b442afb11909d4a56b70a033" &
    "5b28739218aa7c9348e2c3c2f3eb3d15a41e6417c0dd94bfeb21419b311a7bb1" &
    "3a180bbe833218a9a6b17447cc85f225859587a73077049acbcfd44d0f025438" &
    "e15d1538270d586e1bf83192a9459cf63c0e972f85297679831ecf121509851c" &
    "b8340f6f107b0fa1a0efd1b36a8189bc085c4f5cb784e553f41b918f80397ce1" &
    "956f785bee377ca9aa8be6998ada30c26b7c3d8c6b55254cc96203b20c42aee0" &
    "ac4e1ebb408e49a9e3f879d0ab0785eb7025425d1305a2299c015e120d163b0e" &
    "19494ce57253d0246d182745cb8197ab7438b3c1bb7972bec5a306eba3567855" &
    "c014699fef65ae54c770a0d85c18400cf642aedc660777ba4b138502bd5a7812" &
    "f621f84a48296b98dd4322b6f15828b8a8f0e00a8ba44a53c3a8b143571b0740" &
    "abd567daf1cde9c79c204b6d5e259d1766a31bbbcb4e6a05cf4502176b301c1c" &
    "2f41247750157bcec85e809b30a4d60d7747cdd0f5b99aa8c826987517793aaa" &
    "8080a0b124a8558df72bbe37b75f4edbb6be8216d6c633fb2b2280e25113d869" &
    "5e43481c3eeb397eb192505229b67a201ea893c3e2cb32da8bc342fa4dea0578")
  let ct = hex(
    "d7890b7d4584a164f8810d0dcc7bfe0e81dacf10d3d108647a87272c81347e13" &
    "a66797c80a889b3e4460953345e1ef48a81354f930f765929ecc0ec616aae803" &
    "5298e12811895fa0fe45178bb6ed0dd9d9be5d87d74857d64d30727187993438" &
    "589f33be2d9fb355accffbafa29a9b4e7b73046c283380815ea906308ff82a32" &
    "32d598bbb188f614efa69130e8fb6f86b8c73ca6e2ba9748e989abd57b0aa17d" &
    "f72666f7ac997ac7b74b3b688bb813762f35119be7ff963a0cbc9208d26b6d15" &
    "0241b2e951a7833e1e7eefc32c0214f99a98c2db81657a064e216a3c19a3e808" &
    "bf3122d14b3ffafe65ea8021d43b978dee8138be44c79fa232ed91b61eae537b" &
    "6fbad627a005a732bc26e29dc427ccb52b28099bce646dcea10676e4e6c7a6c2" &
    "ddcafe83981029489d8a9cfdba53661694756f8758850a9ded0f42b9f8c01be8" &
    "1672aa27b8a11d0348147c7684651486ee7fafcab9b984a358924ca4cb91f297" &
    "d8a5081de1495c520a20133ea018f3b92c799afa7e0624fc6c4a657fcce17388" &
    "2281b67bb10fbc29f7c4891db55d089b138b39b40db54c1a293ba693b8150a10" &
    "96aea465adec8fe0ff6c8cec0bbec2d9832ae1ffd1ecd18477fd77acb85a6bb7" &
    "cd8ebbc499a9ba0c1a8f10e3bffa503793d45be56ea6244ae654498d875b5639" &
    "7c86327d9c8eb6839b8eafa88b8b4a497b09742b7d041df601c6fe168936f3eb" &
    "8ba140e2fc8bb6d85e6ccc3ddefb668c2214d20e33049f079e96cea308cbafd0" &
    "860b372ee55fde63904912a662e7530bde20a9e2c84016d224fe91450995671f" &
    "2f3b6c8d95ab5053f5bbc3ca406494b2e4a115f5f4f315b233854a1b412e79b1" &
    "51d9ba0f3719a98652f9d0f985045ab990d924021972612585603e4fe35e8cac" &
    "52ddffac037162912b77fa3a5ebf0b8a563f0b316bff020a66b84f401e562bb1" &
    "5828eeef6eee215efbab6b9985e9702c81b9e761e9db61c7c5aa2a9b12855731" &
    "63f7c0672d79d96be1bb8012aedae931e9a7f3bf185de2661679b17c1092a934" &
    "4f5661c4ec68333daec920d36ce0d3348b94ac84144d82d00efd67781c25f765" &
    "9af72c5d933a4bb34013e7abacf99f035de75cf2248ad2f5b3ae3bab85c55a0d" &
    "0f981de687696f92fd91b67253889dae0de3064fadf2ab9512f9e022752aa828" &
    "e08b592bef0e381494d8a8770a69b52caa0416a03ebc686670469968386bd0bc" &
    "fc4e1c0e9f7e6815f999adf97f71262d5d45d59dccf2abf5edc726424f3f0b05" &
    "9e862bb3018e9caed23f4083423809c6c4c56d4ce2e9f93654c9019d67322cab" &
    "46b35d4aaed8cda8e7d713724c3a89679f4e4c756babffe8974a4d233e3aee44" &
    "7cef5941dc1d1b81f5d52ed0b118ecce27bac9786cf0c82e5e1e3d35d3c21733" &
    "7fba1558149de82aedbc88ffbfbf8587e1f7c42dacb8a656202c40e017a6b7e3" &
    "5c88db72b3263442d85ccf286c0061a0c891fc031491725e5df2f57e30ed79e1" &
    "2619653ebe5470b9da75f07aa0b4a3895d22a79e8eb4ebb1bb2a07270547d6d7")
  let ssExpected = hex(
    "a401d0e294c3de8d601990ee23839ba513ec66fb4c93053809e71048de983ebb")
  check ek == ekExpected
  check ct.len == mlkemAlgo.mlkemCtSize(mlkemAlgo.mk768)
  check mlkemAlgo.mlkemDecaps(mlkemAlgo.mk768, dk, ct) ==
    toArray[32](ssExpected)
