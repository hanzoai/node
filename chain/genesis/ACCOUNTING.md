# Hanzo chain genesis — accounting

Built by `chain/genesis/build.py` from `chain/genesis/inputs/`. Rerun it; every number here must come back identical.

AI: 1T hard cap, all of it mined through PoAI. No premine, no DAO allocation, no pool balance.

## mainnet — chain 36963, network 36963

`mainnet.json` sha256 `1c8596deefd2f609eadeba13673235bbd0a75ded2187e7a8997dbcd31fe32628`, genesis time 1800000000.

Genesis hash and state root: not yet recorded for this file (roots.json).

| address | purpose | AI |
|---|---|---|
| `0x0200000000000000000000000000000000000005` | warp precompile marker | 0 |
| `0x000000000000000000000000000000000000a100` | governance predeploy deployer | 0 |
| `0x0167d15ba5fafb7138047963ae17bada3b4a0a06` | governance predeploy WAI | 0 |
| `0x2ff919bef0b21db5f727c8b3689b3ef4a1b9a7a3` | governance predeploy xSI | 0 |
| `0x65ab6ab13aa15cf5f6be54c8659ae458b00fc82f` | governance predeploy GovMinter | 0 |
| `0x940fdfaef5707529f868c777352917850a5f7339` | governance predeploy Timelock | 0 |
| `0x97a6462572afbe1efb95e1ba45475b7417301621` | governance predeploy Governor | 0 |
| `0xa9936cb5a71838a2f1f4291434be2d088e7abd02` | governance predeploy GenesisClaim | 0 |
| `0xade1b3e804edb730fa8fba26e1921dd11821560c` | governance predeploy Guardian | 0 |
| `0xdbcb89907934670b3f88efc815bc51ae0a132e1b` | governance predeploy veSI | 0 |
| `0xeaf28177c267b0c989e41c07794def7a6d8b62fc` | governance predeploy PoAIParams | 0 |
| `0xeec3aa8ab4656e06e1bd0824c2e2d33929973709` | governance predeploy SI | 0 |

| supply | wei |
|---|---|
| hardCapWei | 1000000000000000000000000000000 |
| genesisSupplyWei | 0 |
| testOnlyWei | 0 |
| replayMintedWei | 0 |
| remainingMineableWei | 1000000000000000000000000000000 |
| poaiAChainId | 0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee |
| poaiGeneration | 1 |
| poaiAttesters | 4 |
| poaiThreshold | 3 |
| poaiGenesisStart | 1800000000 |

## testnet — chain 36962, network 36962

`testnet.json` sha256 `f626a505e64288fdc64d475559014abfaecf9f9768a84fa0a62b5e8d4a6ee924`, genesis time 1797120000.

Genesis hash `0x8130972adc6d6fd938068051545092a93ca35562c7b30f0a1c4e9049cb9250a5`, state root `0xa096343e95e770d3c824457e97ab27cee6256af9fa8ce2451a387c73f0444b6c` (roots.json: read from a booted node).

| address | purpose | AI |
|---|---|---|
| `0x0200000000000000000000000000000000000005` | warp precompile marker | 0 |
| `0x000000000000000000000000000000000000a100` | governance predeploy deployer | 0 |
| `0x0167d15ba5fafb7138047963ae17bada3b4a0a06` | governance predeploy WAI | 0 |
| `0x2ff919bef0b21db5f727c8b3689b3ef4a1b9a7a3` | governance predeploy xSI | 0 |
| `0x65ab6ab13aa15cf5f6be54c8659ae458b00fc82f` | governance predeploy GovMinter | 0 |
| `0x940fdfaef5707529f868c777352917850a5f7339` | governance predeploy Timelock | 0 |
| `0x97a6462572afbe1efb95e1ba45475b7417301621` | governance predeploy Governor | 0 |
| `0xa9936cb5a71838a2f1f4291434be2d088e7abd02` | governance predeploy GenesisClaim | 0 |
| `0xade1b3e804edb730fa8fba26e1921dd11821560c` | governance predeploy Guardian | 0 |
| `0xdbcb89907934670b3f88efc815bc51ae0a132e1b` | governance predeploy veSI | 0 |
| `0xeaf28177c267b0c989e41c07794def7a6d8b62fc` | governance predeploy PoAIParams | 0 |
| `0xeec3aa8ab4656e06e1bd0824c2e2d33929973709` | governance predeploy SI | 0 |
| `0xde965e1bbde0519c640826d660a94fa7a87d0017` | TEST-ONLY faucet; mainnet never has one | 10000 |
| `0x4c86029c07cdc56ec02e43057952af0571e6e7e2` | replay user claims — keccak256('hanzo.replay.claims.placeholder.v1')[12:] — no key, no code: replay user claims held until the claim contract lands (rehearsal) | 64353.8 |
| `0xfec04beae54421a83ce53847efc5c4c33f45300d` | replay Hanzo provider share — keccak256('hanzo.replay.provider.placeholder.v1')[12:] — no key: Hanzo provider share held until its KMS-held address is named (rehearsal) | 16960.2 |

| supply | wei |
|---|---|
| hardCapWei | 1000000000000000000000000000000 |
| genesisSupplyWei | 91314000000000000000000 |
| testOnlyWei | 10000000000000000000000 |
| replayMintedWei | 81314000000000000000000 |
| remainingMineableWei | 999999918686000000000000000000 |
| claimsRoot | 0xc08cb4d9c8ca3b2a39f3f71a4765a41caa598c94c9ca9a46494a73e560aa40dc |
| epochsRoot | 0xb30fc404a7e4dcad9bb11244885220f42eac6a78143d240148d7d22dfe7dd4c6 |
| genesisEmissionRoot | 0x822f11d0bd4530d4bd8d0b13cb0448b5aabb5364321b0459a4b2fbd64587858b |
| replayEpochs | 85 |
| era0CapWei | 500000000000000000000000000000 |
| era0UsedWei | 81314000000000000000000 |
| era0RemainingWei | 499999918686000000000000000000 |
| poaiAChainId | 0xfc8913d6d9d5fcb51bf3dc104c86def9a89135fb0d520103c1bce879b16344e5 |
| poaiGeneration | 1 |
| poaiAttesters | 4 |
| poaiThreshold | 3 |
| poaiGenesisStart | 1789776000 |

## devnet — chain 36964, network 36964

`devnet.json` sha256 `0e1ba302ac51df864f341a4e7a25ef1a94e9c23a39d0259bb5d724bd23095e03`, genesis time 1797120000.

Genesis hash `0x1d049be831c58ebf6731ebc0e6708b9a1c8ec15cfe20193a4723e05f4c74dd38`, state root `0x956997fe08f33c20238d8335c5a59a341b2d31654d140a131d09a83713afe3b1` (roots.json: read from a booted node).

| address | purpose | AI |
|---|---|---|
| `0x0200000000000000000000000000000000000005` | warp precompile marker | 0 |
| `0x000000000000000000000000000000000000a100` | governance predeploy deployer | 0 |
| `0x0167d15ba5fafb7138047963ae17bada3b4a0a06` | governance predeploy WAI | 0 |
| `0x2ff919bef0b21db5f727c8b3689b3ef4a1b9a7a3` | governance predeploy xSI | 0 |
| `0x65ab6ab13aa15cf5f6be54c8659ae458b00fc82f` | governance predeploy GovMinter | 0 |
| `0x940fdfaef5707529f868c777352917850a5f7339` | governance predeploy Timelock | 0 |
| `0x97a6462572afbe1efb95e1ba45475b7417301621` | governance predeploy Governor | 0 |
| `0xa9936cb5a71838a2f1f4291434be2d088e7abd02` | governance predeploy GenesisClaim | 0 |
| `0xade1b3e804edb730fa8fba26e1921dd11821560c` | governance predeploy Guardian | 0 |
| `0xdbcb89907934670b3f88efc815bc51ae0a132e1b` | governance predeploy veSI | 0 |
| `0xeaf28177c267b0c989e41c07794def7a6d8b62fc` | governance predeploy PoAIParams | 0 |
| `0xeec3aa8ab4656e06e1bd0824c2e2d33929973709` | governance predeploy SI | 0 |
| `0x0b53b4cecb1a11fff696cfaaac4907ecc5ca4f10` | TEST-ONLY faucet; mainnet never has one | 10000 |
| `0x4c86029c07cdc56ec02e43057952af0571e6e7e2` | replay user claims — keccak256('hanzo.replay.claims.placeholder.v1')[12:] — no key, no code: replay user claims held until the claim contract lands (rehearsal) | 64353.8 |
| `0xfec04beae54421a83ce53847efc5c4c33f45300d` | replay Hanzo provider share — keccak256('hanzo.replay.provider.placeholder.v1')[12:] — no key: Hanzo provider share held until its KMS-held address is named (rehearsal) | 16960.2 |

| supply | wei |
|---|---|
| hardCapWei | 1000000000000000000000000000000 |
| genesisSupplyWei | 91314000000000000000000 |
| testOnlyWei | 10000000000000000000000 |
| replayMintedWei | 81314000000000000000000 |
| remainingMineableWei | 999999918686000000000000000000 |
| claimsRoot | 0xc08cb4d9c8ca3b2a39f3f71a4765a41caa598c94c9ca9a46494a73e560aa40dc |
| epochsRoot | 0xb30fc404a7e4dcad9bb11244885220f42eac6a78143d240148d7d22dfe7dd4c6 |
| genesisEmissionRoot | 0x822f11d0bd4530d4bd8d0b13cb0448b5aabb5364321b0459a4b2fbd64587858b |
| replayEpochs | 85 |
| era0CapWei | 500000000000000000000000000000 |
| era0UsedWei | 81314000000000000000000 |
| era0RemainingWei | 499999918686000000000000000000 |
| poaiAChainId | 0xd5108165f99cbc3cafbd1168abd8d991945986ed917574f4e479774ff7b15952 |
| poaiGeneration | 1 |
| poaiAttesters | 4 |
| poaiThreshold | 3 |
| poaiGenesisStart | 1789776000 |

## Inputs

| file | sha256 |
|---|---|
| `inputs/config.json` | `b0a1fd44e681efeb74bc584eaf370d2345ba0266c85ab9acee2fdad46288b97d` |
| `inputs/header.json` | `268c09cb5276d6c509e9106c6d3b6b000ec10e58b47720108942ae8d9942ae1b` |
| `inputs/networks.json` | `9f67cf9f214236e7802bbc51e7ee23ab59fc34a6b772717ea04c26b644c1045e` |
| `inputs/poai-devnet-attesters.json` | `860512a6f48672ebed5cdf1b5174bdc9a17d73b369eaffa20bd9019df68c7973` |
| `inputs/poai-mainnet-attesters.json` | `bca4de88ca9e3935305f50609c994bb4ec02f7e1dc2be50edf8ff8e3130893dc` |
| `inputs/poai-params/hanzo-genesis-addresses-36962.json` | `363974c2477ac1a9879093ca9c6ce0fdfd49010fa1297aadf99af2d40a430685` |
| `inputs/poai-params/hanzo-genesis-addresses-36963.json` | `17d0735ccc3a5564f1ddaf972c112e015e17d104d99c34b91b3b886357bab06e` |
| `inputs/poai-params/hanzo-genesis-addresses-36964.json` | `8c40eff5a48f3a2e8f51df924531fcb1fad1d6f87129d1cfb0db09532440268b` |
| `inputs/poai-params/hanzo-genesis-state-36962.json` | `4d829733f4a46b14219f8542205d178518d9cac42b57be2518edea1b1a8624aa` |
| `inputs/poai-params/hanzo-genesis-state-36963.json` | `7725bb46aeec42a603cdb56128044245ddb9fc5818c98c37700c6e140ce8b0ad` |
| `inputs/poai-params/hanzo-genesis-state-36964.json` | `2d7932903dd6518d640c5c86440a9c083c239d9c10bf0f4c619631558ddec8f2` |
| `inputs/poai-testnet-attesters.json` | `6895945d71b2d1cb8af2740d82c9e50f020025e9d751da12cdd51631151e1fcf` |
| `inputs/replay/attestations.json` | `4469ae53d71d65c9f8f312417cd436f38658e73620d4e5bf8f5c648ccfca0775` |
| `inputs/replay/genesis-fragment.json` | `bb923a661500e187a5ade69b8c6f63b9ba5724368c87523a1c8c6f955a2f199f` |
| `inputs/replay/summary.json` | `0fdbb9bb47702d93ae70cc57155fe26a96aeca4dd4a891f428476b5697b41a35` |
| `inputs/source.json` | `6696a1c7109ff85f4278781fbf80c8c06186eb04332a32b15e8f10ef56479035` |

## Historical note

The chain this replaces (genesis `0xb4a9545d…9dc1`) ran 2026-12-06T20:42:11Z to 2026-12-11T21:13:24Z and halted at 45,121 (`0xf1e33ba8…09db`, state root `0x0112d5e1…157a`). It held 52,610 zero-value self-transfers from the traffic generator, no contracts and no third-party holders. Nothing carries forward: Hanzo starts new. The export is archived with its sha256 (`e3255465…41db`) under `/data/_archive/hanzo-chain-20261212/export/` on the validator hosts.
