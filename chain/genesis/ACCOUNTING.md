# Hanzo chain genesis — accounting

Built by `chain/genesis/build.py` from `chain/genesis/inputs/`. Rerun it; every number here must come back identical.

AI: 1T hard cap, all of it mined through PoAI. No premine, no DAO allocation, no pool balance.

## mainnet

Not built: replay ledger is in inputs/replay/; mainnet waits for the claim contract, the KMS-held provider address and the Rust PoAI release.

## testnet — chain 36962, network 36962

`testnet.json` sha256 `ab940c7132426192e4d5f1fa5e81e61e524bb844efe3dbe6c53433a0e0a2dbad`, genesis time 1797120000.

Genesis hash `0xe4caaed31574f5f44d59fb673270e41f0cafcc268bbc5c43309e62b8faa4c6bf`, state root `0xc3db3ba7c83f6acf0cac6f346855c18fbe880d486e912dd3ce48a0f435f30c48` (roots.json: read from a booted node).

| address | purpose | AI |
|---|---|---|
| `0x0200000000000000000000000000000000000005` | warp precompile marker | 0 |
| `0x000000000000000000000000000000000000a100` | governance predeploy deployer | 0 |
| `0x0167d15ba5fafb7138047963ae17bada3b4a0a06` | governance predeploy WAI | 0 |
| `0x2ff919bef0b21db5f727c8b3689b3ef4a1b9a7a3` | governance predeploy xSI | 0 |
| `0x65ab6ab13aa15cf5f6be54c8659ae458b00fc82f` | governance predeploy AIMinter_WAI | 0 |
| `0x940fdfaef5707529f868c777352917850a5f7339` | governance predeploy Timelock | 0 |
| `0x97a6462572afbe1efb95e1ba45475b7417301621` | governance predeploy Governor | 0 |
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

## devnet — chain 36964, network 36964

`devnet.json` sha256 `8ae58274aa21d523570534b94015ff47f51e26870fcb51c9c3f3b4acd7251787`, genesis time 1797120000.

Genesis hash `0x7ee9ed54ae1dc80a956566df69411741ad4eb94fc88deffeb333ce0b05130226`, state root `0x92a7c44e9e76d506878748609ff3050d8638dc019c8bf0c7e503bd5388c9fd4a` (roots.json: read from a booted node).

| address | purpose | AI |
|---|---|---|
| `0x0200000000000000000000000000000000000005` | warp precompile marker | 0 |
| `0x000000000000000000000000000000000000a100` | governance predeploy deployer | 0 |
| `0x0167d15ba5fafb7138047963ae17bada3b4a0a06` | governance predeploy WAI | 0 |
| `0x2ff919bef0b21db5f727c8b3689b3ef4a1b9a7a3` | governance predeploy xSI | 0 |
| `0x65ab6ab13aa15cf5f6be54c8659ae458b00fc82f` | governance predeploy AIMinter_WAI | 0 |
| `0x940fdfaef5707529f868c777352917850a5f7339` | governance predeploy Timelock | 0 |
| `0x97a6462572afbe1efb95e1ba45475b7417301621` | governance predeploy Governor | 0 |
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

## Inputs

| file | sha256 |
|---|---|
| `inputs/config.json` | `1c0d7a1c3cafa42feb00dbb3fea2dabbc4ad25d8ef4e0584befd5d3683c5b369` |
| `inputs/header.json` | `268c09cb5276d6c509e9106c6d3b6b000ec10e58b47720108942ae8d9942ae1b` |
| `inputs/networks.json` | `b68a3b935ec7549b6a02748181076c68b552208debda5b9061171cc44d6663e7` |
| `inputs/poai-params/hanzo-genesis-addresses.json` | `3c3616fe2d6ac9858c8df54248d49d126bf8e94fc22c2c0e44912b4128aa8797` |
| `inputs/poai-params/hanzo-genesis-state.json` | `404b9deee11b268ec6d560b7cb188dcc1fbb5a91a32c8b875cdafebc429f5fa7` |
| `inputs/replay/attestations.json` | `4469ae53d71d65c9f8f312417cd436f38658e73620d4e5bf8f5c648ccfca0775` |
| `inputs/replay/genesis-fragment.json` | `bb923a661500e187a5ade69b8c6f63b9ba5724368c87523a1c8c6f955a2f199f` |
| `inputs/replay/summary.json` | `0fdbb9bb47702d93ae70cc57155fe26a96aeca4dd4a891f428476b5697b41a35` |
| `inputs/source.json` | `4b98ac482789898312d186ef44286d7e21c9a4fa7f9379629cdc5f5066d9b3dc` |

## Historical note

The chain this replaces (genesis `0xb4a9545d…9dc1`) ran 2026-12-06T20:42:11Z to 2026-12-11T21:13:24Z and halted at 45,121 (`0xf1e33ba8…09db`, state root `0x0112d5e1…157a`). It held 52,610 zero-value self-transfers from the traffic generator, no contracts and no third-party holders. Nothing carries forward: Hanzo starts new. The export is archived with its sha256 (`e3255465…41db`) under `/data/_archive/hanzo-chain-20261212/export/` on the validator hosts.
