# Hanzo chain genesis — accounting

Built by `chain/genesis/build.py` from `chain/genesis/inputs/`. Rerun it; every number here must come back identical.

AI: 1T hard cap, all of it mined through PoAI. No premine, no DAO allocation, no pool balance.

## mainnet

Not built: genesis supply is the replay ledger (inputs/replay/) — not yet delivered.

## testnet — chain 36962, network 36962

`testnet.json` sha256 `29c7f786a8ff053cbd3bd048a4967d0ff69a5792dbdb346fab8ec5de129243b2`, genesis time 1797120000.

Genesis hash `0x3bba7e559281bd9fdfc932cf9556ff142677278269a3b04c5a3ca1456e6a29e3`, state root `0x3fd9f0084aeec8df4247bdd45e2e3c84374abc6f22d4b0e91e46312ccc90898b` (roots.json: read from a booted node).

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

| supply | wei |
|---|---|
| hardCapWei | 1000000000000000000000000000000 |
| genesisSupplyWei | 10000000000000000000000 |
| testOnlyWei | 10000000000000000000000 |
| replayMintedWei | 0 |
| remainingMineableWei | 1000000000000000000000000000000 |

## devnet — chain 36964, network 36964

`devnet.json` sha256 `f05a174bdc7b943e7ed95cdfa8600373627aeb345cb58caae91fa719d15ef805`, genesis time 1797120000.

Genesis hash `0x5337e3683663bcd6fbc3407e28154067d2d56d7b37c9c0d7848fa002330240b3`, state root `0x6e6bc9ef2e9edc0ceaaa6047708d44f23620b4b1af866777bcfff0c5bb6d727f` (roots.json: read from a booted node).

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

| supply | wei |
|---|---|
| hardCapWei | 1000000000000000000000000000000 |
| genesisSupplyWei | 10000000000000000000000 |
| testOnlyWei | 10000000000000000000000 |
| replayMintedWei | 0 |
| remainingMineableWei | 1000000000000000000000000000000 |

## Inputs

| file | sha256 |
|---|---|
| `inputs/config.json` | `1c0d7a1c3cafa42feb00dbb3fea2dabbc4ad25d8ef4e0584befd5d3683c5b369` |
| `inputs/header.json` | `268c09cb5276d6c509e9106c6d3b6b000ec10e58b47720108942ae8d9942ae1b` |
| `inputs/networks.json` | `b8230c300c809b30be027e216e643599a5ac9cb6c46da63d65609f3f0ee7034a` |
| `inputs/poai-params/hanzo-genesis-addresses.json` | `3c3616fe2d6ac9858c8df54248d49d126bf8e94fc22c2c0e44912b4128aa8797` |
| `inputs/poai-params/hanzo-genesis-state.json` | `a204a7fdc7f0a04e591984f596311683987dff7140f93f53e9c0d32b609476b2` |
| `inputs/source.json` | `65aca2bd1f21780d1c1b8c308e47432d6ff9ef19e482011dc399f1fd9cece8eb` |

## Historical note

The chain this replaces (genesis `0xb4a9545d…9dc1`) ran 2026-12-06T20:42:11Z to 2026-12-11T21:13:24Z and halted at 45,121 (`0xf1e33ba8…09db`, state root `0x0112d5e1…157a`). It held 52,610 zero-value self-transfers from the traffic generator, no contracts and no third-party holders. Nothing carries forward: Hanzo starts new. The export is archived with its sha256 (`e3255465…41db`) under `/data/_archive/hanzo-chain-20261212/export/` on the validator hosts.
