# Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause-Eco
"""Fair-launch invariants of the committed genesis files (HIP-0001).

    python3 -m unittest discover -s chain/genesis -p 'test_*.py'
"""
import json
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
NETS = json.loads((HERE / "inputs/networks.json").read_text())
WEI = 10**18
HARD_CAP = 1_000_000_000_000 * WEI


def genesis(name):
    return json.loads((HERE / f"{name}.json").read_text())


def funded(doc):
    return {a.lower().removeprefix("0x"): int(v.get("balance", "0x0"), 16)
            for a, v in doc["alloc"].items() if int(v.get("balance", "0x0"), 16) > 0}


def allowed(name):
    """The only addresses that may hold a balance at genesis. Mainnet has none:
    no premine, no DAO, no pool, no faucet; AI exists only once PoAI mints it."""
    net = NETS[name]
    out = set()
    if name != "mainnet":
        if "faucet" in net:
            out.add(net["faucet"]["address"].lower().removeprefix("0x"))
        names = json.loads((HERE / f"inputs/poai-params/hanzo-genesis-addresses-{net['chainId']}.json").read_text())
        for k in ("claims", "provider"):
            if "replay" in net:
                r = net["replay"][k]
                a = names[r["predeploy"]] if "predeploy" in r else r["address"]
                out.add(a.lower().removeprefix("0x"))
    return out


class FairLaunch(unittest.TestCase):
    def test_no_balance_outside_the_allowed_addresses(self):
        for name in NETS:
            extra = set(funded(genesis(name))) - allowed(name)
            self.assertFalse(extra, f"{name}: balance at non-allowed address(es) {sorted(extra)}")

    def test_mainnet_genesis_supply_is_zero(self):
        self.assertEqual(funded(genesis("mainnet")), {})

    def test_supply_never_exceeds_the_hard_cap(self):
        for name in NETS:
            self.assertLessEqual(sum(funded(genesis(name)).values()), HARD_CAP, name)

    def test_chain_id_equals_network_id_everywhere(self):
        for name, net in NETS.items():
            g = genesis(name)["config"]
            self.assertEqual(net["chainId"], net["networkId"], name)
            self.assertEqual(g["chainId"], net["chainId"], name)
            self.assertEqual(g["aiMiningConfig"]["chainId"], net["chainId"], name)
            self.assertEqual(g["aiMiningConfig"]["networkId"], net["networkId"], name)

    def test_mainnet_ids(self):
        g = genesis("mainnet")["config"]
        self.assertEqual((g["chainId"], g["aiMiningConfig"]["networkId"]), (36963, 36963))

    def test_attesters_are_a_two_thirds_quorum_of_ml_dsa_65_keys(self):
        for name in NETS:
            m = genesis(name)["config"]["aiMiningConfig"]
            n, t = len(m["attesters"]), m["threshold"]
            self.assertTrue(3 * t > 2 * n and t <= n, name)
            self.assertEqual(len(set(m["attesters"])), n, name)
            self.assertTrue(all(len(bytes.fromhex(k[2:])) == 1952 for k in m["attesters"]), name)

    def test_placeholders_are_declared_not_silent(self):
        # A network that carries a stand-in A-chain id must say so in its inputs.
        for name in NETS:
            m = genesis(name)["config"]["aiMiningConfig"]
            if m["aChainId"] == "0x" + "ee" * 32:
                self.assertIn("poai.aChainId", NETS[name].get("placeholders", []), name)


if __name__ == "__main__":
    unittest.main()
