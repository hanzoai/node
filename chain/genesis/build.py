# Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause-Eco
"""Build chain/genesis/{testnet,devnet}.json from chain/genesis/inputs/.

AI is a fair launch (HIP-0001 as decided 2026-12-12): a 1T hard cap, all of it
mined through PoAI. Genesis carries no premine, no DAO balance and no pool
balance. What genesis does carry:

  - the governance predeploys (luxfi/standard poai-params): Timelock, Governor,
    PoAIParams, WAI, SI, xSI, veSI, AIMinter — code and storage, zero AI;
  - the warp precompile marker every Lux-family chain carries;
  - on testnet and devnet only, one TEST-ONLY faucet line;
  - on mainnet, the replay ledger's lines (inputs/replay/), which are mined
    supply. Until they arrive mainnet is not built.

Same inputs, same bytes: output is canonical JSON (sorted keys, two-space
indent, trailing newline), and ACCOUNTING.md / accounting.json record the
sha256 of every input and output.

    python3 chain/genesis/build.py            # build, then assert outputs match
    python3 chain/genesis/build.py --check    # fail if outputs differ from a rebuild
"""
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
IN = HERE / "inputs"
WEI = 10**18
HARD_CAP = 1_000_000_000_000 * WEI  # 1T AI, HIP-0001, all of it mined
WARP = "0200000000000000000000000000000000000005"


def load(path):
    return json.loads(path.read_text())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canon(doc):
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def addr(a):
    a = a.lower()
    return a if a.startswith("0x") else "0x" + a


def build(name, net):
    config = load(IN / "config.json")
    config["chainId"] = net["chainId"]
    doc = load(IN / "header.json")
    doc["timestamp"] = hex(net["timestamp"])
    doc["config"] = config

    lines = []  # (address, purpose, wei)
    alloc = {WARP: {"balance": "0x0", "code": "0x01", "nonce": "0x1"}}
    lines.append((addr(WARP), "warp precompile marker", 0))

    names = {addr(v): k for k, v in load(IN / "poai-params/hanzo-genesis-addresses.json").items() if isinstance(v, str) and v.startswith("0x")}
    for a, acct in sorted(load(IN / "poai-params/hanzo-genesis-state.json").items()):
        if int(acct["balance"], 16) != 0:
            raise SystemExit(f"{name}: governance predeploy {a} carries a balance; the fair launch allows none")
        alloc[addr(a)] = acct
        lines.append((addr(a), f"governance predeploy {names.get(addr(a), '?')}", 0))

    faucet = net.get("faucet")
    if faucet:
        if name == "mainnet":
            raise SystemExit("mainnet never carries a faucet")
        wei = int(faucet["amount_ai"]) * WEI
        a = addr(faucet["address"])
        if a in alloc:
            raise SystemExit(f"{name}: faucet {a} collides with another line")
        alloc[a] = {"balance": hex(wei)}
        lines.append((a, faucet["purpose"], wei))

    doc["alloc"] = alloc
    supply = sum(w for _, _, w in lines)
    test = sum(w for a, p, w in lines if p.startswith("TEST-ONLY"))
    mined = supply - test
    # Supply invariant: genesis supply = replay minted (+ test-only faucet on
    # test networks); remaining mineable = hard cap - replay minted.
    if mined != 0:
        raise SystemExit(f"{name}: {mined} wei of non-test supply without a replay ledger")
    if supply > HARD_CAP:
        raise SystemExit(f"{name}: genesis supply exceeds the hard cap")
    table = {"hardCapWei": str(HARD_CAP), "genesisSupplyWei": str(supply), "testOnlyWei": str(test),
             "replayMintedWei": "0", "remainingMineableWei": str(HARD_CAP - mined)}
    return doc, lines, table


def main():
    check = "--check" in sys.argv
    nets = load(IN / "networks.json")
    inputs = {str(p.relative_to(HERE)): sha(p) for p in sorted(IN.rglob("*.json"))}
    report = {"inputs": inputs, "builder": sha(pathlib.Path(__file__)), "networks": {}}
    md = ["# Hanzo chain genesis — accounting", "",
          "Built by `chain/genesis/build.py` from `chain/genesis/inputs/`. Rerun it; every number here must come back identical.", "",
          "AI: 1T hard cap, all of it mined through PoAI. No premine, no DAO allocation, no pool balance.", ""]
    stale = []
    for name, net in nets.items():
        if "held" in net:
            report["networks"][name] = {"held": net["held"]}
            md += [f"## {name}", "", f"Not built: {net['held']}.", ""]
            continue
        doc, lines, table = build(name, net)
        out = HERE / f"{name}.json"
        text = canon(doc)
        if check:
            if not out.exists() or out.read_text() != text:
                stale.append(name)
        else:
            out.write_text(text)
        h = hashlib.sha256(text.encode()).hexdigest()
        report["networks"][name] = {"chainId": net["chainId"], "networkId": net["networkId"], "timestamp": net["timestamp"],
                                    "file": f"chain/genesis/{name}.json", "sha256": h, "supply": table,
                                    "allocations": [{"address": a, "purpose": p, "wei": str(w)} for a, p, w in lines]}
        roots = load(HERE / "roots.json").get(name, {}) if (HERE / "roots.json").exists() else {}
        if roots and roots["sha256"] == h:
            report["networks"][name].update(genesisHash=roots["genesisHash"], stateRoot=roots["stateRoot"])
            root_line = f"Genesis hash `{roots['genesisHash']}`, state root `{roots['stateRoot']}` (roots.json: read from a booted node)."
        else:
            root_line = "Genesis hash and state root: not yet recorded for this file (roots.json)."
        md += [f"## {name} — chain {net['chainId']}, network {net['networkId']}", "",
               f"`{name}.json` sha256 `{h}`, genesis time {net['timestamp']}.", "", root_line, "",
               "| address | purpose | AI |", "|---|---|---|"]
        md += [f"| `{a}` | {p} | {w / WEI:g} |" for a, p, w in lines]
        md += ["", "| supply | wei |", "|---|---|"] + [f"| {k} | {v} |" for k, v in table.items()] + [""]
    md += ["## Inputs", "", "| file | sha256 |", "|---|---|"] + [f"| `{k}` | `{v}` |" for k, v in inputs.items()] + [""]
    md += ["## Historical note", "",
           "The chain this replaces (genesis `0xb4a9545d…9dc1`) ran 2026-12-06T20:42:11Z to 2026-12-11T21:13:24Z and halted at "
           "45,121 (`0xf1e33ba8…09db`, state root `0x0112d5e1…157a`). It held 52,610 zero-value self-transfers from the traffic "
           "generator, no contracts and no third-party holders. Nothing carries forward: Hanzo starts new. The export is archived "
           "with its sha256 (`e3255465…41db`) under `/data/_archive/hanzo-chain-20261212/export/` on the validator hosts.", ""]
    if check:
        if stale:
            raise SystemExit(f"stale genesis: {', '.join(stale)}; run chain/genesis/build.py")
        return
    (HERE / "accounting.json").write_text(canon(report))
    (HERE / "ACCOUNTING.md").write_text("\n".join(md))


if __name__ == "__main__":
    main()
