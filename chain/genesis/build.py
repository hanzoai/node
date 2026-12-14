# Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause-Eco
"""Build chain/genesis/{testnet,devnet}.json from chain/genesis/inputs/.

AI is a fair launch (HIP-0001 as decided 2026-12-12): a 1T hard cap, all of it
mined through PoAI. Genesis carries no premine, no DAO balance and no pool
balance. What genesis does carry:

  - the governance predeploys (luxfi/standard poai-params): Timelock, Governor,
    PoAIParams, WAI, SI, xSI, veSI, AIMinter — code and storage, zero AI;
  - the warp precompile marker every Lux-family chain carries;
  - Proof-of-AI (`aiMiningConfig`, HIP-1479): the A-chain and the attester
    set whose quorum signs every mined credit — the only way AI is issued;
  - on testnet and devnet only, one TEST-ONLY faucet line;
  - on mainnet nothing else: no balance anywhere. The historic replay is mined
    supply and enters through the claim contract once the owner names it; until
    then mainnet's supply at genesis is zero.

Mainnet's A-chain id, attester keys and clock are PLACEHOLDERS marked in
inputs/networks.json (`placeholders`). `--release` refuses to build while any
remain.

Same inputs, same bytes: output is canonical JSON (sorted keys, two-space
indent, trailing newline), and ACCOUNTING.md / accounting.json record the
sha256 of every input and output.

    python3 chain/genesis/build.py            # build, then assert outputs match
    python3 chain/genesis/build.py --check    # fail if outputs differ from a rebuild
    python3 chain/genesis/build.py --release  # fail while any network still has placeholders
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
# True once vendor/lux-evm serves the ML-DSA precompile at 0x12202. Until then
# the node would write the activation marker but answer nothing behind it.
MLDSA = True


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

    # Governance predeploys, one fragment pair per chain: the Guardian's and
    # GenesisClaim's immutables name each network's own signer and chain id.
    cid = net["chainId"]
    names = {addr(v): k for k, v in load(IN / f"poai-params/hanzo-genesis-addresses-{cid}.json").items() if isinstance(v, str) and v.startswith("0x")}
    for a, acct in sorted(load(IN / f"poai-params/hanzo-genesis-state-{cid}.json").items()):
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

    replay_wei = 0
    rp = net.get("replay")
    if rp:
        R = IN / "replay"
        sums = dict(reversed(l.split("  ", 1)) for l in (R / "SHA256SUMS").read_text().splitlines() if "  " in l)
        for f in ("genesis-fragment.json", "claims.csv", "attestations.json", "summary.json"):
            if sums.get(f) != sha(R / f):
                raise SystemExit(f"{name}: replay {f} does not match the ledger's SHA256SUMS")
        frag = load(R / "genesis-fragment.json")
        summ = load(R / "summary.json")
        claims_wei = int(frag["alloc"]["CLAIM_CONTRACT_ADDRESS_PLACEHOLDER"]["balance"], 16)
        provider_wei = int(frag["alloc"]["PROVIDER_ADDRESS_PLACEHOLDER"]["balance"], 16)
        rows = (R / "claims.csv").read_text().splitlines()[1:]
        if sum(int(r.split(",")[1]) for r in rows) != claims_wei or int(frag["claims"]["total_wei"]) != claims_wei:
            raise SystemExit(f"{name}: sum of claims.csv is not the claims balance")
        if len(rows) != frag["claims"]["leaves"] or frag["claims"]["merkle_root"] != summ["merkle"]["root"]:
            raise SystemExit(f"{name}: claims leaves or root disagree between fragment and summary")
        if summ["merkle"]["epochs"] != rp["epochs"]:
            raise SystemExit(f"{name}: ledger has {summ['merkle']['epochs']} epochs, genesis expects {rp['epochs']}")
        era0_cap = HARD_CAP // 2
        if claims_wei + provider_wei > era0_cap:
            raise SystemExit(f"{name}: replay exceeds the era-0 cap")
        for who, wei, label in ((rp["claims"], claims_wei, "replay user claims"), (rp["provider"], provider_wei, "replay Hanzo provider share")):
            if "predeploy" in who:
                # Replay lands on a governance predeploy: the Timelock holds the
                # provider share, GenesisClaim the users' claims. The balance joins
                # the predeploy's own code and storage.
                a = next((k for k, v in names.items() if v == who["predeploy"]), None)
                if a is None or a not in alloc:
                    raise SystemExit(f"{name}: replay predeploy {who['predeploy']} is not in the chain's governance state")
                alloc[a]["balance"] = hex(int(alloc[a].get("balance", "0x0"), 16) + wei)
                lines.append((a, f"{label} — held by predeploy {who['predeploy']}", wei))
                continue
            a = addr(who["address"])
            if a in alloc:
                raise SystemExit(f"{name}: {a} collides with another line")
            alloc[a] = {"balance": hex(wei)}
            lines.append((a, f"{label} — {who['label']}", wei))
        replay_wei = claims_wei + provider_wei

    poai = net.get("poai")
    if poai:
        # Proof-of-AI (HIP-1479) at 0x0300..00, in Go's ai.Config shape: the
        # activation under `upgrade`, the A-chain it trusts, and the ML-DSA-65
        # attester set whose more-than-two-thirds quorum signs every credit.
        keys = load(IN / poai["attesters"])
        n, t = len(keys), poai["threshold"]
        if n < 1 or len(set(keys)) != n or any(len(bytes.fromhex(k[2:])) != 1952 for k in keys):
            raise SystemExit(f"{name}: attesters must be distinct ML-DSA-65 public keys")
        if 3 * t <= 2 * n or t > n:
            raise SystemExit(f"{name}: threshold {t} of {n} is not more than two thirds")
        if len(bytes.fromhex(poai["aChainId"][2:])) != 32:
            raise SystemExit(f"{name}: aChainId is not 32 bytes")
        config["aiMiningConfig"] = {
            "upgrade": {"blockTimestamp": 0},
            "chainId": net["chainId"],
            "networkId": net["networkId"],
            "aChainId": poai["aChainId"],
            "generation": poai["generation"],
            "attesters": keys,
            "threshold": t,
            "asset": "native",
            "genesisStart": poai["genesisStart"],
        }
    if MLDSA:
        # ML-DSA verify at 0x12202, which the Guardian checks its signers
        # through. The Rust parser reads blockTimestamp at the key's own level.
        config["mldsaConfig"] = {"blockTimestamp": 0}

    doc["alloc"] = alloc
    supply = sum(w for _, _, w in lines)
    test = sum(w for a, p, w in lines if p.startswith("TEST-ONLY"))
    mined = supply - test
    # Supply invariant: genesis supply = replay minted (+ test-only faucet on
    # test networks); remaining mineable = hard cap - replay minted.
    if mined != replay_wei:
        raise SystemExit(f"{name}: non-test supply {mined} wei is not the replay ledger's {replay_wei} wei")
    if supply > HARD_CAP:
        raise SystemExit(f"{name}: genesis supply exceeds the hard cap")
    table = {"hardCapWei": str(HARD_CAP), "genesisSupplyWei": str(supply), "testOnlyWei": str(test),
             "replayMintedWei": str(replay_wei), "remainingMineableWei": str(HARD_CAP - mined)}
    if rp:
        summ = load(IN / "replay/summary.json")
        table.update(claimsRoot=summ["merkle"]["root"], epochsRoot=summ["merkle"]["epochs_root"],
                     genesisEmissionRoot=summ["merkle"]["genesis_emission_root"], replayEpochs=str(rp["epochs"]),
                     era0CapWei=str(HARD_CAP // 2), era0UsedWei=str(replay_wei), era0RemainingWei=str(HARD_CAP // 2 - replay_wei))
    if poai:
        m = config["aiMiningConfig"]
        table.update(poaiAChainId=m["aChainId"], poaiGeneration=str(m["generation"]),
                     poaiAttesters=str(len(m["attesters"])), poaiThreshold=str(m["threshold"]),
                     poaiGenesisStart=str(m["genesisStart"]))
    return doc, lines, table


def main():
    check = "--check" in sys.argv
    nets = load(IN / "networks.json")
    if "--release" in sys.argv:
        held = {n: v["placeholders"] for n, v in nets.items() if v.get("placeholders")}
        if held:
            raise SystemExit(f"placeholders remain, not a release: {held}")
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
                                    "placeholders": net.get("placeholders", []),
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
