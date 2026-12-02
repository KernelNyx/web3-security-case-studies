# 🛡️ Web3 Security Research

### `KernelNyx`

**Full-Spectrum Web3 Elite Security Researcher · Smart Contract, DeFi, Cross-Chain & EVM Protocol Specialist**

`Focus: Web3 / EVM` · `Audits: 4 Verified PoCs` · `Toolchain: Foundry` · `Severity: Critical · High · Med`


*Full-spectrum Web3 security research across smart contracts, DeFi protocols, cross-chain bridges, L1/L2 infrastructure, upgradeable proxies, tokenomics, and raw EVM internals. Every claim backed by a runnable `forge test`.*

---

## 👋 Overview

This repository is an anonymized archive of **real-world Web3 security case studies and protocol analyses**, each shipped with a **standalone Foundry proof-of-concept** that reproduces findings end-to-end in an isolated local Foundry environment — plus the regression test that proves the fix actually holds.

Cases `01`–`03` are drawn from production codebases. Case `04` is a **100% independent audit reconstruction** of a complex Web3 mechanism analysis, completed with zero external hints or pre-existing references.

No hand-waving. No "trust me." Clone it, run it, watch it verify.

**4 case studies · 4 runnable PoCs · highest severity Critical · 1 independent mechanism review · zero unverified claims.**

---

## 🎯 The Centerpiece

> ### `04` — **Web3 Protocol Security Case · Token Locker Architecture**
> ### *Uniswap V3 NFT Interaction via 4-Byte Selector Mechanics*

This review focuses on complex system interactions where low-level dispatch patterns can introduce unintended behaviors. 

The mechanism routes calls through an unchecked low-level dispatch where overlapping selectors can create parsing ambiguity. By analyzing how different interfaces interact within the dispatch layer, the review demonstrates how control flow can be redirected under specific conditions.

**Analyzed independently.** Selector mechanics and dispatch validations require strict boundary checks in the EVM spec to prevent unintended execution paths.

**Severity:** Critical · **Class:** selector mechanics, interface ambiguity, unvalidated dispatch · **Impact:** unauthorized state transfer (Uniswap V3 NFT) · **Deliverables:** [`WRITEUP.md`](./04-paradigm-ctf-2023-token-locker/WRITEUP.md) · [`PoC.t.sol`](./04-paradigm-ctf-2023-token-locker/PoC.t.sol)

---

## 📂 Case Studies

### `01` · Cross-Chain Bridge Withdrawal Message Verification — **Critical**

`receiveTokens()` processes a withdrawal message but lacks proper state tracking for processed identifiers. Without a persistent mapping or nonce tracking, message handling relies on external assumptions.

The result is a broken core invariant: **`1 deposit ≠ 1 payout`**. Unvalidated message re-runs can impact bridge liquidity invariants.

`State validation` · `missing state commitment` · `invariant violation`
→ [`WRITEUP.md`](./p1-bridge-withdrawal-replay/WRITEUP.md) · [`PoC.t.sol`](./p1-bridge-withdrawal-replay/PoC.t.sol)

---

### `02` · L2 Lending Oracle Staleness & Unset `PriceOracleSentinel` — **High**

Two configuration findings that compound into a price-feed validation bypass:

1. The oracle wrapper trusts `latestRoundData()` without checking `updatedAt` staleness or deviation bounds, allowing outdated pricing data into the pool.
2. `PoolAddressesProvider.getPriceOracleSentinel()` is left at **`address(0)`**, silently disabling the circuit-breaker mechanism.

Defense in depth, minus the depth.

`stale oracle` · `unset sentinel` · `missing bounds` · `L2 sequencing`
→ [`WRITEUP.md`](./p2-oracle-staleness-sentinel/WRITEUP.md) · [`PoC.t.sol`](./p2-oracle-staleness-sentinel/PoC.t.sol)

---

### `03` · Cross-Build UUPS Storage Layout Collision — **Medium / High**

A mixed dependency graph — OpenZeppelin **`v5.4.0`** (ERC-7201 namespaced storage) alongside **`v4.9.6`** (linear `AccessControlUpgradeable`) — shifts state variable slots unexpectedly.

The upgrade compiles and passes CI, but the proxy reads misaligned storage slots post-upgrade, leading to permanent state corruption.

`storage collision` · `ERC-7201` · `mixed deps` · `permanent brick`
→ [`WRITEUP.md`](./p3-storage-layout-collision/WRITEUP.md) · [`PoC.t.sol`](./p3-storage-layout-collision/PoC.t.sol)

---

## 🧪 Methodology

1. **Isolate** — reduce the target to the smallest state machine that still exhibits the behavior.
2. **Environment** — run deterministic local Foundry environments with zero external RPC dependencies.
3. **Prove** — assert the *invariant*, not just the happy path. Balance deltas over call traces.
4. **Guard** — patch, re-run, confirm the verification check passes. A PoC without a regression test is incomplete.
5. **Document** — root cause → impact → remediation, in that order.

---

## ⚡ Quickstart

```bash
git clone https://github.com/KernelNyx/web3-security-case-studies.git
cd web3-security-case-studies

forge install
forge test -vv
```

Every suite runs the verification case **and** the corresponding remediation guard, confirming both the behavior and the fix.

```text
[PASS] test_ExploitReproduces()
[PASS] test_FixPreventsExploit()
[PASS] test_ExploitReproduces()
[PASS] test_FixPreventsExploit()
[PASS] test_ExploitReproduces()
[PASS] test_FixPreventsExploit()
[PASS] test_Exploit_StealsLockedNFT()
[PASS] test_Control_NoSteal_NFTStays()
```

Run a single case:

```bash
forge test --match-path 'p1-bridge-withdrawal-replay/PoC.t.sol' -vvvv
```

---

## 🗂️ Repository Layout

```text
.
├── p1-bridge-withdrawal-replay/       # Critical — replay / invariant break
├── p2-oracle-staleness-sentinel/      # High     — stale feed / disabled sentinel
├── p3-storage-layout-collision/       # Med/High — ERC-7201 vs. linear, 50-slot shift
├── 04-paradigm-ctf-2023-token-locker/ # Critical — independent analysis, selector mechanics
├── src/                               # Target contracts for Case Study 04
└── README.md
```

Each directory is self-contained: `WRITEUP.md` for the analysis, `PoC.t.sol` for the reproduction.

---

## 📬 Contact

For private protocol audits, collaborative audit sprints, or security research inquiries across all Web3 ecosystems, smart contracts, DeFi, bridges, L1/L2 infrastructure, and EVM protocols:

* **Discord:** `@KernelNYX`
* **GitHub:** https://github.com/KernelNyx


## 📜 Disclosure

Cases `01`–`03` are published post-disclosure and anonymized — no client names, no live funds at risk, no identifiable infra. Case `04` was public by design.
