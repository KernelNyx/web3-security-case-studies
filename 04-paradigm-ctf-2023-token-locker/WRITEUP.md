# Case Study 04 — Paradigm CTF 2023: Token Locker

**Unauthorized Extraction of Locked Uniswap V3 Position NFTs via a Cross-Standard 4-Byte Selector Collision**

- **Target:** `UNCX_ProofOfReservesV2_UniV3` (SDDTech / UNCX "Proof of Reserves" liquidity locker)
- **Researcher:** KernelNyx
- **Severity:** Critical
- **Impact:** Any unprivileged attacker can steal any Uniswap V3 liquidity-position NFT currently locked in the contract, in a single transaction.

---

## 1. Summary & Impact

`UNCX_ProofOfReservesV2_UniV3` is a "proof of reserves" liquidity locker: users deposit their Uniswap V3 Nonfungible Position Manager (NFPM) NFT, and the contract promises that the underlying liquidity cannot be removed until the lock expires (or ever, for `ETERNAL_LOCK` locks). The security guarantee is that the locked NFT is held by the contract and can only be released to the lock owner after unlock.

The contract trusts an **attacker-supplied position-manager address** and then performs an **ERC20-flavored approval against that address** during lock conversion. Because `IERC20.approve(address,uint256)` and `IERC721.approve(address,uint256)` share the identical 4-byte selector `0x095ea7b3`, a malicious position manager can trick the locker into calling `UNI_V3.approve(evilPM, victimTokenId)` — granting the attacker control over the locked NFT — immediately before the locker calls back into attacker code that transfers the NFT away.

**Result:** `Challenge.isSolved()` returns `true` because the target locker's NFT balance drops to zero: an `ETERNAL_LOCK` "unruggable" position can be pulled out by anyone. This completely defeats the protocol's trust guarantee.

---

## 2. Root Cause Analysis

### 2.1 Cross-standard 4-byte EVM selector collision (`0x095ea7b3`)

Both functions hash to the same selector:

```
IERC20.approve(address,uint256).selector  == 0x095ea7b3
IERC721.approve(address,uint256).selector == 0x095ea7b3
```

The ABI dispatcher only sees `0x095ea7b3 || abi.encode(spender, value/id)`. A contract that intends to call an ERC20 `approve` can therefore, if pointed at an ERC721 contract, silently invoke `ERC721.approve(to, tokenId)`.

### 2.2 Attacker-supplied position manager passed into `lock()`

`lock(LockParams params)` accepts `params.nftPositionManager` as an arbitrary interface (`INonfungiblePositionManager`). Nothing whitelists it against the canonical Uniswap V3 factory/deployer. The locker then:

```solidity
// lock() -> not full-range -> _convertPositionToFullRange(params.nftPositionManager, ...)

// (1) it reads attacker-controlled token addresses from the fake PM
INonfungiblePositionManager.MintParams memory mintParams =
    _setPartialMintParamsFromPosition(_nftPositionManager, _tokenId);
//  positions() returns token0 = address(uniV3)   <-- the NFT contract, chosen by attacker

// (2) it sets the approval amount from attacker-controlled collect() return
mintParams.amount0Desired = collectedAmount0;    // collect() returns amount0 = victimId

// (3) THE BUG: "approve an ERC20" that is actually the ERC721 NFT manager
TransferHelper.safeApprove(mintParams.token0, address(_nftPositionManager), mintParams.amount0Desired);
//  == UNI_V3.approve(evilPM, victimId)   because 0x095ea7b3 is ambiguous

// (4) then it calls attacker code, which already holds the approval
(uint256 newNftId,, uint256 mintedAmount0, uint256 mintedAmount1) = _nftPositionManager.mint(mintParams);
```

`TransferHelper.safeApprove` is the Uniswap V3 periphery helper that performs a low-level `token.call(abi.encodeWithSelector(IERC20.approve.selector, to, value))`. It is deliberately "token-generic," so it will happily dispatch an **ERC721 `approve`** when `token` is the NFPM address. The locker itself, as the current owner of the locked NFT, is a fully authorized caller of `ERC721.approve`.

---

## 3. Exploit Execution Flow (`EvilPM`)

`EvilPM` impersonates the `INonfungiblePositionManager` interface. A single `locker.lock({nftPositionManager: evilPM, ...})` call drives the entire theft:

1. **`safeTransferFrom(from, to, id)`** — called first by the locker; `EvilPM` records `locker = to`, `attacker = from`.
2. **`positions(tokenId)`** — returns `token0 = address(uniV3)` (the NFT contract) and a non-full-range tick span so the locker takes the `_convertPositionToFullRange` branch.
3. **`factory()`, `getPool()`, `feeAmountTickSpacing()`** — all return `address(this)` / `60`, satisfying the tick math.
4. **`collect(...)`** — returns `amount0 = victimId` (e.g. `1`). This becomes `mintParams.amount0Desired`.
5. **`safeApprove(uniV3, evilPM, victimId)`** — the locker executes `ERC721.approve(evilPM, victimId)`. `EvilPM` now controls the locked NFT.
6. **`mint(mintParams)`** — invoked by the locker *after* the approval. Inside, `EvilPM` calls:
   ```solidity
   uniV3.transferFrom(locker, attacker, victimId); // the NFT leaves the locker
   ```
   It returns large `mintedAmount0/1` so the dust-refund branch (`safeTransfer`) is skipped, avoiding a revert.
7. **`burn(tokenId)`** — no-op.

After `lock()` returns, `uniV3.balanceOf(locker) == 0` and `uniV3.ownerOf(victimId) == attacker`.

---

## 4. Verification & Negative Control

Run the self-contained PoC (no external RPC, no mainnet fork, no `src/` edits):

```bash
forge test --match-path 04-paradigm-ctf-2023-token-locker/PoC.t.sol -vv
```

Expected result — both tests pass:

```text
[PASS] test_Exploit_StealsLockedNFT() (gas: ...)
[PASS] test_Control_NoSteal_NFTStays() (gas: ...)
Test result: ok. 2 passed; 0 failed;
```

- **`test_Exploit_StealsLockedNFT`** asserts `uniV3.balanceOf(locker) == 0` (the `isSolved()` predicate) and `uniV3.ownerOf(victimId) == attacker`.
- **`test_Control_NoSteal_NFTStays`** runs the *same* malicious PM but with the stealing `transferFrom` disabled; it asserts the NFT stays locked (`balanceOf == 1`, owner is the locker). This proves the drain depends specifically on the approve-selector abuse, not merely on supplying a fake position manager.

---

## 5. Remediation

1. **Whitelist trusted position-manager addresses.** Reject any `params.nftPositionManager` not on an allowlist of canonical Uniswap V3 (and explicitly supported fork) NFPM contracts.
2. **Reject self-referential token addresses.** Before any approval or collect, require `position.token0 != address(_nftPositionManager)` and `position.token1 != address(_nftPositionManager)`. A legitimate position can never have the NFPM as a token.
3. **Never use ERC20 `safeApprove` on unvalidated addresses.** Read `token0`/`token1` from the *pool* (via the trusted factory) rather than from the untrusted `positions()` return, and use type-checked, explicit calls.
4. **Distinguish ERC20 vs ERC721 paths.** Do not reuse a token-generic helper for NFT operations; an explicit ERC721-aware code path avoids the `0x095ea7b3` ambiguity.
5. **Validate the position against the real NFPM/pool.** Cross-check `fee`, tick spacing and pool address against the canonical factory before minting/approving.

---

## 6. Research Scope Note

This is an **independent blind exploit reconstruction** of the public **Paradigm CTF 2023 "Token Locker"** challenge (author: samczsun). No reference solution was consulted during reconstruction; the vulnerability was derived by reading the unmodified `src/` sources. The PoC reproduces the flaw **locally with mocks** — there are no external RPC URLs and no mainnet fork, and the vulnerable `UNCX_ProofOfReservesV2_UniV3` source is included **verbatim and unmodified**. The original 2023 challenge evaluated the same predicate (`UNI_V3.balanceOf(TARGET) == 0`) against a mainnet-forked deployment; this PoC asserts that exact predicate against a faithful ERC721 stand-in for the Nonfungible Position Manager.
