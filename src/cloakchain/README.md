# CloakChain public-wallet transport

DataHide / DataRecover over the free responses of Monero CLSAG signatures, as specified
in the paper's Appendix B ("CLSAG-Based Covert Transport").

## Pieces

| File | What it does |
|---|---|
| `datahide.{h,cpp}` | SHAKE256 oracles, scalar lifts, Elligator-2 dense DH, data nodes, authenticated root, DataRecover. Depends only on Monero's C crypto. |
| `datahide_job.{h,cpp}` | The sending job: the per-carrier embedder used while signing, placement records, and the file queue shared with the hidden wallet. |
| `tx_candidates.{h,cpp}` | The two 248-byte candidates of every input of a transaction. |
| `scan.cpp` | `cloakchain-scan`, the receiving side: key generation, plus a chain scan that runs DataRecover on every candidate. |
| `ringct/rctSigs.cpp` | `rct::set_clsag_free_response_hook`: lets the wallet preset free responses of `CLSAG_Gen`. The full signer still runs and computes every challenge and the signing response. |
| `wallet/wallet2.cpp` | `--cloak-dir`, `--cloak-confirmations`; embedding in the final (real) construction of each batch; the job advances on commit. |
| `simplewallet` | `cloak_status`. |

## Use

```
# recipient: hidden receiving key pair (y secret, Y public)
cloakchain-scan keygen > recv.key

# sender: start the public wallet with a queue directory (keep it in PD storage)
monero-wallet-cli --stagenet --cloak-dir /pd/cloak --cloak-confirmations 10 ...

# hidden wallet hands over a payload
cat > /pd/cloak/outbox/0001.job <<EOF
Y <64 hex>          # recipient's Y
rho <192 hex>       # entry (sn, cm, tau), 96 uniform-looking bytes; omit for relay uses
payload <hex>       # the fixed-length hidden payload
EOF

# from now on every ordinary transfer carries data; check with:  cloak_status
# done payloads are listed in /pd/cloak/sent/0001.done (root carrier, body carriers)

# recipient
cloakchain-scan scan --daemon-address 127.0.0.1:38081 --key-file recv.key --out /pd/inbox --candidates
```

## Choices where the paper leaves details open

1. **Oracles.** `SHAKE256("CloakChain/DataHide/v1/" ‖ suffix ‖ 0x00 ‖ (u64le(len) ‖ bytes)* ‖ u64le(out_len))`
   with suffixes `key`, `node`, `root-pad`, `root-tag` and `keygen`.
   `A = "DataHide-v1" ‖ ρ ‖ layout-string`.
2. **DH.** The shared value is the Montgomery u-coordinate of `aY`, which is unaffected
   by sign. The receiver computes `(y/8)·(8P)` for the decoded point `P`. Encoding draws
   the Elligator branch at random and fills the two unused top bits of the
   representative with random bits.
3. **Node header (40 bytes).**
   - `flags` (mode in bits 0–1: null/absolute/relative; half in bit 2)
   - `txid`(32)
   - `input`(2)
   - `ordinal`(2)
   - `used`(2)
   - `type`(1)

   The data field is 208 bytes.
4. **Manifest (88 bytes).**
   - `K`(32)
   - `head txid`(32)
   - `head input`(2) and `head half`(1)
   - `m`(2)
   - `len`(8)
   - `version`(1)
   - 10 zero bytes, which are checked on recovery
5. **Placement.**
   - Each input of a body carrier carries one node until none are left.
   - A carrier's first node points to the previous carrier by full ID; the others point
     to the previous input.
   - The root goes in input 0 of the first transaction sent after every body carrier
     has `--cloak-confirmations` confirmations (default 10).
   - The root carrier carries nothing else.
6. **Carrier count.** A payload of ℓ bytes needs ⌈ℓ/208⌉ body inputs plus a separate root
   transaction, because the root may not share a carrier with an unconfirmed body.
7. **Robustness.**
   - The job advances only when a carrier is committed. Transactions that are built but
     never broadcast leave no trace.
   - A failed body carrier, or a stale carrier committed later (for example a
     `do_not_relay` transaction relayed after a newer one), restarts the job with a
     fresh K, so a node pad is never used for two different blocks.
   - Only software, non-multisig wallets embed.
8. **Not implemented.**
   - Exporting the "explanation" (ordinary generation coins). The transport does not
     need it to work.
   - Padding payloads to a common length. The hidden wallet supplies the fixed-length
     payload and ρ.
