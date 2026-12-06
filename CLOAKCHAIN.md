# CloakChain public wallet (Monero fork)

This fork of Monero is the **public wallet** of CloakChain, the artifact of the PoPETs paper
*Plausibly Deniable Payments over Public Blockchains under Coercion*. It is used as a git
submodule of the CloakChain hidden-wallet repository; the evaluation instructions are in that
repository's `ARTIFACT-APPENDIX.md`.

It is upstream Monero (`master`, CLSAG / hard fork v16) plus the covert transport of the paper's
Appendix B ("CLSAG-Based Covert Transport"):

| Change | Files |
|---|---|
| DataHide / DataRecover: scalar lifts, SHAKE256 oracles, Elligator-2 dense DH on the Curve25519 prime-order subgroup, 208-byte data nodes, authenticated root | `src/cloakchain/datahide.{h,cpp}` |
| Sending job and the queue shared with the hidden wallet | `src/cloakchain/datahide_job.{h,cpp}` |
| Hook that presets free CLSAG responses; the complete signer still runs | `src/ringct/rctSigs.{h,cpp}` |
| Wallet integration: `--cloak-dir`, `--cloak-confirmations`, embedding in the final construction of each batch, `cloak_status` | `src/wallet/wallet2.{h,cpp}`, `src/simplewallet/` |
| Receiver: `cloakchain-scan` (`keygen`, `scan`, `bench`) | `src/cloakchain/scan.cpp` |
| Unit tests | `tests/unit_tests/cloakchain_datahide.cpp` |

Design choices where the paper leaves details open are listed in
[`src/cloakchain/README.md`](src/cloakchain/README.md).

## Build

Ubuntu 22.04 with Monero's usual build dependencies (see `README.md`, or the CloakChain
artifact's Dockerfile):

```sh
git submodule update --init --recursive
mkdir -p build/release && cd build/release
cmake -D CMAKE_BUILD_TYPE=Release -D BUILD_TESTS=ON ../..
make -j4 cloakchain_scan daemon wallet_rpc_server simplewallet unit_tests
./tests/unit_tests/unit_tests --gtest_filter='cloakchain.*:ringct.*'
```

Use at most about one job per 4 GB of RAM; compiling the wallet is memory-hungry.

## License

Monero's BSD 3-clause license ([LICENSE](LICENSE)); the CloakChain files carry the same license.
