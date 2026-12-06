// Copyright (c) 2026, The CloakChain authors
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

// CloakChain DataHide / DataRecover: the CLSAG-based covert transport of the paper's
// Appendix B ("CLSAG-Based Covert Transport").
//
//  * Every CLSAG input with a 16-member ring exposes two public 248-byte candidate
//    blocks: the low 31 bytes of responses 0..7 (half 0) and of responses 8..15 (half 1).
//  * A sender writes a block into the half that does not contain its signing index,
//    lifting each 31-byte piece x to the scalar x + h*2^248 with h uniform over the
//    valid range, and then runs the complete CLSAG signer (rct::CLSAG_Gen).
//  * A payload is split into data nodes (40-byte header, 208 data bytes) that link
//    backwards, encrypted with a fresh master key K. One root block
//        rho(96) || u(32) || c(88) || t(32)
//    carries the public entry rho, an Elligator-2 representative u of a fresh DH share,
//    the encrypted manifest c (K, head reference, node count, length, version) and a
//    tag t authenticating all of it.
//
// This file depends only on Monero's C crypto (crypto-ops, keccak); it never touches
// transactions, so it can be reused by the scanner and by tests.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace cloakchain
{
  constexpr size_t RING_SIZE = 16;        // CLSAG ring size the transport is defined for
  constexpr size_t HALF_RESPONSES = 8;    // responses per half-ring
  constexpr size_t PIECE_BYTES = 31;      // covert bytes per response
  constexpr size_t BLOCK_BYTES = HALF_RESPONSES * PIECE_BYTES; // 248
  constexpr size_t RHO_BYTES = 96;        // public entry (sn, cm, tau), 3 x 32 bytes
  constexpr size_t REP_BYTES = 32;        // Elligator-2 representative
  constexpr size_t MANIFEST_BYTES = 88;   // encrypted root manifest
  constexpr size_t TAG_BYTES = 32;
  constexpr size_t NODE_HEADER_BYTES = 40;
  constexpr size_t NODE_DATA_BYTES = BLOCK_BYTES - NODE_HEADER_BYTES; // 208
  constexpr uint8_t MANIFEST_VERSION = 1;
  constexpr uint8_t NODE_TYPE_DATA = 1;

  static_assert(RHO_BYTES + REP_BYTES + MANIFEST_BYTES + TAG_BYTES == BLOCK_BYTES, "root layout");

  typedef std::array<uint8_t, 32> key32;
  typedef std::array<uint8_t, BLOCK_BYTES> block_t;
  typedef std::array<uint8_t, RHO_BYTES> rho_t;

  // ---- randomness (random.cpp wraps Monero's thread-safe generator) ----
  void random_bytes(void *out, size_t n);

  // ---- random oracles: domain-separated SHAKE256 ----
  // SHAKE256("CloakChain/DataHide/v1/" || suffix || 0x00 || for each input: u64le(len) || bytes
  //          || u64le(out_len)), squeezed to out_len bytes.
  struct oracle_input { const uint8_t *data; size_t size; };
  void oracle(const char *suffix, const std::vector<oracle_input> &inputs, uint8_t *out, size_t out_len);
  void shake256(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len);

  // ---- scalar encoding (Appendix B.1) ----
  // Random valid lift of a 31-byte little-endian value into a canonical scalar.
  void lift_piece(const uint8_t piece[PIECE_BYTES], uint8_t scalar[32]);
  // Recovery: the scalar modulo 2^248.
  void unlift_piece(const uint8_t scalar[32], uint8_t piece[PIECE_BYTES]);
  // The half a signer embeds into: the upper half (1) if the signing index is below 8.
  inline unsigned embed_half(unsigned real_index) { return real_index < HALF_RESPONSES ? 1u : 0u; }
  // Lift a block into the eight responses of `half`, for a ring of 16 responses.
  void lift_block(const block_t &block, unsigned half, key32 responses[RING_SIZE], bool preset[RING_SIZE]);
  // Read the candidate block of `half` from the 16 responses of one CLSAG.
  block_t read_half(const key32 responses[RING_SIZE], unsigned half);

  // ---- hidden receiving keys (prime-order subgroup of Ed25519 / Curve25519) ----
  struct receive_keys { key32 y; key32 Y; };
  receive_keys keygen_from_seed(const uint8_t *seed, size_t seed_len);
  receive_keys keygen_random();
  bool valid_receive_pubkey(const key32 &Y);
  key32 receive_pubkey(const key32 &y);

  // ---- dense DH (Appendix B.2): Samp / Pub ----
  struct dh_share { key32 a; key32 u; };
  // Samples a with u an Elligator-2 representative of aG + T (T uniform 8-torsion).
  dh_share sample_dh();
  // Sender's shared value: Montgomery u-coordinate of aY.
  bool dh_shared_sender(const key32 &a, const key32 &Y, key32 &shared);
  // Receiver's shared value: Montgomery u-coordinate of y * Pub(u); rejects invalid
  // or identity shares.
  bool dh_shared_receiver(const key32 &y, const key32 &u, key32 &shared);
  // Elligator 2 on Curve25519 (exposed for tests). Encoding may fail (about half of all
  // points are not representable); decoding always succeeds.
  bool elligator2_encode(const key32 &mont_u, unsigned branch, key32 &rep);
  void elligator2_decode(const key32 &rep, key32 &mont_u);

  // ---- locations and references ----
  enum class ptr_mode : uint8_t { none = 0, absolute = 1, relative = 2 };
  struct location
  {
    key32 txid;
    uint16_t input;
    uint8_t half;
    bool operator==(const location &o) const { return txid == o.txid && input == o.input && half == o.half; }
  };
  struct node_ptr
  {
    ptr_mode mode = ptr_mode::none;
    key32 txid{};      // absolute only
    uint16_t input = 0;
    uint8_t half = 0;
  };

  // ---- data nodes ----
  uint16_t node_count(uint64_t payload_len);
  // C_j = M_j xor H_pad(node, K, j, 248)
  block_t make_node(const key32 &K, uint16_t ordinal, const node_ptr &prev, const uint8_t *data, uint16_t used);
  // Decrypts and canonically parses a node. `data` receives NODE_DATA_BYTES bytes.
  bool open_node(const key32 &K, uint16_t ordinal, const block_t &ciphertext, node_ptr &prev, uint16_t &used, uint8_t *data);

  // ---- root ----
  struct manifest
  {
    key32 K{};
    location head{};     // carrier and candidate of node m
    uint16_t m = 0;      // number of data nodes
    uint64_t len = 0;    // payload length in bytes
    uint8_t version = MANIFEST_VERSION;
  };
  // Builds rho || u || c || t with a fresh DH share sampled independently of K.
  block_t make_root(const rho_t &rho, const key32 &Y, const manifest &mf);
  // Verifies the tag and decrypts; false if the block is not a root for this key.
  bool open_root(const block_t &block, const key32 &y, const key32 &Y, manifest &mf);
  inline rho_t read_rho(const block_t &block) { rho_t r; for (size_t i = 0; i < RHO_BYTES; ++i) r[i] = block[i]; return r; }

  // ---- recovery (Algorithm DataRecover) ----
  // Physical position of a carrier on the chain, plus its candidates (one pair per input).
  struct carrier_view
  {
    uint64_t height = 0;
    uint64_t index_in_block = 0;
    std::vector<std::array<block_t, 2>> candidates;
    bool before(const carrier_view &o) const { return height < o.height || (height == o.height && index_in_block < o.index_in_block); }
  };
  // Looks up a confirmed carrier by its full ID in the authenticated archive.
  typedef std::function<bool(const key32 &txid, carrier_view &out)> archive_fn;

  struct recovered
  {
    manifest mf;
    rho_t rho;
    std::vector<uint8_t> payload;
  };
  // Runs DataRecover at candidate (root_carrier, input, half). expected_len = 0 accepts
  // any length; otherwise the manifest must name exactly that length.
  bool data_recover(const key32 &y, const key32 &Y, const carrier_view &root_carrier, uint16_t input, uint8_t half,
      const archive_fn &archive, uint64_t expected_len, recovered &out, std::string *why = nullptr);

  // ---- helpers ----
  std::string to_hex(const uint8_t *data, size_t n);
  template<size_t N> std::string to_hex(const std::array<uint8_t, N> &a) { return to_hex(a.data(), N); }
  bool from_hex(const std::string &hex, std::vector<uint8_t> &out);
  template<size_t N> bool from_hex(const std::string &hex, std::array<uint8_t, N> &a)
  {
    std::vector<uint8_t> v;
    if (!from_hex(hex, v) || v.size() != N) return false;
    for (size_t i = 0; i < N; ++i) a[i] = v[i];
    return true;
  }
  bool ct_equal(const uint8_t *a, const uint8_t *b, size_t n);
  void wipe(void *p, size_t n);
}
