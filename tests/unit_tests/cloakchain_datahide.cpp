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

#include "gtest/gtest.h"

#include "cloakchain/datahide.h"
#include "cloakchain/datahide_job.h"
#include "device/device.hpp"
#include "ringct/rctOps.h"
#include "ringct/rctSigs.h"

#include <cstring>
#include <map>

using namespace cloakchain;

namespace
{
  key32 random_key()
  {
    key32 k;
    random_bytes(k.data(), k.size());
    return k;
  }

  // Signs one CLSAG over a random 16-member ring with signing index l, letting the
  // embedder (if any) preset free responses, and returns the input's two candidates.
  std::array<block_t, 2> sign_input(carrier_embedder *emb, size_t input, unsigned l, bool &verified)
  {
    using namespace rct;
    const size_t N = RING_SIZE;
    ctkeyV pubs;
    for (size_t i = 0; i < N; ++i)
    {
      key sk;
      ctkey tmp;
      skpkGen(sk, tmp.dest);
      skpkGen(sk, tmp.mask);
      pubs.push_back(tmp);
    }
    key p, t, u, t2;
    skpkGen(p, pubs[l].dest);
    t = skGen();
    u = skGen();
    addKeys2(pubs[l].mask, t, u, H);
    key Cout;
    t2 = skGen();
    addKeys2(Cout, t2, u, H);
    ctkey insk;
    insk.dest = p;
    insk.mask = t;
    const key message = skGen();

    if (emb)
      set_clsag_free_response_hook([emb](size_t in, size_t n, unsigned int real, keyV &s, std::vector<bool> &preset) {
        key32 resp[RING_SIZE];
        bool filled[RING_SIZE] = {};
        emb->on_input(in, n, real, resp, filled);
        for (size_t i = 0; i < n; ++i)
          if (filled[i])
          {
            std::memcpy(s[i].bytes, resp[i].data(), 32);
            preset[i] = true;
          }
      });
    set_clsag_input_index(input);
    const clsag sig = proveRctCLSAGSimple(message, pubs, insk, t2, Cout, l, hw::get_device("default"));
    set_clsag_free_response_hook({});
    verified = verRctCLSAGSimple(message, sig, pubs, Cout);

    key32 resp[RING_SIZE];
    for (size_t i = 0; i < N; ++i)
      std::memcpy(resp[i].data(), sig.s[i].bytes, 32);
    return { read_half(resp, 0), read_half(resp, 1) };
  }

  unsigned random_index()
  {
    uint8_t b;
    random_bytes(&b, 1);
    return b % RING_SIZE;
  }
}

TEST(cloakchain, shake256_known_answer)
{
  // SHAKE256("") first 32 bytes (FIPS 202 test vector)
  uint8_t out[32];
  shake256(nullptr, 0, out, sizeof(out));
  ASSERT_EQ(to_hex(out, 32), "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
  // SHAKE256("abc"), first 32 bytes
  const uint8_t abc[3] = { 'a', 'b', 'c' };
  shake256(abc, 3, out, sizeof(out));
  ASSERT_EQ(to_hex(out, 32), "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739");
}

TEST(cloakchain, scalar_lift_roundtrip)
{
  uint8_t piece[PIECE_BYTES], scalar[32], back[PIECE_BYTES];
  for (int iter = 0; iter < 2000; ++iter)
  {
    random_bytes(piece, sizeof(piece));
    if (iter == 0) std::memset(piece, 0, sizeof(piece));      // 17 lifts
    if (iter == 1) std::memset(piece, 0xff, sizeof(piece));   // 16 lifts
    lift_piece(piece, scalar);
    ASSERT_EQ(sc_check(scalar), 0) << "lift is not a canonical scalar";
    unlift_piece(scalar, back);
    ASSERT_EQ(std::memcmp(piece, back, sizeof(piece)), 0);
  }
  // the 17th lift (h = 16) occurs for x = 0
  std::memset(piece, 0, sizeof(piece));
  bool saw16 = false;
  for (int iter = 0; iter < 2000 && !saw16; ++iter)
  {
    lift_piece(piece, scalar);
    saw16 = scalar[31] == 16;
  }
  ASSERT_TRUE(saw16);
}

TEST(cloakchain, elligator_and_dh)
{
  const receive_keys keys = keygen_random();
  ASSERT_TRUE(valid_receive_pubkey(keys.Y));
  ASSERT_EQ(receive_pubkey(keys.y), keys.Y);
  unsigned top_bits_seen = 0;
  for (int iter = 0; iter < 200; ++iter)
  {
    const dh_share sh = sample_dh();
    key32 mont;
    elligator2_decode(sh.u, mont);
    key32 s1, s2;
    ASSERT_TRUE(dh_shared_sender(sh.a, keys.Y, s1));
    ASSERT_TRUE(dh_shared_receiver(keys.y, sh.u, s2));
    ASSERT_EQ(s1, s2);
    top_bits_seen |= 1u << (sh.u[31] >> 6);
  }
  ASSERT_EQ(top_bits_seen, 0xfu) << "the two padding bits of the representative must be random";
  const receive_keys other = keygen_random();
  const dh_share sh = sample_dh();
  key32 s1, s2;
  ASSERT_TRUE(dh_shared_sender(sh.a, keys.Y, s1));
  ASSERT_TRUE(dh_shared_receiver(other.y, sh.u, s2));
  ASSERT_NE(s1, s2);
}

TEST(cloakchain, root_authentication)
{
  const receive_keys keys = keygen_random();
  rho_t rho;
  random_bytes(rho.data(), rho.size());
  manifest mf;
  mf.K = random_key();
  mf.head = location{ random_key(), 3, 1 };
  mf.len = 918;
  mf.m = node_count(mf.len);
  const block_t root = make_root(rho, keys.Y, mf);
  ASSERT_EQ(read_rho(root), rho);

  manifest got;
  ASSERT_TRUE(open_root(root, keys.y, keys.Y, got));
  ASSERT_EQ(got.K, mf.K);
  ASSERT_TRUE(got.head == mf.head);
  ASSERT_EQ(got.m, 5);
  ASSERT_EQ(got.len, 918u);

  const receive_keys other = keygen_random();
  ASSERT_FALSE(open_root(root, other.y, other.Y, got));
  // every byte is authenticated, including rho and the representative's padding bits
  for (size_t i = 0; i < BLOCK_BYTES; ++i)
  {
    block_t bad = root;
    bad[i] ^= 0x01;
    ASSERT_FALSE(open_root(bad, keys.y, keys.Y, got)) << "modified byte " << i << " accepted";
  }
  block_t pad_flip = root;
  pad_flip[RHO_BYTES + 31] ^= 0x80;
  ASSERT_FALSE(open_root(pad_flip, keys.y, keys.Y, got));
}

TEST(cloakchain, node_roundtrip)
{
  const key32 K = random_key();
  uint8_t data[NODE_DATA_BYTES], out[NODE_DATA_BYTES];
  random_bytes(data, sizeof(data));
  node_ptr prev;
  prev.mode = ptr_mode::absolute;
  prev.txid = random_key();
  prev.input = 1;
  prev.half = 1;
  const block_t c = make_node(K, 7, prev, data, 100);
  node_ptr got;
  uint16_t used;
  ASSERT_TRUE(open_node(K, 7, c, got, used, out));
  ASSERT_EQ(used, 100);
  ASSERT_EQ(got.mode, ptr_mode::absolute);
  ASSERT_EQ(got.txid, prev.txid);
  ASSERT_EQ(got.input, 1);
  ASSERT_EQ(got.half, 1);
  ASSERT_EQ(std::memcmp(out, data, 100), 0);
  ASSERT_FALSE(open_node(K, 8, c, got, used, out));
  ASSERT_FALSE(open_node(random_key(), 7, c, got, used, out));
}

TEST(cloakchain, end_to_end_over_clsag)
{
  const receive_keys keys = keygen_random();
  job j;
  j.id = "test";
  j.Y = keys.Y;
  random_bytes(j.rho.data(), j.rho.size());
  j.payload.resize(3 * NODE_DATA_BYTES + 17);
  random_bytes(j.payload.data(), j.payload.size());
  j.start();
  ASSERT_EQ(j.m(), 4);

  std::map<key32, carrier_view> chain;
  uint64_t height = 100;
  auto make_carrier = [&](size_t inputs, carrier_view &view) {
    carrier_embedder emb(j);
    view.height = height++;
    view.index_in_block = 0;
    view.candidates.clear();
    for (size_t in = 0; in < inputs; ++in)
    {
      bool ok = false;
      view.candidates.push_back(sign_input(&emb, in, random_index(), ok));
      EXPECT_TRUE(ok) << "CLSAG with embedded data does not verify";
    }
    const key32 txid = random_key();
    chain[txid] = view;
    const placement p = emb.result();
    if (p.active)
      EXPECT_TRUE(apply_placement(j, p, txid));
    return txid;
  };

  carrier_view v;
  make_carrier(2, v);                      // nodes 1, 2
  ASSERT_EQ(j.next_ordinal, 3);
  make_carrier(1, v);                      // node 3
  make_carrier(2, v);                      // node 4, second input stays honest
  ASSERT_EQ(j.phase, job_phase::root);
  ASSERT_EQ(j.body_txids.size(), 3u);
  carrier_view root_view;
  make_carrier(2, root_view);              // root in input 0
  ASSERT_EQ(j.phase, job_phase::done);
  ASSERT_EQ(j.root.input, 0);

  auto archive = [&](const key32 &id, carrier_view &out) {
    auto it = chain.find(id);
    if (it == chain.end()) return false;
    out = it->second;
    return true;
  };
  recovered r;
  std::string why;
  ASSERT_TRUE(data_recover(keys.y, keys.Y, root_view, j.root.input, j.root.half, archive, j.payload.size(), r, &why)) << why;
  ASSERT_EQ(r.payload, j.payload);
  ASSERT_EQ(r.rho, j.rho);

  // no other candidate decodes, and the root does not decode under another key
  size_t decoded = 0;
  for (const auto &e : chain)
    for (uint16_t in = 0; in < e.second.candidates.size(); ++in)
      for (uint8_t half = 0; half < 2; ++half)
      {
        recovered x;
        if (data_recover(keys.y, keys.Y, e.second, in, half, archive, 0, x))
          ++decoded;
      }
  ASSERT_EQ(decoded, 1u);
  const receive_keys other = keygen_random();
  ASSERT_FALSE(data_recover(other.y, other.Y, root_view, j.root.input, j.root.half, archive, 0, r));
  // a missing body carrier makes recovery fail
  chain.erase(j.body_txids[1]);
  ASSERT_FALSE(data_recover(keys.y, keys.Y, root_view, j.root.input, j.root.half, archive, 0, r));
}

TEST(cloakchain, stale_placement_rejected)
{
  const receive_keys keys = keygen_random();
  job j;
  j.id = "stale";
  j.Y = keys.Y;
  j.payload.assign(500, 7);
  j.start();
  carrier_embedder a(j), b(j);
  bool ok;
  sign_input(&a, 0, random_index(), ok);
  sign_input(&b, 0, random_index(), ok);
  ASSERT_TRUE(apply_placement(j, a.result(), random_key()));
  ASSERT_FALSE(apply_placement(j, b.result(), random_key())) << "a second carrier with the same nodes must be rejected";
  const uint32_t epoch = j.epoch;
  j.start();
  ASSERT_EQ(j.epoch, epoch + 1);
  ASSERT_EQ(j.next_ordinal, 1);
}

TEST(cloakchain, job_state_roundtrip)
{
  const receive_keys keys = keygen_random();
  std::string err;
  job req;
  const std::string text = "# request\nY " + to_hex(keys.Y) + "\npayload 00112233\n";
  ASSERT_TRUE(parse_job_request(text, req, err)) << err;
  ASSERT_EQ(req.payload.size(), 4u);
  req.id = "abc";
  req.start();
  req.body_txids.push_back(random_key());
  req.last = location{ req.body_txids[0], 1, 0 };
  req.next_ordinal = 2;
  job back;
  ASSERT_TRUE(parse_state(serialize_state(req), back, err)) << err;
  ASSERT_EQ(back.id, req.id);
  ASSERT_EQ(back.K, req.K);
  ASSERT_EQ(back.rho, req.rho);
  ASSERT_EQ(back.payload, req.payload);
  ASSERT_EQ(back.epoch, req.epoch);
  ASSERT_EQ(back.next_ordinal, 2);
  ASSERT_TRUE(back.last == req.last);
  ASSERT_EQ(back.body_txids, req.body_txids);
  job bad;
  ASSERT_FALSE(parse_job_request("Y 00\npayload 11\n", bad, err));
}
