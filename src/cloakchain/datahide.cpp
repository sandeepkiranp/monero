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

#include "cloakchain/datahide.h"

#include <cstring>
#include <mutex>
#include <set>
#include <stdexcept>
#include <tuple>

extern "C" {
#include "crypto/crypto-ops.h"
#include "crypto/keccak.h"
}

namespace cloakchain
{
namespace
{
  // ------------------------------------------------------------------------------
  // SHAKE256 on top of Monero's Keccak-f[1600] permutation.
  // ------------------------------------------------------------------------------
  constexpr size_t SHAKE256_RATE = 136;

  struct shake_state
  {
    uint64_t st[25];
    size_t pos;
  };

  void sh_init(shake_state &s) { std::memset(s.st, 0, sizeof(s.st)); s.pos = 0; }
  void sh_xor(shake_state &s, size_t i, uint8_t b) { s.st[i / 8] ^= (uint64_t)b << (8 * (i % 8)); }
  uint8_t sh_byte(const shake_state &s, size_t i) { return (uint8_t)(s.st[i / 8] >> (8 * (i % 8))); }

  void sh_absorb(shake_state &s, const uint8_t *in, size_t n)
  {
    for (size_t k = 0; k < n; ++k)
    {
      sh_xor(s, s.pos++, in[k]);
      if (s.pos == SHAKE256_RATE)
      {
        keccakf(s.st, 24);
        s.pos = 0;
      }
    }
  }

  void sh_u64(shake_state &s, uint64_t v)
  {
    uint8_t b[8];
    for (int i = 0; i < 8; ++i)
      b[i] = (uint8_t)(v >> (8 * i));
    sh_absorb(s, b, 8);
  }

  void sh_finish(shake_state &s)
  {
    sh_xor(s, s.pos, 0x1F);
    sh_xor(s, SHAKE256_RATE - 1, 0x80);
    keccakf(s.st, 24);
    s.pos = 0;
  }

  void sh_squeeze(shake_state &s, uint8_t *out, size_t n)
  {
    for (size_t k = 0; k < n; ++k)
    {
      if (s.pos == SHAKE256_RATE)
      {
        keccakf(s.st, 24);
        s.pos = 0;
      }
      out[k] = sh_byte(s, s.pos++);
    }
  }

  const char ORACLE_PREFIX[] = "CloakChain/DataHide/v1/";
  const char LAYOUT[] = "root:rho96,u32,c88,t32;node:ptr35,ord2,used2,type1,data208";
  const char A_LABEL[] = "DataHide-v1";

  // ------------------------------------------------------------------------------
  // Constants
  // ------------------------------------------------------------------------------
  // l - 2^252, little endian (16 bytes).
  const uint8_t L_MINUS_2_252[16] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14 };
  // The group order l, little endian.
  const uint8_t L_BYTES[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 };
  // 8^{-1} mod l.
  const uint8_t INV8[32] = {
    0x79, 0x2f, 0xdc, 0xe2, 0x29, 0xe5, 0x06, 0x61, 0xd0, 0xda, 0x1c, 0x7d, 0xb3, 0x9d, 0xd3, 0x07,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x06 };
  // Curve25519 Montgomery coefficient A = 486662.
  const uint8_t MONT_A[32] = { 0x06, 0x6d, 0x07 };
  // sqrt(-1) mod p.
  const uint8_t SQRT_M1[32] = {
    0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
    0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b };
  // (p-1)/2 and (p+3)/8.
  const uint8_t EXP_P_MINUS_1_HALF[32] = {
    0xf6, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f };
  const uint8_t EXP_P_PLUS_3_EIGHTH[32] = {
    0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f };
  // A point of order 8 on Ed25519.
  const uint8_t TORSION8[32] = {
    0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
    0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a };

  // ------------------------------------------------------------------------------
  // Field helpers (mod p = 2^255 - 19) on top of Monero's ref10 fe.
  // ------------------------------------------------------------------------------
  void fe_load(fe out, const uint8_t b[32]) { fe_frombytes_vartime(out, b); }
  void fe_cp(fe h, const fe f) { std::memcpy(h, f, sizeof(fe)); }

  bool fe_is_zero(const fe f)
  {
    uint8_t b[32];
    fe_tobytes(b, f);
    uint8_t acc = 0;
    for (uint8_t x : b)
      acc |= x;
    return acc == 0;
  }

  bool fe_eq(const fe a, const fe b)
  {
    uint8_t x[32], y[32];
    fe_tobytes(x, a);
    fe_tobytes(y, b);
    return std::memcmp(x, y, 32) == 0;
  }

  void fe_pow(fe out, const fe x, const uint8_t e[32])
  {
    fe r;
    fe_1(r);
    for (int i = 255; i >= 0; --i)
    {
      fe_sq(r, r);
      if ((e[i >> 3] >> (i & 7)) & 1)
        fe_mul(r, r, x);
    }
    fe_cp(out, r);
  }

  // Legendre symbol: 1 for nonzero squares, -1 for non-squares, 0 for zero.
  int fe_chi(const fe x)
  {
    fe r, one;
    fe_pow(r, x, EXP_P_MINUS_1_HALF);
    if (fe_is_zero(r))
      return 0;
    fe_1(one);
    return fe_eq(r, one) ? 1 : -1;
  }

  bool fe_sqrt(fe out, const fe x)
  {
    fe b, b2, nx;
    fe_pow(b, x, EXP_P_PLUS_3_EIGHTH);
    fe_sq(b2, b);
    if (fe_eq(b2, x))
    {
      fe_cp(out, b);
      return true;
    }
    fe_neg(nx, x);
    if (fe_eq(b2, nx))
    {
      fe s;
      fe_load(s, SQRT_M1);
      fe_mul(out, b, s);
      return true;
    }
    return false;
  }

  // Compares two 32-byte little-endian integers.
  int le_cmp(const uint8_t *a, const uint8_t *b, size_t n)
  {
    for (size_t i = n; i-- > 0; )
    {
      if (a[i] < b[i]) return -1;
      if (a[i] > b[i]) return 1;
    }
    return 0;
  }

  // ------------------------------------------------------------------------------
  // Group helpers
  // ------------------------------------------------------------------------------
  void random_scalar(uint8_t out[32])
  {
    uint8_t wide[64];
    do
    {
      random_bytes(wide, sizeof(wide));
      sc_reduce(wide);
    } while (!sc_isnonzero(wide));
    std::memcpy(out, wide, 32);
    wipe(wide, sizeof(wide));
  }

  void p3_add(ge_p3 &r, const ge_p3 &a, const ge_p3 &b)
  {
    ge_cached c;
    ge_p1p1 t;
    ge_p3_to_cached(&c, &b);
    ge_add(&t, &a, &c);
    ge_p1p1_to_p3(&r, &t);
  }

  void p3_dbl(ge_p3 &r, const ge_p3 &a)
  {
    ge_p1p1 t;
    ge_p3_dbl(&t, &a);
    ge_p1p1_to_p3(&r, &t);
  }

  // Decompresses a point in the prime-order subgroup (rejects identity and torsion).
  bool load_subgroup_point(const key32 &bytes, ge_p3 &out)
  {
    if (ge_frombytes_vartime(&out, bytes.data()) != 0)
      return false;
    if (ge_p3_is_point_at_infinity_vartime(&out))
      return false;
    ge_p3 check;
    ge_scalarmult_p3(&check, L_BYTES, &out);
    return ge_p3_is_point_at_infinity_vartime(&check) != 0;
  }

  const ge_p3 &torsion8()
  {
    static ge_p3 T;
    static std::once_flag once;
    std::call_once(once, []() {
      if (ge_frombytes_vartime(&T, TORSION8) != 0)
        throw std::runtime_error("cloakchain: bad torsion constant");
      ge_p3 t4;
      p3_dbl(t4, T);
      p3_dbl(t4, t4);
      ge_p3 t8;
      p3_dbl(t8, t4);
      if (ge_p3_is_point_at_infinity_vartime(&t4) || !ge_p3_is_point_at_infinity_vartime(&t8))
        throw std::runtime_error("cloakchain: torsion constant does not have order 8");
    });
    return T;
  }

  // ------------------------------------------------------------------------------
  // Byte helpers
  // ------------------------------------------------------------------------------
  void put_u16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
  uint16_t get_u16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
  void put_u64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i)); }
  uint64_t get_u64(const uint8_t *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = (v << 8) | p[i]; return v; }

  bool all_zero(const uint8_t *p, size_t n)
  {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i)
      acc |= p[i];
    return acc == 0;
  }

  void node_pad(const key32 &K, uint16_t ordinal, uint8_t pad[BLOCK_BYTES])
  {
    uint8_t ord[2];
    put_u16(ord, ordinal);
    oracle("node", { { K.data(), K.size() }, { ord, 2 } }, pad, BLOCK_BYTES);
  }

  std::vector<uint8_t> encode_A(const rho_t &rho)
  {
    std::vector<uint8_t> A;
    A.insert(A.end(), A_LABEL, A_LABEL + sizeof(A_LABEL) - 1);
    A.insert(A.end(), rho.begin(), rho.end());
    A.insert(A.end(), LAYOUT, LAYOUT + sizeof(LAYOUT) - 1);
    return A;
  }

  // Root key, pad and tag derivations (Appendix B.2).
  void root_key(const key32 &Y, const uint8_t *u, const key32 &shared, const std::vector<uint8_t> &A, uint8_t k[32])
  {
    oracle("key", { { Y.data(), 32 }, { u, REP_BYTES }, { shared.data(), 32 }, { A.data(), A.size() } }, k, 32);
  }

  void root_pad(const uint8_t k[32], const key32 &Y, const uint8_t *u, const std::vector<uint8_t> &A, uint8_t pad[MANIFEST_BYTES])
  {
    oracle("root-pad", { { k, 32 }, { Y.data(), 32 }, { u, REP_BYTES }, { A.data(), A.size() } }, pad, MANIFEST_BYTES);
  }

  void root_tag(const uint8_t k[32], const key32 &Y, const uint8_t *u, const std::vector<uint8_t> &A, const uint8_t *c, uint8_t t[TAG_BYTES])
  {
    oracle("root-tag", { { k, 32 }, { Y.data(), 32 }, { u, REP_BYTES }, { A.data(), A.size() }, { c, MANIFEST_BYTES } }, t, TAG_BYTES);
  }

  void encode_manifest(const manifest &mf, uint8_t out[MANIFEST_BYTES])
  {
    std::memset(out, 0, MANIFEST_BYTES);
    std::memcpy(out, mf.K.data(), 32);
    std::memcpy(out + 32, mf.head.txid.data(), 32);
    put_u16(out + 64, mf.head.input);
    out[66] = mf.head.half;
    put_u16(out + 67, mf.m);
    put_u64(out + 69, mf.len);
    out[77] = mf.version;
    // out[78..88) is zero padding
  }

  bool decode_manifest(const uint8_t in[MANIFEST_BYTES], manifest &mf)
  {
    std::memcpy(mf.K.data(), in, 32);
    std::memcpy(mf.head.txid.data(), in + 32, 32);
    mf.head.input = get_u16(in + 64);
    mf.head.half = in[66];
    mf.m = get_u16(in + 67);
    mf.len = get_u64(in + 69);
    mf.version = in[77];
    if (mf.version != MANIFEST_VERSION) return false;
    if (!all_zero(in + 78, MANIFEST_BYTES - 78)) return false;
    if (mf.head.half > 1) return false;
    if (mf.len == 0 || mf.len > (uint64_t)NODE_DATA_BYTES * 0xffff) return false;
    if (mf.m != node_count(mf.len)) return false;
    return true;
  }

  bool reject(std::string *why, const char *msg)
  {
    if (why)
      *why = msg;
    return false;
  }
} // anonymous namespace

// ------------------------------------------------------------------------------
// Oracles
// ------------------------------------------------------------------------------
void shake256(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len)
{
  shake_state s;
  sh_init(s);
  sh_absorb(s, in, in_len);
  sh_finish(s);
  sh_squeeze(s, out, out_len);
}

void oracle(const char *suffix, const std::vector<oracle_input> &inputs, uint8_t *out, size_t out_len)
{
  shake_state s;
  sh_init(s);
  sh_absorb(s, (const uint8_t *)ORACLE_PREFIX, sizeof(ORACLE_PREFIX) - 1);
  sh_absorb(s, (const uint8_t *)suffix, std::strlen(suffix));
  const uint8_t zero = 0;
  sh_absorb(s, &zero, 1);
  for (const oracle_input &in : inputs)
  {
    sh_u64(s, in.size);
    sh_absorb(s, in.data, in.size);
  }
  sh_u64(s, out_len);
  sh_finish(s);
  sh_squeeze(s, out, out_len);
  wipe(&s, sizeof(s));
}

// ------------------------------------------------------------------------------
// Scalar encoding
// ------------------------------------------------------------------------------
void lift_piece(const uint8_t piece[PIECE_BYTES], uint8_t scalar[32])
{
  // x + h*2^248 < l for h <= 15 always, and for h = 16 iff x < l - 2^252.
  bool below = all_zero(piece + 16, PIECE_BYTES - 16) && le_cmp(piece, L_MINUS_2_252, 16) < 0;
  const unsigned hmax = below ? 16 : 15;
  unsigned h;
  do
  {
    uint8_t b;
    random_bytes(&b, 1);
    h = b & 0x1f;
  } while (h > hmax);
  std::memcpy(scalar, piece, PIECE_BYTES);
  scalar[31] = (uint8_t)h;
}

void unlift_piece(const uint8_t scalar[32], uint8_t piece[PIECE_BYTES])
{
  std::memcpy(piece, scalar, PIECE_BYTES);
}

void lift_block(const block_t &block, unsigned half, key32 responses[RING_SIZE], bool preset[RING_SIZE])
{
  for (size_t k = 0; k < HALF_RESPONSES; ++k)
  {
    const size_t pos = half * HALF_RESPONSES + k;
    lift_piece(block.data() + k * PIECE_BYTES, responses[pos].data());
    preset[pos] = true;
  }
}

block_t read_half(const key32 responses[RING_SIZE], unsigned half)
{
  block_t b;
  for (size_t k = 0; k < HALF_RESPONSES; ++k)
    unlift_piece(responses[half * HALF_RESPONSES + k].data(), b.data() + k * PIECE_BYTES);
  return b;
}

// ------------------------------------------------------------------------------
// Receiving keys
// ------------------------------------------------------------------------------
receive_keys keygen_from_seed(const uint8_t *seed, size_t seed_len)
{
  uint8_t wide[64];
  for (uint32_t ctr = 0; ; ++ctr)
  {
    uint8_t c[4] = { (uint8_t)ctr, (uint8_t)(ctr >> 8), (uint8_t)(ctr >> 16), (uint8_t)(ctr >> 24) };
    oracle("keygen", { { seed, seed_len }, { c, 4 } }, wide, sizeof(wide));
    sc_reduce(wide);
    if (sc_isnonzero(wide))
      break;
  }
  receive_keys k;
  std::memcpy(k.y.data(), wide, 32);
  wipe(wide, sizeof(wide));
  ge_p3 P;
  ge_scalarmult_base(&P, k.y.data());
  ge_p3_tobytes(k.Y.data(), &P);
  return k;
}

receive_keys keygen_random()
{
  uint8_t seed[32];
  random_bytes(seed, sizeof(seed));
  receive_keys k = keygen_from_seed(seed, sizeof(seed));
  wipe(seed, sizeof(seed));
  return k;
}

key32 receive_pubkey(const key32 &y)
{
  key32 Y;
  ge_p3 P;
  ge_scalarmult_base(&P, y.data());
  ge_p3_tobytes(Y.data(), &P);
  return Y;
}

bool valid_receive_pubkey(const key32 &Y)
{
  ge_p3 P;
  return load_subgroup_point(Y, P);
}

// ------------------------------------------------------------------------------
// Elligator 2 on Curve25519 (v^2 = u^3 + A u^2 + u, non-square 2)
// ------------------------------------------------------------------------------
void elligator2_decode(const key32 &rep, key32 &mont_u)
{
  uint8_t rb[32];
  std::memcpy(rb, rep.data(), 32);
  rb[31] &= 0x3f; // the top two bits are random padding
  fe r, r2, d, w, A, t, f, u, one;
  fe_load(r, rb);
  fe_load(A, MONT_A);
  fe_1(one);
  fe_sq(r2, r);
  fe_add(d, r2, r2);
  fe_add(d, d, one);   // 1 + 2r^2, never zero since -1/2 is not a square mod p
  fe_invert(d, d);
  fe_mul(w, A, d);
  fe_neg(w, w);        // w = -A / (1 + 2r^2)
  fe_add(t, w, A);
  fe_mul(t, t, w);
  fe_add(t, t, one);
  fe_mul(f, t, w);     // f = w^3 + A w^2 + w
  if (fe_chi(f) == -1)
  {
    fe_neg(u, w);
    fe_sub(u, u, A);   // u = -w - A
  }
  else
  {
    fe_cp(u, w);
  }
  fe_tobytes(mont_u.data(), u);
}

bool elligator2_encode(const key32 &mont_u, unsigned branch, key32 &rep)
{
  fe u, A, upa, t, num, den, r2, r, nr;
  fe_load(u, mont_u.data());
  fe_load(A, MONT_A);
  fe_add(upa, u, A);
  if (fe_is_zero(u) || fe_is_zero(upa))
    return false;
  fe_mul(t, u, upa);
  fe_add(t, t, t);
  fe_neg(t, t);        // -2u(u + A)
  if (fe_chi(t) != 1)
    return false;      // not representable
  if (branch == 0)
  {
    fe_neg(num, u);    // r^2 = -u / (2(u + A))
    fe_add(den, upa, upa);
  }
  else
  {
    fe_neg(num, upa);  // r^2 = -(u + A) / (2u)
    fe_add(den, u, u);
  }
  fe_invert(den, den);
  fe_mul(r2, num, den);
  if (!fe_sqrt(r, r2))
    return false;
  uint8_t a[32], b[32];
  fe_tobytes(a, r);
  fe_neg(nr, r);
  fe_tobytes(b, nr);
  std::memcpy(rep.data(), le_cmp(a, b, 32) <= 0 ? a : b, 32); // r in [0, (p-1)/2]
  if (rep[31] & 0xc0)
    return false;
  uint8_t pad;
  random_bytes(&pad, 1);
  rep[31] |= pad & 0xc0;
  key32 check;
  elligator2_decode(rep, check);
  return check == mont_u;
}

// ------------------------------------------------------------------------------
// Dense DH
// ------------------------------------------------------------------------------
dh_share sample_dh()
{
  const ge_p3 &T = torsion8();
  for (int attempt = 0; attempt < 1000; ++attempt)
  {
    dh_share sh;
    random_scalar(sh.a.data());
    uint8_t coins[2];
    random_bytes(coins, sizeof(coins));
    const unsigned j = coins[0] & 7;   // T uniform among the 8 torsion points
    const unsigned branch = coins[1] & 1;
    ge_p3 P;
    ge_scalarmult_base(&P, sh.a.data());
    for (unsigned k = 0; k < j; ++k)
      p3_add(P, P, T);
    key32 mont_u;
    if (ge_p3_to_x25519(mont_u.data(), &P) != 0)
      continue;
    if (elligator2_encode(mont_u, branch, sh.u))
      return sh;
    wipe(sh.a.data(), 32);
  }
  throw std::runtime_error("cloakchain: could not sample a representable DH share");
}

bool dh_shared_sender(const key32 &a, const key32 &Y, key32 &shared)
{
  ge_p3 Yp, Z;
  if (!load_subgroup_point(Y, Yp))
    return false;
  ge_scalarmult_p3(&Z, a.data(), &Yp);
  if (ge_p3_is_point_at_infinity_vartime(&Z))
    return false;
  return ge_p3_to_x25519(shared.data(), &Z) == 0;
}

bool dh_shared_receiver(const key32 &y, const key32 &u, key32 &shared)
{
  key32 mont_u;
  elligator2_decode(u, mont_u);
  // Edwards y = (u - 1) / (u + 1); either sign of x works since the result is x-only.
  fe U, one, num, den, ey;
  fe_load(U, mont_u.data());
  fe_1(one);
  fe_add(den, U, one);
  if (fe_is_zero(den))
    return false;
  fe_sub(num, U, one);
  fe_invert(den, den);
  fe_mul(ey, num, den);
  uint8_t yb[32];
  fe_tobytes(yb, ey);
  ge_p3 P;
  if (ge_frombytes_vartime(&P, yb) != 0)
    return false;
  // Project onto the prime-order subgroup: y * Pub(u) = (y / 8) * (8P).
  ge_p2 P2;
  ge_p1p1 t;
  ge_p3 P8, Z;
  ge_p3_to_p2(&P2, &P);
  ge_mul8(&t, &P2);
  ge_p1p1_to_p3(&P8, &t);
  if (ge_p3_is_point_at_infinity_vartime(&P8))
    return false;
  uint8_t s[32];
  sc_mul(s, y.data(), INV8);
  ge_scalarmult_p3(&Z, s, &P8);
  wipe(s, sizeof(s));
  if (ge_p3_is_point_at_infinity_vartime(&Z))
    return false;
  return ge_p3_to_x25519(shared.data(), &Z) == 0;
}

// ------------------------------------------------------------------------------
// Data nodes
// ------------------------------------------------------------------------------
uint16_t node_count(uint64_t payload_len)
{
  const uint64_t m = (payload_len + NODE_DATA_BYTES - 1) / NODE_DATA_BYTES;
  if (m > 0xffff)
    throw std::runtime_error("cloakchain: payload too long");
  return (uint16_t)m;
}

// Node plaintext: [0] mode | half << 2, [1..33) txid, [33..35) input, [35..37) ordinal,
// [37..39) used length, [39] type, [40..248) data.
block_t make_node(const key32 &K, uint16_t ordinal, const node_ptr &prev, const uint8_t *data, uint16_t used)
{
  if (used == 0 || used > NODE_DATA_BYTES)
    throw std::runtime_error("cloakchain: bad node length");
  if (prev.half > 1)
    throw std::runtime_error("cloakchain: bad pointer half");
  block_t M{};
  M[0] = (uint8_t)((uint8_t)prev.mode | (prev.half << 2));
  if (prev.mode == ptr_mode::absolute)
    std::memcpy(M.data() + 1, prev.txid.data(), 32);
  if (prev.mode != ptr_mode::none)
    put_u16(M.data() + 33, prev.input);
  else if (prev.half != 0 || prev.input != 0)
    throw std::runtime_error("cloakchain: null pointer with a location");
  put_u16(M.data() + 35, ordinal);
  put_u16(M.data() + 37, used);
  M[39] = NODE_TYPE_DATA;
  std::memcpy(M.data() + NODE_HEADER_BYTES, data, used);
  uint8_t pad[BLOCK_BYTES];
  node_pad(K, ordinal, pad);
  block_t C;
  for (size_t i = 0; i < BLOCK_BYTES; ++i)
    C[i] = M[i] ^ pad[i];
  wipe(pad, sizeof(pad));
  wipe(M.data(), M.size());
  return C;
}

bool open_node(const key32 &K, uint16_t ordinal, const block_t &ciphertext, node_ptr &prev, uint16_t &used, uint8_t *data)
{
  uint8_t pad[BLOCK_BYTES];
  node_pad(K, ordinal, pad);
  block_t M;
  for (size_t i = 0; i < BLOCK_BYTES; ++i)
    M[i] = ciphertext[i] ^ pad[i];
  wipe(pad, sizeof(pad));

  const uint8_t flags = M[0];
  if (flags & ~0x07) return false;
  const uint8_t mode = flags & 0x03;
  if (mode > (uint8_t)ptr_mode::relative) return false;
  prev.mode = (ptr_mode)mode;
  prev.half = (flags >> 2) & 1;
  std::memcpy(prev.txid.data(), M.data() + 1, 32);
  prev.input = get_u16(M.data() + 33);
  if (prev.mode == ptr_mode::none && (flags != 0 || !all_zero(M.data() + 1, 34))) return false;
  if (prev.mode == ptr_mode::relative && !all_zero(M.data() + 1, 32)) return false;
  if (get_u16(M.data() + 35) != ordinal) return false;
  used = get_u16(M.data() + 37);
  if (used == 0 || used > NODE_DATA_BYTES) return false;
  if (M[39] != NODE_TYPE_DATA) return false;
  if (!all_zero(M.data() + NODE_HEADER_BYTES + used, NODE_DATA_BYTES - used)) return false;
  std::memcpy(data, M.data() + NODE_HEADER_BYTES, NODE_DATA_BYTES);
  return true;
}

// ------------------------------------------------------------------------------
// Root
// ------------------------------------------------------------------------------
block_t make_root(const rho_t &rho, const key32 &Y, const manifest &mf)
{
  if (mf.m != node_count(mf.len) || mf.len == 0)
    throw std::runtime_error("cloakchain: inconsistent manifest");
  dh_share sh = sample_dh();
  key32 shared;
  if (!dh_shared_sender(sh.a, Y, shared))
  {
    wipe(sh.a.data(), 32);
    throw std::runtime_error("cloakchain: invalid receiving key");
  }
  wipe(sh.a.data(), 32);
  const std::vector<uint8_t> A = encode_A(rho);
  uint8_t k[32], pad[MANIFEST_BYTES], M[MANIFEST_BYTES];
  root_key(Y, sh.u.data(), shared, A, k);
  wipe(shared.data(), 32);
  root_pad(k, Y, sh.u.data(), A, pad);
  encode_manifest(mf, M);

  block_t B;
  uint8_t *c = B.data() + RHO_BYTES + REP_BYTES;
  std::memcpy(B.data(), rho.data(), RHO_BYTES);
  std::memcpy(B.data() + RHO_BYTES, sh.u.data(), REP_BYTES);
  for (size_t i = 0; i < MANIFEST_BYTES; ++i)
    c[i] = M[i] ^ pad[i];
  root_tag(k, Y, sh.u.data(), A, c, B.data() + RHO_BYTES + REP_BYTES + MANIFEST_BYTES);
  wipe(k, sizeof(k));
  wipe(pad, sizeof(pad));
  wipe(M, sizeof(M));
  return B;
}

bool open_root(const block_t &block, const key32 &y, const key32 &Y, manifest &mf)
{
  const rho_t rho = read_rho(block);
  const uint8_t *u = block.data() + RHO_BYTES;
  const uint8_t *c = u + REP_BYTES;
  const uint8_t *t = c + MANIFEST_BYTES;
  key32 ukey;
  std::memcpy(ukey.data(), u, REP_BYTES);
  key32 shared;
  if (!dh_shared_receiver(y, ukey, shared))
    return false;
  const std::vector<uint8_t> A = encode_A(rho);
  uint8_t k[32], tag[TAG_BYTES];
  root_key(Y, u, shared, A, k);
  wipe(shared.data(), 32);
  root_tag(k, Y, u, A, c, tag);
  if (!ct_equal(tag, t, TAG_BYTES))
  {
    wipe(k, sizeof(k));
    return false; // reject before following any reference
  }
  uint8_t pad[MANIFEST_BYTES], M[MANIFEST_BYTES];
  root_pad(k, Y, u, A, pad);
  for (size_t i = 0; i < MANIFEST_BYTES; ++i)
    M[i] = c[i] ^ pad[i];
  const bool ok = decode_manifest(M, mf);
  wipe(k, sizeof(k));
  wipe(pad, sizeof(pad));
  wipe(M, sizeof(M));
  return ok;
}

// ------------------------------------------------------------------------------
// DataRecover
// ------------------------------------------------------------------------------
bool data_recover(const key32 &y, const key32 &Y, const carrier_view &root_carrier, uint16_t input, uint8_t half,
    const archive_fn &archive, uint64_t expected_len, recovered &out, std::string *why)
{
  if (half > 1 || input >= root_carrier.candidates.size())
    return reject(why, "no such candidate");
  const block_t &rb = root_carrier.candidates[input][half];
  manifest mf;
  if (!open_root(rb, y, Y, mf))
    return reject(why, "not a root for this key");
  if (expected_len != 0 && mf.len != expected_len)
    return reject(why, "unexpected payload length");

  std::vector<uint8_t> payload(mf.len, 0);
  carrier_view cur;
  if (!archive(mf.head.txid, cur))
    return reject(why, "head carrier missing");
  if (!cur.before(root_carrier))
    return reject(why, "head carrier is not before the root");
  uint16_t cur_input = mf.head.input;
  uint8_t cur_half = mf.head.half;
  key32 cur_txid = mf.head.txid;
  std::set<std::tuple<key32, uint16_t, uint8_t>> seen;
  uint8_t data[NODE_DATA_BYTES];

  for (uint32_t j = mf.m; j >= 1; --j)
  {
    if (cur_input >= cur.candidates.size() || cur_half > 1)
      return reject(why, "reference to a missing candidate");
    if (!seen.insert(std::make_tuple(cur_txid, cur_input, cur_half)).second)
      return reject(why, "repeated reference");
    node_ptr prev;
    uint16_t used;
    if (!open_node(mf.K, (uint16_t)j, cur.candidates[cur_input][cur_half], prev, used, data))
      return reject(why, "bad node");
    const uint64_t expected_used = (j == mf.m) ? mf.len - (uint64_t)NODE_DATA_BYTES * (mf.m - 1) : NODE_DATA_BYTES;
    if (used != expected_used)
      return reject(why, "bad node length");
    std::memcpy(payload.data() + (size_t)(j - 1) * NODE_DATA_BYTES, data, used);

    if (j == 1)
    {
      if (prev.mode != ptr_mode::none)
        return reject(why, "first node has a non-null pointer");
      break;
    }
    if (prev.mode == ptr_mode::none)
      return reject(why, "null pointer before the first node");
    if (prev.mode == ptr_mode::relative)
    {
      if (prev.input >= cur_input)
        return reject(why, "non-backward relative reference");
      cur_input = prev.input;
      cur_half = prev.half;
    }
    else
    {
      carrier_view next;
      if (!archive(prev.txid, next))
        return reject(why, "referenced carrier missing");
      if (!next.before(cur))
        return reject(why, "non-backward absolute reference");
      cur = std::move(next);
      cur_txid = prev.txid;
      cur_input = prev.input;
      cur_half = prev.half;
    }
  }
  wipe(data, sizeof(data));

  out.mf = mf;
  out.rho = read_rho(rb);
  out.payload = std::move(payload);
  return true;
}

// ------------------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------------------
std::string to_hex(const uint8_t *data, size_t n)
{
  static const char *digits = "0123456789abcdef";
  std::string s;
  s.reserve(2 * n);
  for (size_t i = 0; i < n; ++i)
  {
    s.push_back(digits[data[i] >> 4]);
    s.push_back(digits[data[i] & 15]);
  }
  return s;
}

bool from_hex(const std::string &hex, std::vector<uint8_t> &out)
{
  if (hex.size() % 2)
    return false;
  auto val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  out.clear();
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i < hex.size(); i += 2)
  {
    const int hi = val(hex[i]), lo = val(hex[i + 1]);
    if (hi < 0 || lo < 0)
      return false;
    out.push_back((uint8_t)((hi << 4) | lo));
  }
  return true;
}

bool ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
  uint8_t acc = 0;
  for (size_t i = 0; i < n; ++i)
    acc |= a[i] ^ b[i];
  return acc == 0;
}

void wipe(void *p, size_t n)
{
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (n--)
    *v++ = 0;
}
}
