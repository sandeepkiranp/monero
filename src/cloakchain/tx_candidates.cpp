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

#include "cloakchain/tx_candidates.h"
#include "ringct/rctTypes.h"

namespace cloakchain
{
bool read_candidates(const cryptonote::transaction &tx, std::vector<std::array<block_t, 2>> &out)
{
  out.clear();
  if (tx.version < 2 || !rct::is_rct_clsag(tx.rct_signatures.type))
    return false;
  const auto &clsags = tx.rct_signatures.p.CLSAGs;
  if (clsags.size() != tx.vin.size() || clsags.empty())
    return false;
  for (const rct::clsag &sig : clsags)
    if (sig.s.size() != RING_SIZE)
      return false;
  out.reserve(clsags.size());
  for (const rct::clsag &sig : clsags)
  {
    key32 responses[RING_SIZE];
    for (size_t i = 0; i < RING_SIZE; ++i)
      std::copy(sig.s[i].bytes, sig.s[i].bytes + 32, responses[i].begin());
    out.push_back({ read_half(responses, 0), read_half(responses, 1) });
  }
  return true;
}
}
