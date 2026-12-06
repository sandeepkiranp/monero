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

// The sending side of DataHide as a resumable job that rides on the user's ordinary
// transactions (Algorithm DataHide in the paper's Appendix B):
//
//   body phase  each carrier's inputs, in input order, carry the next data nodes; the
//               first node of a carrier points to the previous carrier by full ID, later
//               nodes in the same carrier point to the previous input (relative).
//   root phase  once every body carrier is confirmed, the next carrier carries the
//               authenticated root in its first input; its other inputs stay honest.
//
// A job advances only when a carrier is committed, so transactions that are built but
// never broadcast leave no trace in it. Restarting a job (after a body carrier failed)
// draws a fresh master key, so node pads are never reused.
//
// Hand-off with the hidden wallet is a directory:
//   <dir>/outbox/<name>.job   requests written by the hidden wallet, oldest name first:
//                               Y <64 hex>        hidden receiving key of the recipient
//                               rho <192 hex>     public entry (sn, cm, tau); optional,
//                                                 uniform if absent (relay uses)
//                               payload <hex>     the fixed-length hidden payload
//   <dir>/active.state        the job in progress (contains the master key: keep this
//                             directory in plausibly deniable storage)
//   <dir>/sent/<name>.done    where each finished payload's root and body went

#pragma once

#include "cloakchain/datahide.h"

#include <string>
#include <vector>

namespace cloakchain
{
  enum class job_phase : uint8_t { body = 0, root = 1, done = 2 };

  struct job
  {
    std::string id;
    key32 Y{};
    rho_t rho{};
    std::vector<uint8_t> payload;
    key32 K{};
    uint32_t epoch = 0;             // incremented by every (re)start
    uint16_t next_ordinal = 1;      // next data node to place, 1..m
    location last{};                // the most recently placed node
    std::vector<key32> body_txids;  // body carriers, in order
    job_phase phase = job_phase::body;
    location root{};                // set once the root carrier is committed

    uint16_t m() const { return node_count(payload.size()); }
    // (Re)starts the job with a fresh master key.
    void start();
  };

  struct node_placement
  {
    uint16_t ordinal;
    uint16_t input;
    uint8_t half;
  };

  // What one carrier transaction carries for a job.
  struct placement
  {
    bool active = false;
    std::string job_id;
    uint32_t epoch = 0;
    job_phase phase = job_phase::body;
    uint16_t first_ordinal = 0;
    std::vector<node_placement> nodes;
    bool has_root = false;
    uint16_t root_input = 0;
    uint8_t root_half = 0;
  };

  // Fills the free responses of one carrier, input by input, while it is being signed.
  class carrier_embedder
  {
  public:
    explicit carrier_embedder(const job &j);
    // Called once per CLSAG in input order. Sets responses[i] and preset[i] for the
    // positions it fills; leaves all other positions untouched.
    void on_input(size_t input, size_t ring_size, unsigned real_index, key32 responses[RING_SIZE], bool preset[RING_SIZE]);
    const placement &result() const { return m_placement; }

  private:
    key32 m_K;
    std::vector<uint8_t> m_payload;
    uint16_t m_m;
    uint16_t m_next;
    location m_prev_carrier_last;     // last node of the previous carrier
    bool m_placed_here = false;       // a node already sits in this carrier
    uint16_t m_prev_input = 0;
    uint8_t m_prev_half = 0;
    block_t m_root{};
    placement m_placement;
  };

  // Advances a job by a carrier holding `p` with transaction ID `txid`. Returns false
  // (leaving the job unchanged) if the placement does not continue this job exactly.
  bool apply_placement(job &j, const placement &p, const key32 &txid);

  // ---- persistence ----
  bool parse_job_request(const std::string &text, job &j, std::string &err);
  std::string serialize_state(const job &j);
  bool parse_state(const std::string &text, job &j, std::string &err);

  class job_store
  {
  public:
    explicit job_store(const std::string &dir);
    const std::string &dir() const { return m_dir; }
    // Loads the active job, promoting (and starting) the oldest outbox request if there
    // is none. Returns false if there is nothing to send.
    bool load(job &j);
    void save(const job &j);
    // Records a finished job under sent/ and clears the active state.
    void finish(const job &j);
    size_t outbox_size() const;

  private:
    std::string m_dir;
  };
}
