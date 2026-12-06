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

#include "cloakchain/datahide_job.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace fs = std::filesystem;

namespace cloakchain
{
// ------------------------------------------------------------------------------
// Job
// ------------------------------------------------------------------------------
void job::start()
{
  random_bytes(K.data(), K.size());
  ++epoch;
  next_ordinal = 1;
  last = location{};
  body_txids.clear();
  phase = job_phase::body;
  root = location{};
}

carrier_embedder::carrier_embedder(const job &j)
  : m_K(j.K), m_payload(j.payload), m_m(j.m()), m_next(j.next_ordinal), m_prev_carrier_last(j.last)
{
  m_placement.job_id = j.id;
  m_placement.epoch = j.epoch;
  m_placement.phase = j.phase;
  m_placement.first_ordinal = j.next_ordinal;
  if (j.phase == job_phase::root)
  {
    manifest mf;
    mf.K = j.K;
    mf.head = j.last;
    mf.m = m_m;
    mf.len = j.payload.size();
    m_root = make_root(j.rho, j.Y, mf);
  }
}

void carrier_embedder::on_input(size_t input, size_t ring_size, unsigned real_index, key32 responses[RING_SIZE], bool preset[RING_SIZE])
{
  if (ring_size != RING_SIZE || real_index >= RING_SIZE || input > 0xffff)
    return; // the transport is only defined for 16-member rings
  const unsigned half = embed_half(real_index);

  if (m_placement.phase == job_phase::root)
  {
    if (m_placement.has_root)
      return;
    lift_block(m_root, half, responses, preset);
    m_placement.has_root = true;
    m_placement.root_input = (uint16_t)input;
    m_placement.root_half = (uint8_t)half;
    m_placement.active = true;
    return;
  }
  if (m_placement.phase != job_phase::body || m_next > m_m)
    return;
  if (m_placed_here && input <= m_prev_input)
    return; // inputs must arrive in increasing order for relative references

  node_ptr prev;
  if (m_next == 1)
  {
    prev.mode = ptr_mode::none;
  }
  else if (m_placed_here)
  {
    prev.mode = ptr_mode::relative;
    prev.input = m_prev_input;
    prev.half = m_prev_half;
  }
  else
  {
    prev.mode = ptr_mode::absolute;
    prev.txid = m_prev_carrier_last.txid;
    prev.input = m_prev_carrier_last.input;
    prev.half = m_prev_carrier_last.half;
  }
  const size_t offset = (size_t)(m_next - 1) * NODE_DATA_BYTES;
  const uint16_t used = (uint16_t)std::min<size_t>(NODE_DATA_BYTES, m_payload.size() - offset);
  const block_t node = make_node(m_K, m_next, prev, m_payload.data() + offset, used);
  lift_block(node, half, responses, preset);

  m_placement.nodes.push_back({ m_next, (uint16_t)input, (uint8_t)half });
  m_placement.active = true;
  m_placed_here = true;
  m_prev_input = (uint16_t)input;
  m_prev_half = (uint8_t)half;
  ++m_next;
}

bool apply_placement(job &j, const placement &p, const key32 &txid)
{
  if (!p.active || p.job_id != j.id || p.epoch != j.epoch || p.phase != j.phase)
    return false;
  if (p.phase == job_phase::body)
  {
    if (p.nodes.empty() || p.first_ordinal != j.next_ordinal)
      return false;
    for (size_t i = 0; i < p.nodes.size(); ++i)
      if (p.nodes[i].ordinal != j.next_ordinal + i)
        return false;
    j.next_ordinal += (uint16_t)p.nodes.size();
    j.last = location{ txid, p.nodes.back().input, p.nodes.back().half };
    j.body_txids.push_back(txid);
    if (j.next_ordinal > j.m())
      j.phase = job_phase::root;
    return true;
  }
  if (p.phase == job_phase::root)
  {
    if (!p.has_root)
      return false;
    j.root = location{ txid, p.root_input, p.root_half };
    j.phase = job_phase::done;
    return true;
  }
  return false;
}

// ------------------------------------------------------------------------------
// Text formats
// ------------------------------------------------------------------------------
namespace
{
  bool read_location(std::istringstream &ls, location &loc)
  {
    std::string txid;
    unsigned input = 0, half = 0;
    if (!(ls >> txid >> input >> half) || input > 0xffff || half > 1)
      return false;
    if (!from_hex(txid, loc.txid))
      return false;
    loc.input = (uint16_t)input;
    loc.half = (uint8_t)half;
    return true;
  }

  std::string write_location(const location &loc)
  {
    return to_hex(loc.txid) + " " + std::to_string(loc.input) + " " + std::to_string(loc.half);
  }

  void write_file_atomic(const fs::path &path, const std::string &content)
  {
    const fs::path tmp = path.string() + ".tmp";
    {
      std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
      if (!f)
        throw std::runtime_error("cloakchain: cannot write " + tmp.string());
      f << content;
      f.flush();
      if (!f)
        throw std::runtime_error("cloakchain: cannot write " + tmp.string());
    }
    fs::rename(tmp, path);
  }

  bool read_file(const fs::path &path, std::string &content)
  {
    std::ifstream f(path, std::ios::binary);
    if (!f)
      return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    content = ss.str();
    return true;
  }
}

bool parse_job_request(const std::string &text, job &j, std::string &err)
{
  std::istringstream in(text);
  std::string line;
  bool have_Y = false, have_rho = false, have_payload = false;
  while (std::getline(in, line))
  {
    if (line.empty() || line[0] == '#')
      continue;
    std::istringstream ls(line);
    std::string key, value;
    ls >> key >> value;
    if (key == "Y")
      have_Y = from_hex(value, j.Y);
    else if (key == "rho")
      have_rho = from_hex(value, j.rho);
    else if (key == "payload")
      have_payload = from_hex(value, j.payload);
    else if (key == "version")
      continue;
    else
    {
      err = "unknown field '" + key + "'";
      return false;
    }
  }
  if (!have_Y || !valid_receive_pubkey(j.Y))
  {
    err = "missing or invalid receiving key Y";
    return false;
  }
  if (!have_payload || j.payload.empty() || j.payload.size() > (size_t)NODE_DATA_BYTES * 0xffff)
  {
    err = "missing or invalid payload";
    return false;
  }
  if (!have_rho)
    random_bytes(j.rho.data(), j.rho.size()); // relay uses carry no payment entry
  return true;
}

std::string serialize_state(const job &j)
{
  std::ostringstream o;
  o << "version 1\n";
  o << "id " << j.id << "\n";
  o << "Y " << to_hex(j.Y) << "\n";
  o << "rho " << to_hex(j.rho) << "\n";
  o << "payload " << to_hex(j.payload.data(), j.payload.size()) << "\n";
  o << "K " << to_hex(j.K) << "\n";
  o << "epoch " << j.epoch << "\n";
  o << "next " << j.next_ordinal << "\n";
  o << "last " << write_location(j.last) << "\n";
  for (const key32 &t : j.body_txids)
    o << "body " << to_hex(t) << "\n";
  o << "phase " << (unsigned)j.phase << "\n";
  o << "root " << write_location(j.root) << "\n";
  return o.str();
}

bool parse_state(const std::string &text, job &j, std::string &err)
{
  std::istringstream in(text);
  std::string line;
  j = job{};
  bool ok = true;
  while (ok && std::getline(in, line))
  {
    if (line.empty())
      continue;
    std::istringstream ls(line);
    std::string key;
    ls >> key;
    std::string v;
    if (key == "version") { unsigned ver = 0; ok = (bool)(ls >> ver) && ver == 1; }
    else if (key == "id") { ok = (bool)(ls >> j.id); }
    else if (key == "Y") { ok = (bool)(ls >> v) && from_hex(v, j.Y); }
    else if (key == "rho") { ok = (bool)(ls >> v) && from_hex(v, j.rho); }
    else if (key == "payload") { ok = (bool)(ls >> v) && from_hex(v, j.payload); }
    else if (key == "K") { ok = (bool)(ls >> v) && from_hex(v, j.K); }
    else if (key == "epoch") { ok = (bool)(ls >> j.epoch); }
    else if (key == "next") { unsigned n = 0; ok = (bool)(ls >> n) && n >= 1 && n <= 0x10000; j.next_ordinal = (uint16_t)n; }
    else if (key == "last") { ok = read_location(ls, j.last); }
    else if (key == "body") { key32 t; ok = (bool)(ls >> v) && from_hex(v, t); j.body_txids.push_back(t); }
    else if (key == "phase") { unsigned p = 0; ok = (bool)(ls >> p) && p <= 2; j.phase = (job_phase)p; }
    else if (key == "root") { ok = read_location(ls, j.root); }
    else ok = false;
    if (!ok)
      err = "bad state line: " + key;
  }
  if (ok && (j.id.empty() || j.payload.empty()))
  {
    err = "incomplete state";
    ok = false;
  }
  return ok;
}

// ------------------------------------------------------------------------------
// Store
// ------------------------------------------------------------------------------
job_store::job_store(const std::string &dir) : m_dir(dir)
{
  fs::create_directories(fs::path(m_dir) / "outbox");
  fs::create_directories(fs::path(m_dir) / "sent");
}

bool job_store::load(job &j)
{
  const fs::path active = fs::path(m_dir) / "active.state";
  std::string text, err;
  if (fs::exists(active))
  {
    if (!read_file(active, text) || !parse_state(text, j, err))
      throw std::runtime_error("cloakchain: corrupt " + active.string() + ": " + err);
    if (j.phase != job_phase::done)
      return true;
    finish(j);
  }

  std::vector<fs::path> requests;
  for (const auto &e : fs::directory_iterator(fs::path(m_dir) / "outbox"))
    if (e.is_regular_file() && e.path().extension() == ".job")
      requests.push_back(e.path());
  std::sort(requests.begin(), requests.end());
  for (const fs::path &req : requests)
  {
    job fresh;
    if (!read_file(req, text) || !parse_job_request(text, fresh, err))
    {
      fs::rename(req, req.string() + ".bad");
      continue;
    }
    fresh.id = req.stem().string();
    fresh.start();
    save(fresh);
    fs::remove(req);
    j = std::move(fresh);
    return true;
  }
  return false;
}

void job_store::save(const job &j)
{
  write_file_atomic(fs::path(m_dir) / "active.state", serialize_state(j));
}

void job_store::finish(const job &j)
{
  std::ostringstream o;
  o << "root " << write_location(j.root) << "\n";
  o << "len " << j.payload.size() << "\n";
  o << "nodes " << j.m() << "\n";
  for (const key32 &t : j.body_txids)
    o << "body " << to_hex(t) << "\n";
  write_file_atomic(fs::path(m_dir) / "sent" / (j.id + ".done"), o.str());
  fs::remove(fs::path(m_dir) / "active.state");
}

size_t job_store::outbox_size() const
{
  size_t n = 0;
  for (const auto &e : fs::directory_iterator(fs::path(m_dir) / "outbox"))
    if (e.is_regular_file() && e.path().extension() == ".job")
      ++n;
  return n;
}
}
