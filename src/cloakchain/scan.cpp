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

// cloakchain-scan: the receiving side of the public transport.
//
//   cloakchain-scan keygen [--seed <hex>]
//       Prints a hidden receiving key pair ("y <hex>" and "Y <hex>").
//
//   cloakchain-scan bench [--n <count>]
//       Times the per-candidate work in isolation: the receiver's check of a
//       candidate that is not addressed to it (the common case), the sender's root,
//       node and lift costs.
//
//   cloakchain-scan scan --daemon-address <host:port> --key-file <file> --out <dir>
//                        [--from-height <h>] [--to-height <h>] [--payload-len <bytes>]
//                        [--candidates]
//       Walks confirmed blocks, runs DataRecover on both half-ring candidates of every
//       input of every carrier, and writes each recovered payload to
//       <dir>/inbox/<height>_<txid>_<input>_<half>.payload. With --candidates it also
//       appends every candidate, in chain/input/half order, to <dir>/candidates.txt:
//           <height> <index-in-block> <txid> <input> <half> <248-byte block hex>
//       which is the logical history the hidden wallet indexes. Progress is kept in
//       <dir>/scan.next so a later run resumes where this one stopped.

#include "cloakchain/datahide.h"
#include "cloakchain/tx_candidates.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "net/http_client.h"
#include "rpc/core_rpc_server_commands_defs.h"
#include "storages/http_abstract_invoke.h"
#include "string_tools.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>

namespace fs = std::filesystem;
using namespace cloakchain;

namespace
{
  const auto RPC_TIMEOUT = std::chrono::seconds(60);

  struct daemon_client
  {
    epee::net_utils::http::http_simple_client http;

    explicit daemon_client(const std::string &address)
    {
      if (!http.set_server(address, std::nullopt, epee::net_utils::ssl_support_t::e_ssl_support_disabled))
        throw std::runtime_error("bad daemon address " + address);
    }

    uint64_t height()
    {
      cryptonote::COMMAND_RPC_GET_HEIGHT::request req{};
      cryptonote::COMMAND_RPC_GET_HEIGHT::response res{};
      if (!epee::net_utils::invoke_http_json("/getheight", req, res, http, RPC_TIMEOUT) || res.status != CORE_RPC_STATUS_OK)
        throw std::runtime_error("getheight failed");
      return res.height;
    }

    std::vector<std::string> block_tx_hashes(uint64_t h)
    {
      cryptonote::COMMAND_RPC_GET_BLOCK::request req{};
      cryptonote::COMMAND_RPC_GET_BLOCK::response res{};
      req.height = h;
      if (!epee::net_utils::invoke_http_json_rpc("/json_rpc", "get_block", req, res, http, RPC_TIMEOUT) || res.status != CORE_RPC_STATUS_OK)
        throw std::runtime_error("get_block failed at height " + std::to_string(h));
      return res.tx_hashes;
    }

    std::vector<cryptonote::COMMAND_RPC_GET_TRANSACTIONS::entry> transactions(const std::vector<std::string> &hashes)
    {
      cryptonote::COMMAND_RPC_GET_TRANSACTIONS::request req{};
      cryptonote::COMMAND_RPC_GET_TRANSACTIONS::response res{};
      req.txs_hashes = hashes;
      req.decode_as_json = false;
      req.prune = false;
      if (!epee::net_utils::invoke_http_json("/gettransactions", req, res, http, RPC_TIMEOUT) || res.status != CORE_RPC_STATUS_OK)
        throw std::runtime_error("gettransactions failed");
      return res.txs;
    }
  };

  bool parse_carrier(const std::string &hex, std::vector<std::array<block_t, 2>> &candidates)
  {
    std::string blob;
    if (!epee::string_tools::parse_hexstr_to_binbuff(hex, blob))
      return false;
    cryptonote::transaction tx;
    crypto::hash h;
    if (!cryptonote::parse_and_validate_tx_from_blob(blob, tx, h))
      return false;
    return read_candidates(tx, candidates);
  }

  struct scanner
  {
    daemon_client &daemon;
    std::map<key32, carrier_view> archive;   // carriers seen so far, by full ID

    // Looks a carrier up in the scanned archive, or fetches it from the daemon.
    bool lookup(const key32 &txid, carrier_view &out)
    {
      auto it = archive.find(txid);
      if (it != archive.end())
      {
        out = it->second;
        return true;
      }
      const std::string hex_id = to_hex(txid);
      auto txs = daemon.transactions({ hex_id });
      if (txs.size() != 1 || txs[0].in_pool || txs[0].as_hex.empty())
        return false;
      carrier_view v;
      v.height = txs[0].block_height;
      const auto hashes = daemon.block_tx_hashes(v.height);
      bool found = false;
      for (size_t i = 0; i < hashes.size(); ++i)
        if (hashes[i] == hex_id)
        {
          v.index_in_block = i;
          found = true;
        }
      if (!found || !parse_carrier(txs[0].as_hex, v.candidates))
        return false;
      archive[txid] = v;
      out = std::move(v);
      return true;
    }
  };

  bool read_key_file(const std::string &path, key32 &y, key32 &Y)
  {
    std::ifstream f(path);
    std::string k, v;
    bool have_y = false;
    while (f >> k >> v)
      if (k == "y")
        have_y = from_hex(v, y);
    if (!have_y)
      return false;
    Y = receive_pubkey(y);
    return true;
  }

  std::string arg_value(int &i, int argc, char **argv)
  {
    if (i + 1 >= argc)
      throw std::runtime_error(std::string("missing value for ") + argv[i]);
    return argv[++i];
  }

  int cmd_keygen(int argc, char **argv)
  {
    receive_keys k;
    std::vector<uint8_t> seed;
    for (int i = 2; i < argc; ++i)
    {
      const std::string a = argv[i];
      if (a == "--seed" && !from_hex(arg_value(i, argc, argv), seed))
        throw std::runtime_error("bad --seed");
    }
    k = seed.empty() ? keygen_random() : keygen_from_seed(seed.data(), seed.size());
    std::cout << "y " << to_hex(k.y) << "\n" << "Y " << to_hex(k.Y) << std::endl;
    wipe(k.y.data(), 32);
    return 0;
  }

  double ms_since(std::chrono::steady_clock::time_point t0, size_t n)
  {
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count() / (double)n;
  }

  int cmd_bench(int argc, char **argv)
  {
    size_t n = 20000;
    for (int i = 2; i < argc; ++i)
    {
      const std::string a = argv[i];
      if (a == "--n") n = std::stoull(arg_value(i, argc, argv));
      else throw std::runtime_error("unknown option " + a);
    }
    receive_keys keys = keygen_random();

    // receiver: candidates that are not roots for this key (random blocks, as honest
    // cover traffic looks), each rejected by DataRecover's root check
    std::vector<block_t> blocks(n);
    for (block_t &b : blocks)
      random_bytes(b.data(), b.size());
    size_t accepted = 0;
    manifest mf;
    auto t0 = std::chrono::steady_clock::now();
    for (const block_t &b : blocks)
      accepted += open_root(b, keys.y, keys.Y, mf) ? 1 : 0;
    const double check_ms = ms_since(t0, n);

    // receiver: a genuine root
    rho_t rho;
    random_bytes(rho.data(), rho.size());
    manifest real;
    random_bytes(real.K.data(), 32);
    random_bytes(real.head.txid.data(), 32);
    real.len = 918;
    real.m = node_count(real.len);
    const size_t n_root = std::max<size_t>(1, n / 20);
    std::vector<block_t> roots;
    t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < n_root; ++i)
      roots.push_back(make_root(rho, keys.Y, real));
    const double make_root_ms = ms_since(t0, n_root);
    t0 = std::chrono::steady_clock::now();
    for (const block_t &b : roots)
      if (!open_root(b, keys.y, keys.Y, mf))
        throw std::runtime_error("bench: genuine root rejected");
    const double open_root_ms = ms_since(t0, n_root);

    // sender: one data node, and lifting one block into eight responses
    uint8_t data[NODE_DATA_BYTES];
    random_bytes(data, sizeof(data));
    node_ptr prev;
    prev.mode = ptr_mode::relative;
    t0 = std::chrono::steady_clock::now();
    block_t node{};
    for (size_t i = 0; i < n; ++i)
      node = make_node(real.K, (uint16_t)(1 + i % 1000), prev, data, NODE_DATA_BYTES);
    const double node_ms = ms_since(t0, n);
    key32 responses[RING_SIZE];
    bool preset[RING_SIZE];
    t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < n; ++i)
      lift_block(node, i & 1, responses, preset);
    const double lift_ms = ms_since(t0, n);

    std::cout << "candidate check (not addressed to us): " << check_ms << " ms per candidate (n=" << n
              << ", false accepts=" << accepted << ")\n"
              << "genuine root: build " << make_root_ms << " ms, open " << open_root_ms << " ms (n=" << n_root << ")\n"
              << "data node: build " << node_ms << " ms; lift into 8 responses: " << lift_ms << " ms (n=" << n << ")\n"
              << "sender cost for a 918-byte payload (5 nodes + 1 root, lifts included): "
              << (5 * (node_ms + lift_ms) + make_root_ms + lift_ms) << " ms" << std::endl;
    wipe(keys.y.data(), 32);
    return 0;
  }

  int cmd_scan(int argc, char **argv)
  {
    std::string daemon_address = "127.0.0.1:38081", key_file, out_dir;
    uint64_t from = UINT64_MAX, to = UINT64_MAX, payload_len = 0;
    bool dump_candidates = false;
    for (int i = 2; i < argc; ++i)
    {
      const std::string a = argv[i];
      if (a == "--daemon-address") daemon_address = arg_value(i, argc, argv);
      else if (a == "--key-file") key_file = arg_value(i, argc, argv);
      else if (a == "--out") out_dir = arg_value(i, argc, argv);
      else if (a == "--from-height") from = std::stoull(arg_value(i, argc, argv));
      else if (a == "--to-height") to = std::stoull(arg_value(i, argc, argv));
      else if (a == "--payload-len") payload_len = std::stoull(arg_value(i, argc, argv));
      else if (a == "--candidates") dump_candidates = true;
      else throw std::runtime_error("unknown option " + a);
    }
    if (key_file.empty() || out_dir.empty())
      throw std::runtime_error("--key-file and --out are required");
    key32 y, Y;
    if (!read_key_file(key_file, y, Y))
      throw std::runtime_error("cannot read the secret key 'y' from " + key_file);

    fs::create_directories(fs::path(out_dir) / "inbox");
    const fs::path next_file = fs::path(out_dir) / "scan.next";
    if (from == UINT64_MAX)
    {
      from = 1;
      std::ifstream nf(next_file);
      nf >> from;
    }

    daemon_client daemon(daemon_address);
    scanner sc{ daemon, {} };
    const uint64_t chain_height = daemon.height();
    if (to == UINT64_MAX || to >= chain_height)
      to = chain_height - 1;

    std::ofstream cand;
    if (dump_candidates)
      cand.open(fs::path(out_dir) / "candidates.txt", std::ios::app);

    uint64_t carriers = 0, candidates = 0, found = 0;
    const auto t0 = std::chrono::steady_clock::now();
    for (uint64_t h = from; h <= to; ++h)
    {
      const auto hashes = daemon.block_tx_hashes(h);
      if (!hashes.empty())
      {
        const auto txs = daemon.transactions(hashes);
        std::map<std::string, std::string> blobs;
        for (const auto &e : txs)
          blobs[e.tx_hash] = e.as_hex;
        for (size_t idx = 0; idx < hashes.size(); ++idx)
        {
          carrier_view v;
          v.height = h;
          v.index_in_block = idx;
          if (!parse_carrier(blobs[hashes[idx]], v.candidates))
            continue;
          key32 txid;
          if (!from_hex(hashes[idx], txid))
            continue;
          sc.archive[txid] = v;
          ++carriers;
          for (uint16_t in = 0; in < v.candidates.size(); ++in)
            for (uint8_t half = 0; half < 2; ++half)
            {
              ++candidates;
              if (dump_candidates)
                cand << h << " " << idx << " " << hashes[idx] << " " << in << " " << (unsigned)half << " "
                     << to_hex(v.candidates[in][half]) << "\n";
              recovered r;
              std::string why;
              auto archive = [&sc](const key32 &id, carrier_view &out) { return sc.lookup(id, out); };
              if (!data_recover(y, Y, v, in, half, archive, payload_len, r, &why))
                continue;
              ++found;
              const std::string name = std::to_string(h) + "_" + hashes[idx] + "_" + std::to_string(in) + "_" + std::to_string(half) + ".payload";
              std::ofstream pf(fs::path(out_dir) / "inbox" / name);
              pf << "height " << h << "\n"
                 << "root_txid " << hashes[idx] << "\n"
                 << "root_input " << in << "\n"
                 << "root_half " << (unsigned)half << "\n"
                 << "rho " << to_hex(r.rho) << "\n"
                 << "nodes " << r.mf.m << "\n"
                 << "payload " << to_hex(r.payload.data(), r.payload.size()) << "\n";
              std::cout << "recovered " << r.payload.size() << " bytes from root " << hashes[idx] << " input " << in
                        << " half " << (unsigned)half << " at height " << h << std::endl;
            }
        }
      }
      std::ofstream nf(next_file, std::ios::trunc);
      nf << (h + 1) << "\n";
    }
    const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    std::cout << "scanned heights " << from << ".." << to << ": " << carriers << " carriers, " << candidates
              << " candidates, " << found << " payloads, " << secs << " s" << std::endl;
    wipe(y.data(), 32);
    return 0;
  }
}

int main(int argc, char **argv)
{
  try
  {
    const std::string cmd = argc > 1 ? argv[1] : "";
    if (cmd == "keygen")
      return cmd_keygen(argc, argv);
    if (cmd == "scan")
      return cmd_scan(argc, argv);
    if (cmd == "bench")
      return cmd_bench(argc, argv);
    std::cerr << "usage: cloakchain-scan keygen [--seed <hex>]\n"
                 "       cloakchain-scan bench [--n <count>]\n"
                 "       cloakchain-scan scan --daemon-address <host:port> --key-file <file> --out <dir>\n"
                 "                            [--from-height <h>] [--to-height <h>] [--payload-len <bytes>] [--candidates]\n";
    return 1;
  }
  catch (const std::exception &e)
  {
    std::cerr << "error: " << e.what() << std::endl;
    return 1;
  }
}
