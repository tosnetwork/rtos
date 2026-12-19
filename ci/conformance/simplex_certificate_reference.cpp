// Copyright 2026 RTOS contributors. SPDX-License-Identifier: LGPL-2.0-or-later
// Native oracle for Simplex wire certificate verification
// (validator/consensus/simplex/certificate.cpp). Pool ingress
// (validator/consensus/simplex/pool.cpp) parses an incoming
// `consensus.simplex.certificate` and, once it is inside the slot window and
// still needed, accepts it exactly when `Certificate<Vote>::from_tl` does.
//
// Input, one record per case:
//   case NAME
//   session HEX32
//   member ALGORITHM_ID PUBLIC_KEY_HEX KEY_ID_HEX WEIGHT   (one per member, in index order)
//   cert CERTIFICATE_HEX
//   end
// Output, one line per case: NAME<TAB>accept, NAME<TAB>refuse<TAB>REASON, or
// NAME<TAB>undecodable when the bytes are not a boxed certificate.
#include "validator/consensus/simplex/bus.h"
#include "validator/consensus/simplex/certificate.h"
#include "tos/quorum.h"
#include "td/utils/misc.h"
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace simplex = tos::validator::consensus::simplex;

namespace {

std::string unhex(const std::string& hex) {
  auto r = td::hex_decode(hex);
  if (r.is_error()) {
    std::cerr << "bad hex input\n";
    std::exit(2);
  }
  return r.move_as_ok();
}

struct Member {
  int algorithm_id;
  std::string public_key;
  std::string key_id;
  tos::ValidatorWeight weight;
};

struct Case {
  std::string name;
  std::string session;
  std::vector<Member> members;
  std::string cert;
};

std::string decide(const Case& c) {
  simplex::Bus bus;
  if (c.session.size() != 32) {
    return "refuse\tbad session id";
  }
  bus.session_id.as_slice().copy_from(td::Slice(c.session));
  tos::ValidatorWeight total = 0;
  for (size_t i = 0; i < c.members.size(); i++) {
    const auto& m = c.members[i];
    tos::validator::consensus::PeerValidator peer;
    peer.idx = tos::validator::consensus::PeerValidatorId{i};
    peer.consensus_key.algorithm_id = static_cast<tos::pq::PQAlgorithmId>(m.algorithm_id);
    peer.consensus_key.public_key = m.public_key;
    if (m.key_id.size() != peer.consensus_key.key_id.size()) {
      return "refuse\tbad key id";
    }
    std::copy(m.key_id.begin(), m.key_id.end(), peer.consensus_key.key_id.begin());
    peer.weight = m.weight;
    if (!tos::checked_add_validator_weight(total, m.weight)) {
      return "refuse\tcommittee weight exceeds protocol cap";
    }
    bus.validator_set.push_back(std::move(peer));
  }
  bus.total_weight = total;
  auto tl = tos::fetch_tl_object<simplex::tl::certificate>(td::BufferSlice(c.cert), true);
  if (tl.is_error()) {
    return "undecodable";
  }
  auto cert = simplex::Certificate<simplex::Vote>::from_tl(std::move(*tl.move_as_ok()), bus);
  if (cert.is_error()) {
    return "refuse\t" + cert.move_as_error().message().str();
  }
  return "accept";
}

}  // namespace

int main() {
  std::string line;
  Case current;
  while (std::getline(std::cin, line)) {
    std::istringstream in(line);
    std::string tag;
    in >> tag;
    if (tag == "case") {
      current = Case{};
      in >> current.name;
    } else if (tag == "session") {
      std::string hex;
      in >> hex;
      current.session = unhex(hex);
    } else if (tag == "member") {
      Member m;
      std::string key, key_id;
      in >> m.algorithm_id >> key >> key_id >> m.weight;
      m.public_key = unhex(key);
      m.key_id = unhex(key_id);
      current.members.push_back(std::move(m));
    } else if (tag == "cert") {
      std::string hex;
      in >> hex;
      current.cert = unhex(hex);
    } else if (tag == "end") {
      std::cout << current.name << "\t" << decide(current) << "\n";
    } else if (!tag.empty()) {
      std::cerr << "unknown record " << tag << "\n";
      return 2;
    }
  }
  return 0;
}
