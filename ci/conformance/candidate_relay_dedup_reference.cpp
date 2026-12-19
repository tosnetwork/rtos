// Copyright 2026 RTOS contributors. SPDX-License-Identifier: LGPL-2.0-or-later
// Native oracle for the candidate relay deduplicator that CandidateReceived
// and FinalizeBlock share per session (validator/consensus/bridge.cpp). Each
// input line is a masterchain seqno; the probe prints whether the native
// CandidateRelayDeduplicator lets that block's candidate relay.
#include "validator/consensus/candidate-relay-policy.h"
#include <iostream>
#include <string>

int main() {
  tos::validator::consensus::CandidateRelayDeduplicator dedup;
  std::string line;
  while (std::getline(std::cin, line)) {
    auto seqno = static_cast<tos::BlockSeqno>(std::stoul(line));
    tos::BlockIdExt id{tos::masterchainId, tos::shardIdAll, seqno, td::Bits256{}, td::Bits256{}};
    std::cout << seqno << "\t" << (dedup.should_relay(id) ? "relay" : "skip") << "\n";
  }
  return 0;
}
