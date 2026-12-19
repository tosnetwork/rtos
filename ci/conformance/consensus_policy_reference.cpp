// Copyright 2026 RTOS contributors. SPDX-License-Identifier: LGPL-2.0-or-later
// Native oracle for the consensus signature admission of a configuration
// (crypto/block/block.cpp). `valid_config_data` admits a configuration's
// ConfigParam 49 policy, the post-quantum suites of the active validator
// sets (ConfigParams 34 to 37) and the ConfigParam 50 retirement request
// through `validate_pq_consensus_policy` and `unpack_consensus_retirement`.
// Those are file-local, so this probe compiles block.cpp into its own
// translation unit and calls them on each configuration dictionary.
//
// Input, one record per case:
//   case NAME
//   config CONFIG_DICTIONARY_BOC_HEX
//   end
// Output, one line per case: NAME<TAB>accept, NAME<TAB>refuse<TAB>REASON, or
// NAME<TAB>undecodable when the bytes are not a one-root bag of cells.
#include "crypto/block/block.cpp"

#include <iostream>
#include <sstream>
#include <string>

namespace {

std::string decide(const std::string& boc) {
  auto root = vm::std_boc_deserialize(td::Slice(boc));
  if (root.is_error()) {
    return "undecodable";
  }
  try {
    vm::Dictionary dict{root.move_as_ok(), 32};
    auto policy = block::validate_pq_consensus_policy(dict);
    if (policy.is_error()) {
      return "refuse\t" + policy.message().str();
    }
    auto retirement = block::unpack_consensus_retirement(dict);
    if (retirement.is_error()) {
      return "refuse\t" + retirement.move_as_error().message().str();
    }
  } catch (vm::VmError& error) {
    return std::string("refuse\tvm error: ") + error.get_msg();
  } catch (vm::VmVirtError& error) {
    return std::string("refuse\tvirtualization error: ") + error.get_msg();
  }
  return "accept";
}

}  // namespace

int main() {
  std::string line, name, boc;
  while (std::getline(std::cin, line)) {
    std::istringstream in(line);
    std::string tag;
    in >> tag;
    if (tag == "case") {
      in >> name;
      boc.clear();
    } else if (tag == "config") {
      std::string hex;
      in >> hex;
      auto bytes = td::hex_decode(hex);
      if (bytes.is_error()) {
        std::cerr << "bad hex input\n";
        return 2;
      }
      boc = bytes.move_as_ok();
    } else if (tag == "end") {
      std::cout << name << "\t" << decide(boc) << "\n";
    } else if (!tag.empty()) {
      std::cerr << "unknown record " << tag << "\n";
      return 2;
    }
  }
  return 0;
}
