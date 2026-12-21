// Native oracle for the message descriptor visit budget.
//
// Each argument is `in:<path>`, `out:<path>`, `accounts:<path>` or
// `block:<path>`: a bag of cells whose root is an encoded InMsgDescr,
// OutMsgDescr, ShardAccountBlocks or Block.
//
// For a block the probe runs the validator's automated validity checks,
// block::gen::t_Block.validate_ref(10000000, block_root_) as
// validator/impl/validate-query.cpp runs them, and again with an unlimited
// budget to report the exact visits that pass charges. It then runs the
// handwritten ShardAccountBlocks pass on the block's account blocks,
// block::tlb::t_ShardAccountBlocks.validate_ref(10000000,
// extra.account_blocks) as unpack_block_data runs it, within the budget and
// without one, and the handwritten InMsgDescr and OutMsgDescr passes,
// t_InMsgDescr.validate_upto(10000000, ...) and the OutMsgDescr counterpart,
// the same way. These fields are null when the header does not unpack.
// For `accounts` the probe runs the ShardAccountBlocks pass on the cell
// itself.
//
// For a descriptor the probe runs the
// reference's handwritten descriptor pass with the validator's budget of
// 10000000 visits (validator/impl/validate-query.cpp unpack_block_data), then
// again with an unlimited budget to report the exact visits that pass
// charges, and the generated schema pass over the same cell with an
// unlimited budget. One JSON object per line.
#include "block/block-auto.h"
#include "block/block-parse.h"
#include "td/utils/filesystem.h"
#include "vm/boc.h"
#include "vm/cells/CellSlice.h"
#include <iostream>
#include <string>

namespace {

constexpr int kBudget = 10000000;
constexpr int kUnlimited = 1 << 30;
constexpr int kGlobalVersion = 12;

struct Pass {
  bool ok;
  int visits;
};

// The handwritten pass validates the descriptor slice as validate_upto does;
// the schema pass reaches it through a reference, which must be read to its
// end.
template <class T>
Pass run(const T &type, const td::Ref<vm::Cell> &root, int budget, bool whole) {
  int ops = budget;
  auto cs = vm::load_cell_slice(root);
  bool ok = whole ? type.validate_skip(&ops, cs) && cs.empty_ext()
                  : type.validate(&ops, cs);
  return {ok, budget - ops};
}

// The validator's own entry point: the root load is charged too.
template <class T>
Pass run_ref(const T &type, const td::Ref<vm::Cell> &root, int budget) {
  int ops = budget;
  bool ok = type.validate_ref(&ops, root);
  return {ok, budget - ops};
}

// The handwritten ShardAccountBlocks pass on `root`, as one JSON object.
std::string account_blocks(const td::Ref<vm::Cell> &root) {
  Pass budgeted = run_ref(block::tlb::t_ShardAccountBlocks, root, kBudget);
  Pass unlimited = run_ref(block::tlb::t_ShardAccountBlocks, root, kUnlimited);
  return std::string("{\"accepted\":") + (budgeted.ok ? "true" : "false") +
         ",\"budgeted_visits\":" + std::to_string(budgeted.visits) +
         ",\"unlimited_accepted\":" + (unlimited.ok ? "true" : "false") +
         ",\"visits\":" + std::to_string(unlimited.visits) + "}";
}

// A handwritten descriptor pass on the descriptor cell `root`, as one JSON
// object: unpack_block_data validates the loaded slice with validate_upto.
template <class T>
std::string descr_pass(const T &type, const td::Ref<vm::Cell> &root) {
  Pass budgeted = run(type, root, kBudget, false);
  Pass unlimited = run(type, root, kUnlimited, false);
  return std::string("{\"accepted\":") + (budgeted.ok ? "true" : "false") +
         ",\"budgeted_visits\":" + std::to_string(budgeted.visits) +
         ",\"unlimited_accepted\":" + (unlimited.ok ? "true" : "false") +
         ",\"visits\":" + std::to_string(unlimited.visits) + "}";
}

} // namespace

int main(int argc, char **argv) {
  block::tlb::InMsgDescr in_descr{kGlobalVersion};
  block::tlb::OutMsgDescr out_descr{kGlobalVersion};
  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    auto colon = arg.find(':');
    if (colon == std::string::npos) {
      std::cerr << "bad argument " << arg << "\n";
      return 2;
    }
    std::string kind = arg.substr(0, colon);
    std::string path = arg.substr(colon + 1);
    auto data = td::read_file(path);
    if (data.is_error()) {
      std::cerr << "cannot read " << path << "\n";
      return 2;
    }
    auto root = vm::std_boc_deserialize(data.move_as_ok());
    if (root.is_error()) {
      std::cerr << "cannot decode " << path << "\n";
      return 2;
    }
    auto cell = root.move_as_ok();
    auto slash = path.find_last_of('/');
    std::string name = slash == std::string::npos ? path : path.substr(slash + 1);
    if (kind == "block") {
      Pass budgeted = run_ref(block::gen::t_Block, cell, kBudget);
      Pass unlimited = run_ref(block::gen::t_Block, cell, kUnlimited);
      block::gen::Block::Record blk;
      block::gen::BlockExtra::Record extra;
      std::string accounts = "null", inbound = "null", outbound = "null";
      if (tlb::unpack_cell(cell, blk) && tlb::unpack_cell(blk.extra, extra)) {
        accounts = account_blocks(extra.account_blocks);
        inbound = descr_pass(in_descr, extra.in_msg_descr);
        outbound = descr_pass(out_descr, extra.out_msg_descr);
      }
      std::cout << "{\"fixture\":\"" << name << "\",\"kind\":\"block\",\"accepted\":"
                << (budgeted.ok ? "true" : "false") << ",\"budgeted_visits\":" << budgeted.visits
                << ",\"unlimited_accepted\":" << (unlimited.ok ? "true" : "false")
                << ",\"visits\":" << unlimited.visits << ",\"account_blocks\":" << accounts
                << ",\"in_msg_descr\":" << inbound << ",\"out_msg_descr\":" << outbound << "}\n";
      continue;
    }
    if (kind == "accounts") {
      std::cout << "{\"fixture\":\"" << name << "\",\"kind\":\"accounts\",\"account_blocks\":"
                << account_blocks(cell) << "}\n";
      continue;
    }
    Pass budgeted{}, unlimited{}, schema{};
    if (kind == "in") {
      budgeted = run(in_descr, cell, kBudget, false);
      unlimited = run(in_descr, cell, kUnlimited, false);
      schema = run(block::gen::t_InMsgDescr, cell, kUnlimited, true);
    } else if (kind == "out") {
      budgeted = run(out_descr, cell, kBudget, false);
      unlimited = run(out_descr, cell, kUnlimited, false);
      schema = run(block::gen::t_OutMsgDescr, cell, kUnlimited, true);
    } else {
      std::cerr << "bad kind " << kind << "\n";
      return 2;
    }
    std::cout << "{\"fixture\":\"" << name << "\",\"kind\":\"" << kind
              << "\",\"accepted\":" << (budgeted.ok ? "true" : "false")
              << ",\"budgeted_visits\":" << budgeted.visits
              << ",\"unlimited_accepted\":" << (unlimited.ok ? "true" : "false")
              << ",\"visits\":" << unlimited.visits
              << ",\"schema_accepted\":" << (schema.ok ? "true" : "false")
              << ",\"schema_visits\":" << schema.visits << "}\n";
  }
  return 0;
}
