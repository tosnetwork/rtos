// Native oracle for the message descriptor visit budget.
//
// Each argument is `in:<path>`, `out:<path>` or `block:<path>`: a bag of
// cells whose root is an encoded InMsgDescr, OutMsgDescr or Block.
//
// For a block the probe runs the validator's automated validity checks,
// block::gen::t_Block.validate_ref(10000000, block_root_) as
// validator/impl/validate-query.cpp runs them, and again with an unlimited
// budget to report the exact visits that pass charges.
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
      std::cout << "{\"fixture\":\"" << name << "\",\"kind\":\"block\",\"accepted\":"
                << (budgeted.ok ? "true" : "false") << ",\"budgeted_visits\":" << budgeted.visits
                << ",\"unlimited_accepted\":" << (unlimited.ok ? "true" : "false")
                << ",\"visits\":" << unlimited.visits << "}\n";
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
