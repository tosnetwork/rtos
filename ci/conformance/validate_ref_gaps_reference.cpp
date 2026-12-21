// Native oracle for the structural checks ValidateQuery runs on single
// values (validator/impl/validate-query.cpp).
//
// Each argument is `<kind>:<path>`, a bag of cells with one root. Kinds that
// take a slice run the check on the root cell's contents without charging
// the root load, as the validator does for a value it already holds as a
// slice; the others take the root as a reference, which is charged.
//
//   collated   a collated-data root, classified and checked as
//              ValidateQuery::extract_collated_data_from does (TopBlockDescrSet
//              and AccountStorageDictProof / ConsensusExtraData with
//              validate_ref(10000), Merkle proofs, unknown types ignored)
//   param7     configuration parameter 7: tlb::t_ExtraCurrencyCollection
//              .validate_ref(cell), which only disables minting on failure
//   currency   slice: CurrencyCollection::validate_unpack(csr), 1024 visits
//   prevleaf   slice: a new previous-blocks leaf, gen KeyMaxLt and
//              KeyExtBlkRef validate_skip_upto(16) and empty_ext
//   account    slice: tlb::t_ShardAccount.validate_csr(10000)
//   accblock   slice: gen and tlb t_AccountBlock.validate_upto(1000000)
//   enqueued   slice: gen and tlb t_EnqueuedMsg.validate_csr(1024)
//   envelope   reference: gen::t_MsgEnvelope.validate_ref(1024)
//
// One JSON object per argument: the verdict, the visits within the budget
// and, where a budget applies, the verdict and visits with an unlimited one.
#include "block/block-auto.h"
#include "block/block-parse.h"
#include "block/block.h"
#include "td/utils/filesystem.h"
#include "vm/boc.h"
#include "vm/cells/CellSlice.h"
#include "vm/cells/MerkleProof.h"
#include <iostream>
#include <string>

namespace {

constexpr int kUnlimited = 1 << 30;

struct Pass {
  bool ok;
  int visits;
};

template <class F>
Pass budgeted(int budget, F &&check) {
  int ops = budget;
  bool ok = check(&ops);
  return {ok, budget - ops};
}

const char *flag(bool value) {
  return value ? "true" : "false";
}

void print(const std::string &name, const std::string &kind, const std::string &extra, Pass pass,
           const Pass *unlimited) {
  std::cout << "{\"fixture\":\"" << name << "\",\"kind\":\"" << kind << "\"" << extra
            << ",\"accepted\":" << flag(pass.ok) << ",\"budgeted_visits\":" << pass.visits;
  if (unlimited) {
    std::cout << ",\"unlimited_accepted\":" << flag(unlimited->ok) << ",\"visits\":" << unlimited->visits;
  }
  std::cout << "}\n";
}

// ValidateQuery::extract_collated_data_from without the duplicate checks,
// which need more than one root.
void collated(const std::string &name, const td::Ref<vm::Cell> &root) {
  bool is_special = false;
  auto cs = vm::load_cell_slice_special(root, is_special);
  std::string type;
  Pass pass{true, 0};
  Pass free{true, 0};
  bool limited = false;
  if (!cs.is_valid()) {
    type = "unloadable";
    pass.ok = false;
  } else if (is_special) {
    type = "merkle_proof";
    pass.ok = cs.special_type() == vm::Cell::SpecialType::MerkleProof && vm::MerkleProof::virtualize(root).is_ok();
  } else if (block::gen::t_TopBlockDescrSet.has_valid_tag(cs)) {
    type = "top_block_descr_set";
    limited = true;
    pass = budgeted(10000, [&](int *ops) { return block::gen::t_TopBlockDescrSet.validate_ref(ops, root); });
    free = budgeted(kUnlimited, [&](int *ops) { return block::gen::t_TopBlockDescrSet.validate_ref(ops, root); });
  } else if (block::gen::t_AccountStorageDictProof.has_valid_tag(cs)) {
    type = "account_storage_dict_proof";
    limited = true;
    pass = budgeted(10000, [&](int *ops) { return block::gen::t_AccountStorageDictProof.validate_ref(ops, root); });
    free = budgeted(kUnlimited,
                    [&](int *ops) { return block::gen::t_AccountStorageDictProof.validate_ref(ops, root); });
    if (pass.ok) {
      pass.ok = vm::MerkleProof::virtualize(cs.prefetch_ref()).is_ok();
    }
  } else if (block::gen::t_ConsensusExtraData.has_valid_tag(cs)) {
    type = "consensus_extra_data";
    limited = true;
    pass = budgeted(10000, [&](int *ops) { return block::gen::t_ConsensusExtraData.validate_ref(ops, root); });
    free = budgeted(kUnlimited, [&](int *ops) { return block::gen::t_ConsensusExtraData.validate_ref(ops, root); });
  } else {
    type = "unknown";
  }
  print(name, "collated", ",\"type\":\"" + type + "\"", pass, limited ? &free : nullptr);
}

} // namespace

int main(int argc, char **argv) {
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
    auto decoded = vm::std_boc_deserialize(data.move_as_ok());
    if (decoded.is_error()) {
      std::cerr << "cannot decode " << path << "\n";
      return 2;
    }
    auto root = decoded.move_as_ok();
    auto slash = path.find_last_of('/');
    std::string name = slash == std::string::npos ? path : path.substr(slash + 1);
    if (kind == "collated") {
      collated(name, root);
      continue;
    }
    if (kind == "param7") {
      // The validator uses the default budget of 1024 cells.
      Pass pass = budgeted(tlb::TLB::default_validate_max_cells,
                           [&](int *ops) { return block::tlb::t_ExtraCurrencyCollection.validate_ref(ops, root); });
      print(name, kind, "", pass, nullptr);
      continue;
    }
    auto csr = vm::load_cell_slice_ref(root);
    if (kind == "currency") {
      Pass pass = budgeted(1024, [&](int *ops) { return block::tlb::t_CurrencyCollection.validate(ops, *csr); });
      Pass free =
          budgeted(kUnlimited, [&](int *ops) { return block::tlb::t_CurrencyCollection.validate(ops, *csr); });
      block::CurrencyCollection value;
      bool unpacked = value.validate_unpack(csr);
      print(name, kind, std::string(",\"validate_unpack\":") + flag(unpacked), pass, &free);
    } else if (kind == "prevleaf") {
      vm::CellSlice cs{*csr};
      Pass pass = budgeted(16, [&](int *ops) {
        return block::gen::t_KeyMaxLt.validate_skip(ops, cs) && block::gen::t_KeyExtBlkRef.validate_skip(ops, cs) &&
               cs.empty_ext();
      });
      print(name, kind, "", pass, nullptr);
    } else if (kind == "account") {
      Pass pass = budgeted(10000, [&](int *ops) { return block::tlb::t_ShardAccount.validate_csr(ops, csr); });
      Pass free = budgeted(kUnlimited, [&](int *ops) {
        return block::tlb::t_ShardAccount.validate_csr(ops, vm::load_cell_slice_ref(root));
      });
      print(name, kind, "", pass, &free);
    } else if (kind == "accblock") {
      Pass gen = budgeted(1000000, [&](int *ops) { return block::gen::t_AccountBlock.validate(ops, *csr); });
      Pass gen_free = budgeted(kUnlimited, [&](int *ops) { return block::gen::t_AccountBlock.validate(ops, *csr); });
      Pass hand = budgeted(1000000, [&](int *ops) { return block::tlb::t_AccountBlock.validate(ops, *csr); });
      Pass hand_free =
          budgeted(kUnlimited, [&](int *ops) { return block::tlb::t_AccountBlock.validate(ops, *csr); });
      std::string extra = std::string(",\"generated_accepted\":") + flag(gen.ok) +
                          ",\"generated_visits\":" + std::to_string(gen.visits) +
                          ",\"generated_unlimited_accepted\":" + flag(gen_free.ok) +
                          ",\"generated_unlimited_visits\":" + std::to_string(gen_free.visits) +
                          ",\"handwritten_accepted\":" + flag(hand.ok) +
                          ",\"handwritten_visits\":" + std::to_string(hand.visits) +
                          ",\"handwritten_unlimited_accepted\":" + flag(hand_free.ok) +
                          ",\"handwritten_unlimited_visits\":" + std::to_string(hand_free.visits);
      print(name, kind, extra, {gen.ok && hand.ok, gen.visits}, nullptr);
    } else if (kind == "enqueued") {
      Pass gen = budgeted(1024, [&](int *ops) { return block::gen::t_EnqueuedMsg.validate_csr(ops, csr); });
      Pass hand = budgeted(1024, [&](int *ops) {
        return block::tlb::t_EnqueuedMsg.validate_csr(ops, vm::load_cell_slice_ref(root));
      });
      std::string extra = std::string(",\"generated_accepted\":") + flag(gen.ok) +
                          ",\"generated_visits\":" + std::to_string(gen.visits) +
                          ",\"handwritten_accepted\":" + flag(hand.ok) +
                          ",\"handwritten_visits\":" + std::to_string(hand.visits);
      print(name, kind, extra, {gen.ok && hand.ok, gen.visits}, nullptr);
    } else if (kind == "envelope") {
      Pass pass = budgeted(1024, [&](int *ops) { return block::gen::t_MsgEnvelope.validate_ref(ops, root); });
      Pass free = budgeted(kUnlimited, [&](int *ops) { return block::gen::t_MsgEnvelope.validate_ref(ops, root); });
      print(name, kind, "", pass, &free);
    } else {
      std::cerr << "bad kind " << kind << "\n";
      return 2;
    }
  }
  return 0;
}
