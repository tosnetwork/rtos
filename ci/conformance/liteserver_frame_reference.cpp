// Copyright 2026 RTOS contributors. SPDX-License-Identifier: LGPL-2.0-or-later
// Native oracle for lite-server query frames. It reads each frame with the
// calls ValidatorManagerImpl::run_ext_query (validator/manager.cpp) and
// LiteQuery::start_up (validator/impl/liteserver.cpp) make, in their order,
// and prints the answer those paths give: a parse failure is answered as
// run_ext_query's promise wrapper answers it, and a schema function that is
// not a query as LiteQuery::perform's default branch refuses it. Wait
// admission needs a running manager and is outside this probe; the prefix it
// read is printed.
#include "auto/tl/lite_api.h"
#include "auto/tl/lite_api.hpp"
#include "common/errorcode.h"
#include "td/utils/buffer.h"
#include "td/utils/misc.h"
#include "tl-utils/lite-utils.hpp"
#include <iostream>
#include <string>

namespace {

std::string hex(td::Slice bytes) {
  static const char digits[] = "0123456789abcdef";
  std::string out;
  for (unsigned char c : bytes) {
    out += digits[c >> 4];
    out += digits[c & 15];
  }
  return out;
}

std::string answer(const td::Status &status) {
  return "answer\t" +
         hex(tos::create_serialize_tl_object<tos::lite_api::liteServer_error>(status.code(), status.message().c_str())
                 .as_slice());
}

std::string run(td::BufferSlice data) {
  using namespace tos;
  auto F = fetch_tl_object<lite_api::liteServer_query>(data.clone(), true);
  if (F.is_ok()) {
    data = std::move(F.move_as_ok()->data_);
  } else {
    auto G = fetch_tl_prefix<lite_api::liteServer_queryPrefix>(data, true);
    if (G.is_error()) {
      return "-\t" + answer(G.move_as_error());
    }
  }
  std::string wait = "-";
  auto E = fetch_tl_prefix<lite_api::liteServer_waitMasterchainSeqno>(data, true);
  if (E.is_ok()) {
    auto e = E.move_as_ok();
    wait = std::to_string(static_cast<td::uint32>(e->seqno_)) + "," + std::to_string(e->timeout_ms_);
  }
  auto Q = fetch_tl_object<lite_api::Function>(data.clone(), true);
  if (Q.is_error()) {
    return wait + "\t" + answer(Q.move_as_error());
  }
  switch (Q.ok()->get_id()) {
    case lite_api::liteServer_query::ID:
    case lite_api::liteServer_queryPrefix::ID:
    case lite_api::liteServer_waitMasterchainSeqno::ID:
      return wait + "\t" + answer(td::Status::Error(ErrorCode::protoviolation, "unknown query"));
    default:
      return wait + "\tquery\t" + std::to_string(Q.ok()->get_id());
  }
}

}  // namespace

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    auto tab = line.find('\t');
    if (tab == std::string::npos) {
      std::cerr << "malformed case line\n";
      return 2;
    }
    auto name = line.substr(0, tab);
    auto bytes = td::hex_decode(line.substr(tab + 1));
    if (bytes.is_error()) {
      std::cerr << "bad hex in " << name << "\n";
      return 2;
    }
    std::cout << name << "\t" << run(td::BufferSlice(bytes.ok())) << "\n";
  }
  return 0;
}
