// Copyright 2026 RTOS contributors. SPDX-License-Identifier: LGPL-2.0-or-later
// Probes the native RLDP2 answer ceiling end to end. A requester asks with a
// declared max_answer_size and a native answerer replies with a payload of a
// given size. Native refuses an answer whose payload exceeds the limit before
// sending it (rldp.cpp), and a receiver drops a transfer whose framed size,
// the serialized rldp.answer, exceeds it (RldpConnection.cpp). Each case
// reports whether the requester got the payload back.
#define main original_lifetime_fixture_main
#include "test/test-rldp2-refusal-lifetime.cpp"
#undef main
#include <iostream>

int main() {
  SET_VERBOSITY_LEVEL(verbosity_ERROR);
  Harness h;
  auto held = std::make_shared<Held>();
  h.subscribe(h.answerer_, "ceiling", std::make_unique<AnnotatingSubscriber>(held));
  td::uint64 payload = 0, limit = 0;
  double timeout = 0;
  while (std::cin >> payload >> limit >> timeout) {
    begin_case(h, h.answerer_);
    h.requester_receives(true);
    auto framed = tos::create_serialize_tl_object<tos::tos_api::rldp_answer>(
                      td::Bits256::zero(), td::BufferSlice(static_cast<size_t>(payload)))
                      .size();
    auto result = std::make_shared<std::optional<td::Result<td::BufferSlice>>>();
    auto before = held->count();
    h.query(h.answerer_, td::BufferSlice("ceiling-query"), timeout, limit, result);
    h.wait_for([&] { return held->count() == before + 1; }, "the query did not reach the answerer");
    std::string body(static_cast<size_t>(payload), '\0');
    for (size_t i = 0; i < body.size(); i++) {
      body[i] = static_cast<char>(i % 251);
    }
    auto expected = body;
    h.run([&] { held->release(td::BufferSlice(body), td::Timestamp{}); });
    h.run_for(timeout + 2.0, [&] { return result->has_value(); });
    require(result->has_value(), "the query neither completed nor expired");
    bool delivered = (*result)->is_ok() && (*result)->ok().as_slice() == expected;
    std::cout << "{\"payload\":" << payload << ",\"limit\":" << limit << ",\"framed\":" << framed
              << ",\"delivered\":" << (delivered ? "true" : "false") << "}\n";
    std::cout.flush();
  }
  return 0;
}
