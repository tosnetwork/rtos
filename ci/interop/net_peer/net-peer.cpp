// Native reference peer for the two-process network interoperability matrix.
//
// The peer runs the production ADNL, DHT, QUIC sender and overlay manager of the
// pinned reference node on one UDP port and records what it observes as JSON
// lines. It never decides pass or fail: net_peer_matrix.py compares the events
// of both implementations.
//
// Roles:
//   member    joins the shard public overlay, a fixed-member private overlay and
//             an overlay the other side does not have; it probes the target
//             member over all three.
//   intruder  joins the public overlay and a private overlay with the same ID as
//             the members, listing itself; the members do not list it.
//   rldp      serves and issues RLDP2 transfers (see --rldp-*).
//
// Built by build_net_peer.py against the pinned reference build tree.

#include <atomic>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <tuple>
#include <vector>

#include "adnl/adnl-network-manager.h"
#include "adnl/adnl-peer-table.h"
#include "adnl/adnl.h"
#include "auto/tl/tos_api.h"
#include "auto/tl/tos_api.hpp"
#include "dht/dht-node.hpp"
#include "dht/dht.h"
#include "keyring/keyring.h"
#include "keys/encryptor.h"
#include "keys/keys.hpp"
#include "overlay/overlays.h"
#include "quic/quic-sender.h"
#include "rldp2/rldp.h"
#include "td/utils/OptionParser.h"
#include "td/utils/Time.h"
#include "td/utils/base64.h"
#include "td/utils/crypto.h"
#include "td/utils/filesystem.h"
#include "td/utils/port/path.h"
#include "tl-utils/tl-utils.hpp"

namespace {

using tos::adnl::AdnlNodeIdShort;

std::mutex g_events_mutex;
std::FILE *g_events = nullptr;
double g_started = 0;
std::string g_role;

std::string json_escape(td::Slice s) {
  std::string out;
  for (unsigned char c : s) {
    if (c == '"' || c == '\\') {
      out.push_back('\\');
      out.push_back(static_cast<char>(c));
    } else if (c < 0x20) {
      char buf[8];
      std::snprintf(buf, sizeof(buf), "\\u%04x", c);
      out += buf;
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

// One event line; `fields` are already-encoded JSON members without braces.
void emit(td::Slice event, const std::string &fields) {
  std::lock_guard<std::mutex> guard(g_events_mutex);
  if (!g_events) {
    return;
  }
  std::fprintf(g_events, "{\"impl\":\"cpp\",\"role\":\"%s\",\"t\":%.3f,\"event\":\"%s\"%s%s}\n",
               json_escape(g_role).c_str(), td::Time::now() - g_started, json_escape(event).c_str(),
               fields.empty() ? "" : ",", fields.c_str());
  std::fflush(g_events);
}

std::string kv(td::Slice key, td::Slice value) {
  return "\"" + json_escape(key) + "\":\"" + json_escape(value) + "\"";
}

std::string kv_num(td::Slice key, td::int64 value) {
  return "\"" + json_escape(key) + "\":" + std::to_string(value);
}

tos::PrivateKey derive_key(const std::string &tag) {
  auto seed = td::sha256(tag);
  return tos::PrivateKey{tos::privkeys::Ed25519{td::Slice(seed)}};
}

std::string hex(td::Bits256 bits) {
  return bits.to_hex();
}

td::Result<td::Bits256> parse_hex256(td::Slice s) {
  td::Bits256 out;
  if (s.size() != 64 || out.from_hex(s) != 256) {
    return td::Status::Error(PSTRING() << "bad 256-bit hex value: " << s);
  }
  return out;
}

std::string addr_string(const tos::adnl::AdnlAddressList &list) {
  for (const auto &addr : list.adnl_addrs()) {
    auto ip = addr->to_ip_address();
    if (ip.is_ok()) {
      return PSTRING() << ip.ok().get_ip_str() << ":" << ip.ok().get_port();
    }
  }
  return "";
}

struct Options {
  std::string db;
  td::IPAddress addr;
  std::string keys_tag;
  std::string print_node;
  std::vector<std::string> bootstrap;
  std::string role = "member";
  td::Bits256 zero_state = td::Bits256::zero();
  std::vector<td::Bits256> members;
  td::Bits256 target = td::Bits256::zero();
  bool have_target = false;
  double duration = 60;
  std::string events;
  std::string private_name = "net-peer-private";
  std::string wrong_name;
  // RLDP2: sizes this peer asks the target to answer with, and the answer
  // limit it declares for each.
  std::vector<std::tuple<td::uint64, td::uint64, td::uint32>> rldp_queries;
  double rldp_timeout = 10;
  td::uint64 rldp_mtu = 0;
};

// Completes one RLDP2 answer after a delay, from actor context.
class DelayedAnswer : public td::actor::Actor {
 public:
  DelayedAnswer(td::BufferSlice answer, td::uint32 delay_ms, td::Promise<td::BufferSlice> promise)
      : answer_(std::move(answer)), delay_ms_(delay_ms), promise_(std::move(promise)) {
  }
  void start_up() override {
    alarm_timestamp() = td::Timestamp::in(delay_ms_ / 1000.0);
  }
  void alarm() override {
    promise_.set_value(std::move(answer_));
    stop();
  }

 private:
  td::BufferSlice answer_;
  td::uint32 delay_ms_;
  td::Promise<td::BufferSlice> promise_;
};

// Answers RLDP2 queries "NPRLDP" + 8-byte little-endian size + 4-byte
// little-endian delay in milliseconds with that many deterministic bytes after
// that delay, so the querier can verify the complete payload and timing.
class RldpServer : public tos::adnl::Adnl::Callback {
 public:
  void receive_message(AdnlNodeIdShort src, AdnlNodeIdShort dst, td::BufferSlice data) override {
  }
  void receive_query(AdnlNodeIdShort src, AdnlNodeIdShort dst, td::BufferSlice data,
                     td::Promise<td::BufferSlice> promise) override {
    td::Slice q = data.as_slice();
    td::Slice prefix("NPRLDP");
    if (q.size() != prefix.size() + 12 || q.substr(0, prefix.size()) != prefix) {
      emit("rldp_served", kv("from", hex(src.bits256_value())) + "," + kv("status", "bad_query"));
      return promise.set_error(td::Status::Error("bad rldp probe"));
    }
    td::uint64 size = 0;
    td::uint32 delay_ms = 0;
    std::memcpy(&size, q.data() + prefix.size(), 8);
    std::memcpy(&delay_ms, q.data() + prefix.size() + 8, 4);
    if (size > (td::uint64(16) << 20) || delay_ms > 120000) {
      emit("rldp_served", kv("from", hex(src.bits256_value())) + "," + kv("status", "too_large"));
      return promise.set_error(td::Status::Error("rldp probe out of range"));
    }
    td::BufferSlice answer(static_cast<size_t>(size));
    for (size_t i = 0; i < answer.size(); i++) {
      answer.as_slice()[i] = static_cast<char>((i * 131 + 7) & 0xff);
    }
    emit("rldp_served", kv("from", hex(src.bits256_value())) + "," + kv("status", "answered") + "," +
                            kv_num("bytes", static_cast<td::int64>(size)) + "," + kv_num("delay_ms", delay_ms));
    if (delay_ms == 0) {
      return promise.set_value(std::move(answer));
    }
    td::actor::create_actor<DelayedAnswer>("rldp-delay", std::move(answer), delay_ms, std::move(promise)).release();
  }
};

class OverlayCallback : public tos::overlay::Overlays::Callback {
 public:
  explicit OverlayCallback(std::string name) : name_(std::move(name)) {
  }
  void receive_query(AdnlNodeIdShort src, tos::overlay::OverlayIdShort overlay_id, td::BufferSlice data,
                     td::Promise<td::BufferSlice> promise) override {
    // Public overlays admit a pending peer only after it answers the capability
    // probe; answer it as the shard full node does.
    if (tos::fetch_tl_object<tos::tos_api::tosNode_getCapabilities>(data.clone(), true).is_ok()) {
      emit("overlay_capability_probe", kv("overlay", name_) + "," + kv("from", hex(src.bits256_value())));
      return promise.set_value(tos::create_serialize_tl_object<tos::tos_api::tosNode_capabilities>(3, 2, 0));
    }
    emit("overlay_custom_query", kv("overlay", name_) + "," + kv("from", hex(src.bits256_value())));
    promise.set_error(td::Status::Error("net-peer answers no custom queries"));
  }

 private:
  std::string name_;
};

struct Probe {
  std::string name;
  std::string expect;  // "answer" or "refusal"
  tos::overlay::OverlayIdShort overlay;
  bool needs_control = false;
  bool in_flight = false;
  td::uint32 attempts = 0;
  td::uint32 answers = 0;
  td::Timestamp next_at;
};

class Runner : public td::actor::Actor {
 public:
  Runner(Options opts, td::actor::ActorId<tos::overlay::Overlays> overlays, td::actor::ActorId<tos::dht::Dht> dht,
         td::actor::ActorId<tos::rldp2::Rldp> rldp, AdnlNodeIdShort local, std::vector<Probe> probes,
         tos::overlay::OverlayIdShort public_overlay)
      : opts_(std::move(opts))
      , overlays_(overlays)
      , dht_(dht)
      , rldp_(rldp)
      , local_(local)
      , probes_(std::move(probes))
      , public_overlay_(public_overlay) {
  }

  void start_up() override {
    end_at_ = td::Timestamp::in(opts_.duration);
    alarm_timestamp() = td::Timestamp::now();
  }

  void alarm() override {
    if (end_at_.is_in_past()) {
      finish();
      return;
    }
    if (opts_.have_target) {
      lookup_address();
      list_public_peers();
      run_probes();
      run_rldp();
    }
    alarm_timestamp() = td::Timestamp::in(1.0);
    alarm_timestamp().relax(end_at_);
  }

  void on_address(td::Result<tos::dht::DhtValue> R) {
    address_in_flight_ = false;
    if (R.is_error()) {
      return;
    }
    auto value = R.move_as_ok();
    auto F = tos::fetch_tl_object<tos::tos_api::adnl_addressList>(value.value().clone(), true);
    if (F.is_error()) {
      emit("dht_address_bad", kv("error", F.error().to_string()));
      return;
    }
    auto L = tos::adnl::AdnlAddressList::create(F.ok());
    if (L.is_error()) {
      emit("dht_address_bad", kv("error", L.error().to_string()));
      return;
    }
    address_found_ = true;
    emit("dht_address_found", kv("target", hex(opts_.target)) + "," + kv("address", addr_string(L.ok())));
  }

  void on_public_peers(td::Result<std::vector<AdnlNodeIdShort>> R) {
    peers_in_flight_ = false;
    if (R.is_error()) {
      return;
    }
    for (auto &p : R.ok()) {
      if (p.bits256_value() == opts_.target) {
        if (!public_peer_found_) {
          public_peer_found_ = true;
          emit("public_overlay_peer_found", kv("target", hex(opts_.target)));
        }
      }
    }
  }

  void on_probe(size_t index, td::Result<td::BufferSlice> R) {
    auto &probe = probes_[index];
    probe.in_flight = false;
    std::string outcome;
    std::string detail;
    if (R.is_ok()) {
      auto P = tos::fetch_tl_object<tos::tos_api::overlay_pong>(R.move_as_ok(), true);
      if (P.is_ok()) {
        outcome = "answer";
        probe.answers++;
        if (probe.name == "public_ping") {
          control_answered_ = true;
        }
      } else {
        outcome = "bad_answer";
        detail = P.error().to_string();
      }
    } else {
      auto status = R.move_as_error();
      outcome = status.code() == tos::ErrorCode::timeout ? "timeout" : "error";
      detail = status.to_string();
    }
    emit("probe", kv("probe", probe.name) + "," + kv("expect", probe.expect) + "," + kv("outcome", outcome) + "," +
                      kv_num("attempt", probe.attempts) + "," + kv("detail", detail));
  }

  void on_rldp(size_t index, td::uint64 size, td::uint64 limit, td::uint32 delay_ms, double started,
               td::Result<td::BufferSlice> R) {
    rldp_in_flight_ = false;
    std::string outcome;
    std::string detail;
    td::int64 bytes = -1;
    if (R.is_ok()) {
      auto answer = R.move_as_ok();
      bytes = static_cast<td::int64>(answer.size());
      bool intact = answer.size() == size;
      for (size_t i = 0; intact && i < answer.size(); i++) {
        intact = answer.as_slice()[i] == static_cast<char>((i * 131 + 7) & 0xff);
      }
      outcome = intact ? "answer" : "corrupt";
    } else {
      auto status = R.move_as_error();
      outcome = status.code() == tos::ErrorCode::timeout ? "timeout" : "error";
      detail = status.to_string();
    }
    emit("rldp_query", kv_num("case", static_cast<td::int64>(index)) + "," +
                           kv_num("size", static_cast<td::int64>(size)) + "," +
                           kv_num("limit", static_cast<td::int64>(limit)) + "," + kv_num("delay_ms", delay_ms) + "," +
                           kv_num("timeout_ms", static_cast<td::int64>(opts_.rldp_timeout * 1000)) + "," +
                           kv("outcome", outcome) + "," + kv_num("bytes", bytes) + "," +
                           kv_num("elapsed_ms", static_cast<td::int64>((td::Time::now() - started) * 1000)) + "," +
                           kv("detail", detail));
    rldp_next_++;
  }

 private:
  Options opts_;
  td::actor::ActorId<tos::overlay::Overlays> overlays_;
  td::actor::ActorId<tos::dht::Dht> dht_;
  td::actor::ActorId<tos::rldp2::Rldp> rldp_;
  AdnlNodeIdShort local_;
  std::vector<Probe> probes_;
  tos::overlay::OverlayIdShort public_overlay_;
  td::Timestamp end_at_;
  bool address_found_ = false;
  bool address_in_flight_ = false;
  bool public_peer_found_ = false;
  bool peers_in_flight_ = false;
  bool control_answered_ = false;
  bool rldp_in_flight_ = false;
  size_t rldp_next_ = 0;

  void lookup_address() {
    if (address_found_ || address_in_flight_ || dht_.empty()) {
      return;
    }
    address_in_flight_ = true;
    auto self = actor_id(this);
    td::actor::send_closure(
        dht_, &tos::dht::Dht::get_value, tos::dht::DhtKey{tos::PublicKeyHash{opts_.target}, "address", 0},
        [self](td::Result<tos::dht::DhtValue> R) { td::actor::send_closure(self, &Runner::on_address, std::move(R)); });
  }

  void list_public_peers() {
    if (public_peer_found_ || peers_in_flight_ || overlays_.empty()) {
      return;
    }
    peers_in_flight_ = true;
    auto self = actor_id(this);
    td::actor::send_closure(overlays_, &tos::overlay::Overlays::get_overlay_random_peers, local_, public_overlay_, 32,
                            [self](td::Result<std::vector<AdnlNodeIdShort>> R) {
                              td::actor::send_closure(self, &Runner::on_public_peers, std::move(R));
                            });
  }

  void run_probes() {
    for (size_t i = 0; i < probes_.size(); i++) {
      auto &probe = probes_[i];
      if (probe.in_flight || (probe.next_at && !probe.next_at.is_in_past())) {
        continue;
      }
      if (probe.needs_control && !control_answered_) {
        continue;
      }
      if (probe.expect == "answer" && probe.answers >= 3) {
        continue;
      }
      probe.in_flight = true;
      probe.attempts++;
      probe.next_at = td::Timestamp::in(2.0);
      auto self = actor_id(this);
      td::actor::send_closure(
          overlays_, &tos::overlay::Overlays::send_query, AdnlNodeIdShort{opts_.target}, local_, probe.overlay,
          probe.name,
          [self, i](td::Result<td::BufferSlice> R) {
            td::actor::send_closure(self, &Runner::on_probe, i, std::move(R));
          },
          td::Timestamp::in(3.0), tos::serialize_tl_object(tos::create_tl_object<tos::tos_api::overlay_ping>(), true),
          1024);
    }
  }

  void run_rldp() {
    if (rldp_.empty() || rldp_in_flight_ || rldp_next_ >= opts_.rldp_queries.size()) {
      return;
    }
    if (!address_found_) {
      return;
    }
    rldp_in_flight_ = true;
    auto index = rldp_next_;
    auto [size, limit, delay_ms] = opts_.rldp_queries[index];
    td::BufferSlice query(6 + 12);
    std::memcpy(query.as_slice().data(), "NPRLDP", 6);
    std::memcpy(query.as_slice().data() + 6, &size, 8);
    std::memcpy(query.as_slice().data() + 14, &delay_ms, 4);
    auto self = actor_id(this);
    double started = td::Time::now();
    td::actor::send_closure(
        rldp_, &tos::adnl::AdnlSenderInterface::send_query_ex, local_, AdnlNodeIdShort{opts_.target},
        std::string("net-peer-rldp"),
        [self, index, size = size, limit = limit, delay_ms = delay_ms, started](td::Result<td::BufferSlice> R) {
          td::actor::send_closure(self, &Runner::on_rldp, index, size, limit, delay_ms, started, std::move(R));
        },
        td::Timestamp::in(opts_.rldp_timeout), std::move(query), limit);
  }

  void finish() {
    std::string summary;
    for (auto &probe : probes_) {
      if (!summary.empty()) {
        summary += ",";
      }
      summary += "\"" + json_escape(probe.name) + "\":{\"attempts\":" + std::to_string(probe.attempts) +
                 ",\"answers\":" + std::to_string(probe.answers) + "}";
    }
    emit("finished", std::string("\"address_found\":") + (address_found_ ? "true" : "false") +
                         ",\"public_peer_found\":" + (public_peer_found_ ? "true" : "false") +
                         ",\"rldp_completed\":" + std::to_string(rldp_next_) + ",\"probes\":{" + summary + "}");
    std::_Exit(0);
  }
};

tos::adnl::AdnlAddressList self_addr_list(const td::IPAddress &addr, td::int32 version) {
  tos::adnl::AdnlAddressList list;
  list.add_udp_adnl_address(addr).ensure();
  list.set_version(version);
  list.set_reinit_date(tos::adnl::Adnl::adnl_start_time());
  return list;
}

td::Status print_node(const Options &opts) {
  auto dht_key = derive_key(opts.keys_tag + "/dht");
  auto member_key = derive_key(opts.keys_tag + "/member");
  auto pub = dht_key.compute_public_key();
  auto list = self_addr_list(opts.addr, static_cast<td::int32>(td::Clocks::system()));
  td::BufferSlice to_sign = tos::serialize_tl_object(
      tos::dht::DhtNode{tos::adnl::AdnlNodeIdFull{pub}, list, -1, -1, td::BufferSlice{}}.tl(), true);
  TRY_RESULT(decryptor, dht_key.create_decryptor());
  TRY_RESULT(signature, decryptor->sign(to_sign.as_slice()));
  auto node = tos::dht::DhtNode{tos::adnl::AdnlNodeIdFull{pub}, list, -1, -1, std::move(signature)};
  auto encoded = td::base64_encode(tos::serialize_tl_object(node.tl(), true).as_slice());
  std::string out = "{\"impl\":\"cpp\",\"dht_node\":\"" + encoded + "\",\"dht_id\":\"" +
                    hex(pub.compute_short_id().bits256_value()) + "\",\"member_id\":\"" +
                    hex(member_key.compute_public_key().compute_short_id().bits256_value()) + "\"}\n";
  return td::write_file(opts.print_node, out);
}

tos::overlay::OverlayIdFull named_overlay(const std::string &name) {
  return tos::overlay::OverlayIdFull{td::BufferSlice(td::Slice(name))};
}

td::BufferSlice public_overlay_name(const td::Bits256 &zero_state) {
  auto hash = tos::create_hash_tl_object<tos::tos_api::tosNode_shardPublicOverlayId>(
      -1, static_cast<td::int64>(0x8000000000000000ULL), zero_state);
  td::BufferSlice name{32};
  name.as_slice().copy_from(hash.as_slice());
  return name;
}

void run(Options opts) {
  td::mkdir(opts.db).ensure();
  td::actor::Scheduler scheduler({4});

  td::actor::ActorOwn<tos::keyring::Keyring> keyring;
  td::actor::ActorOwn<tos::adnl::AdnlNetworkManager> network_manager;
  td::actor::ActorOwn<tos::adnl::Adnl> adnl;
  td::actor::ActorOwn<tos::dht::Dht> dht;
  td::actor::ActorOwn<tos::quic::QuicSender> quic;
  td::actor::ActorOwn<tos::overlay::Overlays> overlays;
  td::actor::ActorOwn<tos::rldp2::Rldp> rldp;
  td::actor::ActorOwn<Runner> runner;

  scheduler.run_in_context([&] {
    keyring = tos::keyring::Keyring::create(opts.db + "/keyring");
    network_manager = tos::adnl::AdnlNetworkManager::create(static_cast<td::uint16>(opts.addr.get_port()));
    adnl = tos::adnl::Adnl::create(opts.db, keyring.get());
    td::actor::send_closure(adnl, &tos::adnl::Adnl::register_network_manager, network_manager.get());
    tos::adnl::AdnlCategoryMask cat_mask;
    cat_mask[0] = true;
    td::actor::send_closure(network_manager, &tos::adnl::AdnlNetworkManager::add_self_addr, opts.addr,
                            std::move(cat_mask), 0);
    auto list = self_addr_list(opts.addr, static_cast<td::int32>(td::Clocks::system()));

    auto dht_key = derive_key(opts.keys_tag + "/dht");
    auto member_key = derive_key(opts.keys_tag + "/member");
    auto dht_pub = dht_key.compute_public_key();
    auto member_pub = member_key.compute_public_key();
    AdnlNodeIdShort dht_id{dht_pub.compute_short_id()};
    AdnlNodeIdShort member_id{member_pub.compute_short_id()};
    td::actor::send_closure(keyring, &tos::keyring::Keyring::add_key, dht_key, true, [](td::Result<td::Unit>) {});
    td::actor::send_closure(keyring, &tos::keyring::Keyring::add_key, member_key, true, [](td::Result<td::Unit>) {});
    td::actor::send_closure(adnl, &tos::adnl::Adnl::add_id, tos::adnl::AdnlNodeIdFull{dht_pub}, list, td::uint8(0));
    td::actor::send_closure(adnl, &tos::adnl::Adnl::add_id, tos::adnl::AdnlNodeIdFull{member_pub}, list, td::uint8(0));

    std::vector<tos::tl_object_ptr<tos::tos_api::dht_node>> nodes;
    for (auto &b64 : opts.bootstrap) {
      auto raw = td::base64_decode(b64);
      if (raw.is_error()) {
        LOG(FATAL) << "bad bootstrap node: " << raw.error();
      }
      auto node = tos::fetch_tl_object<tos::tos_api::dht_node>(td::BufferSlice(raw.ok()), true);
      if (node.is_error()) {
        LOG(FATAL) << "bad bootstrap node: " << node.error();
      }
      nodes.push_back(node.move_as_ok());
    }
    auto config = tos::dht::Dht::create_global_config(tos::create_tl_object<tos::tos_api::dht_config_global>(
        tos::create_tl_object<tos::tos_api::dht_nodes>(std::move(nodes)), 6, 3));
    if (config.is_error()) {
      LOG(FATAL) << "bad DHT config: " << config.error();
    }
    auto D = tos::dht::Dht::create(dht_id, opts.db, config.move_as_ok(), keyring.get(), adnl.get());
    if (D.is_error()) {
      LOG(FATAL) << "cannot start DHT: " << D.error();
    }
    dht = D.move_as_ok();
    td::actor::send_closure(adnl, &tos::adnl::Adnl::register_dht_node, dht.get());

    auto peer_table = td::actor::actor_dynamic_cast<tos::adnl::AdnlPeerTable>(adnl.get());
    quic = td::actor::create_actor<tos::quic::QuicSender>("quic", peer_table, keyring.get());
    td::actor::send_closure(quic, &tos::quic::QuicSender::add_id, member_id);

    // The production manager buffers queries to an overlay it does not have yet.
    tos::overlay::OverlayManagerBufferLimits buffer_limits{.max_packets = 1024, .max_data_size = 2 << 20};
    overlays = tos::overlay::Overlays::create(opts.db, keyring.get(), adnl.get(), quic.get(), dht.get(), buffer_limits);

    auto public_full = tos::overlay::OverlayIdFull{public_overlay_name(opts.zero_state)};
    auto public_short = public_full.compute_short_id();
    td::actor::send_closure(overlays, &tos::overlay::Overlays::create_public_overlay, member_id, public_full.clone(),
                            std::make_unique<OverlayCallback>("public"),
                            tos::overlay::OverlayPrivacyRules{tos::overlay::Overlays::max_fec_broadcast_size()},
                            R"({ "type": "net-peer-public" })");

    std::vector<AdnlNodeIdShort> members;
    members.push_back(member_id);
    for (auto &m : opts.members) {
      members.push_back(AdnlNodeIdShort{m});
    }
    auto private_full = named_overlay(opts.private_name);
    auto private_short = private_full.compute_short_id();
    td::actor::send_closure(overlays, &tos::overlay::Overlays::create_private_overlay, member_id, private_full.clone(),
                            members, std::make_unique<OverlayCallback>("private"), tos::overlay::OverlayPrivacyRules{0},
                            R"({ "type": "net-peer-private" })");

    std::vector<Probe> probes;
    Probe control;
    control.name = "public_ping";
    control.expect = "answer";
    control.overlay = public_short;
    probes.push_back(control);
    if (opts.role == "member") {
      Probe priv;
      priv.name = "private_member_ping";
      priv.expect = "answer";
      priv.overlay = private_short;
      probes.push_back(priv);
      if (!opts.wrong_name.empty()) {
        auto wrong_full = named_overlay(opts.wrong_name);
        auto wrong_short = wrong_full.compute_short_id();
        td::actor::send_closure(overlays, &tos::overlay::Overlays::create_private_overlay, member_id,
                                wrong_full.clone(), members, std::make_unique<OverlayCallback>("wrong"),
                                tos::overlay::OverlayPrivacyRules{0}, R"({ "type": "net-peer-wrong" })");
        Probe wrong;
        wrong.name = "wrong_overlay_ping";
        wrong.expect = "refusal";
        wrong.overlay = wrong_short;
        wrong.needs_control = true;
        probes.push_back(wrong);
        emit("overlay_created", kv("overlay", "wrong") + "," + kv("id", hex(wrong_short.bits256_value())));
      }
    } else if (opts.role == "intruder") {
      Probe priv;
      priv.name = "private_nonmember_ping";
      priv.expect = "refusal";
      priv.overlay = private_short;
      priv.needs_control = true;
      probes.push_back(priv);
    }

    if (!opts.rldp_queries.empty() || opts.role == "rldp") {
      rldp = tos::rldp2::Rldp::create(adnl.get());
      if (opts.rldp_mtu != 0) {
        td::actor::send_closure(rldp, &tos::rldp2::Rldp::set_default_mtu, opts.rldp_mtu);
      }
      td::actor::send_closure(rldp, &tos::rldp2::Rldp::add_id, member_id);
      td::actor::send_closure(adnl, &tos::adnl::Adnl::subscribe, member_id, std::string("NPRLDP"),
                              std::make_unique<RldpServer>());
    }

    emit("started", kv("dht_id", hex(dht_id.bits256_value())) + "," + kv("member_id", hex(member_id.bits256_value())) +
                        "," + kv("public_overlay", hex(public_short.bits256_value())) + "," +
                        kv("private_overlay", hex(private_short.bits256_value())) + "," +
                        kv_num("private_members", static_cast<td::int64>(members.size())));
    runner = td::actor::create_actor<Runner>("runner", opts, overlays.get(), dht.get(), rldp.get(), member_id,
                                             std::move(probes), public_short);
  });
  scheduler.run();
}

}  // namespace

int main(int argc, char *argv[]) {
  SET_VERBOSITY_LEVEL(verbosity_WARNING);
  Options opts;
  td::OptionParser p;
  p.set_description("native reference peer for the network interoperability matrix");
  p.add_option('\0', "db", "fresh database directory", [&](td::Slice v) { opts.db = v.str(); });
  p.add_checked_option('\0', "addr", "UDP listen address ip:port",
                       [&](td::Slice v) { return opts.addr.init_host_port(v.str()); });
  p.add_option('\0', "keys-tag", "seed tag for the deterministic identities",
               [&](td::Slice v) { opts.keys_tag = v.str(); });
  p.add_option('\0', "print-node", "write the signed DHT node and identities to a file and exit",
               [&](td::Slice v) { opts.print_node = v.str(); });
  p.add_option('\0', "bootstrap", "base64 boxed dht.node of a static DHT node (repeatable)",
               [&](td::Slice v) { opts.bootstrap.push_back(v.str()); });
  p.add_option('\0', "role", "member, intruder or rldp", [&](td::Slice v) { opts.role = v.str(); });
  p.add_checked_option('\0', "zero-state", "zero-state file hash (hex)", [&](td::Slice v) {
    TRY_RESULT_ASSIGN(opts.zero_state, parse_hex256(v));
    return td::Status::OK();
  });
  p.add_checked_option('\0', "member", "another private-overlay member short ID (hex, repeatable)", [&](td::Slice v) {
    TRY_RESULT(id, parse_hex256(v));
    opts.members.push_back(id);
    return td::Status::OK();
  });
  p.add_checked_option('\0', "target", "short ID of the member to probe (hex)", [&](td::Slice v) {
    TRY_RESULT_ASSIGN(opts.target, parse_hex256(v));
    opts.have_target = true;
    return td::Status::OK();
  });
  p.add_checked_option('\0', "duration", "seconds to run", [&](td::Slice v) {
    TRY_RESULT(d, td::to_integer_safe<td::uint32>(v));
    opts.duration = d;
    return td::Status::OK();
  });
  p.add_option('\0', "events", "JSONL event file", [&](td::Slice v) { opts.events = v.str(); });
  p.add_option('\0', "private-name", "name of the fixed-member overlay",
               [&](td::Slice v) { opts.private_name = v.str(); });
  p.add_option('\0', "wrong-name", "name of an overlay the target does not have",
               [&](td::Slice v) { opts.wrong_name = v.str(); });
  p.add_checked_option('\0', "rldp-query", "answer-size:answer-limit[:server-delay-ms] of one RLDP2 query (repeatable)",
                       [&](td::Slice v) {
                         auto pos = v.find(':');
                         if (pos == td::Slice::npos) {
                           return td::Status::Error("expected size:limit[:delay_ms]");
                         }
                         TRY_RESULT(size, td::to_integer_safe<td::uint64>(v.substr(0, pos)));
                         auto rest = v.substr(pos + 1);
                         td::uint32 delay_ms = 0;
                         auto pos2 = rest.find(':');
                         if (pos2 != td::Slice::npos) {
                           TRY_RESULT_ASSIGN(delay_ms, td::to_integer_safe<td::uint32>(rest.substr(pos2 + 1)));
                           rest = rest.substr(0, pos2);
                         }
                         TRY_RESULT(limit, td::to_integer_safe<td::uint64>(rest));
                         opts.rldp_queries.emplace_back(size, limit, delay_ms);
                         return td::Status::OK();
                       });
  p.add_checked_option('\0', "rldp-timeout-ms", "milliseconds per RLDP2 query", [&](td::Slice v) {
    TRY_RESULT(d, td::to_integer_safe<td::uint32>(v));
    opts.rldp_timeout = d / 1000.0;
    return td::Status::OK();
  });
  p.add_checked_option('\0', "rldp-mtu", "default RLDP2 answer allowance for inbound transfers", [&](td::Slice v) {
    TRY_RESULT_ASSIGN(opts.rldp_mtu, td::to_integer_safe<td::uint64>(v));
    return td::Status::OK();
  });
  auto S = p.run(argc, argv);
  if (S.is_error()) {
    LOG(ERROR) << "bad options: " << S.error();
    return 2;
  }
  if (!opts.addr.is_valid() || opts.keys_tag.empty()) {
    LOG(ERROR) << "--addr and --keys-tag are required";
    return 2;
  }
  if (!opts.print_node.empty()) {
    auto status = print_node(opts);
    if (status.is_error()) {
      LOG(ERROR) << status;
      return 1;
    }
    return 0;
  }
  if (opts.db.empty() || opts.events.empty()) {
    LOG(ERROR) << "--db and --events are required";
    return 2;
  }
  g_role = opts.role;
  g_started = td::Time::now();
  g_events = std::fopen(opts.events.c_str(), "a");
  if (!g_events) {
    LOG(ERROR) << "cannot open " << opts.events;
    return 1;
  }
  run(std::move(opts));
  return 0;
}
