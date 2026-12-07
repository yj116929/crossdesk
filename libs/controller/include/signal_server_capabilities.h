#ifndef CROSSDESK_SIGNAL_SERVER_CAPABILITIES_H_
#define CROSSDESK_SIGNAL_SERVER_CAPABILITIES_H_

#include <minirtc.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstddef>

namespace crossdesk {

inline int VerifySignalServerCapabilities(
    MiniRtcSignalExchangeStage stage, const char* message, size_t size,
    char*, size_t, void*) {
  if (stage != MiniRtcSignalExchangeStage::IncomingMessage || !message) return 0;
  const auto reply = nlohmann::json::parse(message, message + size, nullptr, false);
  if (reply.is_discarded() || reply.value("type", "") != "login" ||
      reply.value("status", "") != "success") return 0;
  const auto capabilities = reply.value("capabilities", nlohmann::json::array());
  const auto has = [&](const char* name) {
    return capabilities.is_array() &&
           std::find(capabilities.begin(), capabilities.end(), name) != capabilities.end();
  };
  return reply.value("service", "") == "crossdesk-signal-server" &&
                 reply.value("api_version", 0) == 1 &&
                 reply.value("account_host_links", false) &&
                 has("device-key-login-v1") && has("account-host-links-v1") &&
                 has("account-turn-access-v1") &&
                 has("same-account-passwordless-join-v1")
             ? 0
             : -1;
}

}  // namespace crossdesk

#endif  // CROSSDESK_SIGNAL_SERVER_CAPABILITIES_H_
