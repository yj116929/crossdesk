#include "runtime/device_login.h"

#include <algorithm>
#include <cctype>
#include <cstring>

#include <openssl/crypto.h>

#include "rd_log.h"
#include "runtime/account_session.h"
#include "runtime/device_login_utils.h"
#include "runtime/trusted_devices.h"

namespace crossdesk {
namespace {

void Wipe(std::string& value) {
  if (!value.empty()) OPENSSL_cleanse(value.data(), value.size());
  value.clear();
}

std::string SafeErrorCode(const std::string& value) {
  if (value.empty() || value.size() > 64 ||
      !std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return std::isalnum(ch) || ch == '_' || ch == '-';
      })) return "unspecified";
  return value;
}

std::string SafeErrorCode(const nlohmann::json& message) {
  return SafeErrorCode(message.value("error_code", ""));
}

}  // namespace

DeviceLogin::~DeviceLogin() {
  Wipe(password_);
  device_login_detail::RemoveAccountAssertion(request_);
}

int DeviceLogin::Exchange(MiniRtcSignalExchangeStage stage, const nlohmann::json& message,
    const TrustedDevices* identity, AccountSession* accountSession,
    char* response, size_t capacity) {
  auto output = [&](const nlohmann::json& reply) {
    const auto text = reply.dump();
    if (text.empty() || text.size() > capacity) return -1;
    std::memcpy(response, text.data(), text.size());
    return static_cast<int>(text.size());
  };
  if (stage == MiniRtcSignalExchangeStage::PrepareLogin) {
    phase_ = Phase::Idle;
    used_password_ = false;
    Wipe(password_);
    device_login_detail::RemoveAccountAssertion(request_);
    request_ = message;
    if (!identity) {
      LOG_ERROR("Device-key signaling login is unavailable because local identity is missing");
      request_.clear();
      return -1;
    }
    auto expected = Recovery::RegisterOnce;
    const auto login = recovery_.compare_exchange_strong(expected, Recovery::Idle)
        ? std::string{} : message.at("user_id").get<std::string>();
    const auto at = login.find('@');
    request_["user_id"] = login.substr(0, at);
    if (at != std::string::npos) password_ = login.substr(at + 1);
    request_["device_key"] = {{"version", 1}, {"public_key", identity->PublicKey()}};
    request_.erase("reconnect_token");
    request_.erase("reconnect_version");
    if (accountSession) {
      std::string assertion;
      const auto authorization = accountSession->SignalAssertionForHost(
          request_["user_id"].get<std::string>(), &assertion);
      if (authorization.ok) {
        if (!assertion.empty()) request_["account_assertion"] = assertion;
      } else if (request_["user_id"].get<std::string>().empty() ||
                 !authorization.transient) {
        const auto errorCode = authorization.errorCode.empty()
            ? std::string("account_authentication_required")
            : SafeErrorCode(authorization.errorCode);
        LOG_WARN("Device-key signaling login needs account authorization; code={}",
                 errorCode);
        Wipe(assertion);
        request_.clear();
        Wipe(password_);
        return -1;
      } else {
        // A previously linked host can still reconnect using its persistent
        // device key when the account API is temporarily unavailable.
        LOG_WARN("Account assertion refresh failed temporarily; trying persistent device authorization");
      }
      Wipe(assertion);
    } else if (request_["user_id"].get<std::string>().empty()) {
      LOG_WARN("New host registration is waiting for account sign-in");
      request_.clear();
      Wipe(password_);
      return -1;
    }
    phase_ = Phase::AwaitingChallenge;
    return output(request_);
  }
  if (!Pending()) {
    if (stage == MiniRtcSignalExchangeStage::IncomingMessage &&
        message.value("type", "") == "login" &&
        message.value("status", "") == "success") {
      const auto capabilities = message.value("capabilities", nlohmann::json::array());
      const auto has_capability = [&](const char* capability) {
        return capabilities.is_array() && std::find(capabilities.begin(), capabilities.end(), capability) != capabilities.end();
      };
      if (message.value("service", "") != "crossdesk-signal-server" ||
          message.value("api_version", 0) != 1 ||
          !message.value("account_host_links", false) ||
          !has_capability("device-key-login-v1") ||
          !has_capability("account-host-links-v1") ||
          !has_capability("account-turn-access-v1") ||
          !has_capability("same-account-passwordless-join-v1")) return -1;
    }
    return 0;
  }
  const auto type = message.value("type", "");
  if (type == "login_challenge") {
    if (!identity || phase_ != Phase::AwaitingChallenge || message.at("device_key_version") != 1 ||
        message.at("user_id") != request_.at("user_id")) return -1;
    const auto nonce = message.at("nonce").get<std::string>();
    if (nonce.size() != 64 || !std::all_of(nonce.begin(), nonce.end(),
        [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }))
      return -1;
    const auto id = request_.at("user_id").get<std::string>();
    auto reply = request_;
      device_login_detail::RemoveAccountAssertion(reply);
      device_login_detail::RemoveAccountAssertion(request_);
    used_password_ = message.at("password_required").get<bool>();
    if (used_password_) {
      if (id.empty() || id.rfind("C-", 0) == 0 || password_.empty()) return -1;
      reply["user_id"] = id + "@" + password_;
    }
    const auto transcript = nlohmann::json::array(
        {"crossdesk.device-login.v1", id, identity->PublicKey(), nonce}).dump();
    reply["device_key"]["nonce"] = nonce;
    reply["device_key"]["signature"] = identity->Sign(transcript);
    phase_ = Phase::AwaitingResult;
      Wipe(password_);
    return output(reply);
  }
  if (type == "login") {
    if (message.at("status") == "success") {
      if (phase_ != Phase::AwaitingResult || message.value("device_key_version", 0) != 1) return -1;
      const auto capabilities = message.value("capabilities", nlohmann::json::array());
      const auto has_capability = [&](const char* capability) {
        return capabilities.is_array() && std::find(capabilities.begin(), capabilities.end(), capability) != capabilities.end();
      };
      if (message.value("service", "") != "crossdesk-signal-server" ||
          message.value("api_version", 0) != 1 ||
          !message.value("account_host_links", false) ||
          !has_capability("device-key-login-v1") ||
          !has_capability("account-host-links-v1") ||
          !has_capability("account-installations-v1") ||
          !has_capability("account-assertions-v1") ||
          !has_capability("account-turn-access-v1") ||
          !has_capability("same-account-passwordless-join-v1")) return -1;
      const auto assigned = message.at("user_id").get<std::string>();
      const auto expected = request_.at("user_id").get<std::string>();
      if (assigned.empty() || (!expected.empty() && assigned != expected)) return -1;
      recovery_ = Recovery::Idle;
    }
    if (message.at("status") == "fail") {
      LOG_WARN("Signaling device login rejected; error_code={}", SafeErrorCode(message));
    }
    if (message.at("status") == "fail" &&
        message.value("error_code", "") == "AUTHENTICATION_FAILED" &&
        !request_.at("user_id").get_ref<const std::string&>().empty()) {
      auto expected = Recovery::Idle;
      recovery_.compare_exchange_strong(expected, Recovery::Rejected);
    }
    Wipe(password_);
    device_login_detail::RemoveAccountAssertion(request_);
    request_.clear();
    phase_ = Phase::Idle;
  }
  return 0;
}
}  // namespace crossdesk
