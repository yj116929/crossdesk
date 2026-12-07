#include "runtime/account_session.h"
#include "runtime/device_login.h"
#include "runtime/trusted_devices.h"

#include <array>
#include <cassert>
#include <filesystem>
#include <string>

namespace crossdesk {

TrustedDevices::TrustedDevices(const std::filesystem::path&,
                               const std::filesystem::path&,
                               bool) {
  public_key_ = std::string(64, '1');
}

std::string TrustedDevices::Sign(std::string_view) const {
  return std::string(128, '2');
}

AccountOperationResult AccountSession::SignalAssertionForHost(
    const std::string&, std::string*) {
  return {false, false, "authentication_required", "test session is not signed in"};
}

}  // namespace crossdesk

int main() {
  using namespace crossdesk;

  const auto directory = std::filesystem::temp_directory_path() /
      "perchdesk-device-login-test";
  TrustedDevices identity(directory, directory / "cache");
  DeviceLogin login;
  std::array<char, 4096> response{};

  const auto preparedSize = login.Exchange(
      MiniRtcSignalExchangeStage::PrepareLogin,
      {{"user_id", "123456789@test-pass"}}, &identity, nullptr,
      response.data(), response.size());
  assert(preparedSize > 0);
  const auto prepared = nlohmann::json::parse(response.data(),
      response.data() + preparedSize);
  assert(prepared.at("user_id") == "123456789");
  assert(prepared.at("device_key").at("public_key") == identity.PublicKey());
  assert(!prepared.contains("account_assertion"));

  const auto challengedSize = login.Exchange(
      MiniRtcSignalExchangeStage::IncomingMessage,
      {{"type", "login_challenge"}, {"user_id", "123456789"},
       {"device_key_version", 1}, {"nonce", std::string(64, 'a')},
       {"password_required", true}},
      &identity, nullptr, response.data(), response.size());
  assert(challengedSize > 0);
  const auto challenged = nlohmann::json::parse(response.data(),
      response.data() + challengedSize);
  assert(challenged.at("user_id") == "123456789@test-pass");
  assert(challenged.at("device_key").at("nonce") == std::string(64, 'a'));
  assert(challenged.at("device_key").at("signature").get<std::string>().size() == 128);

  std::filesystem::remove_all(directory);
}
