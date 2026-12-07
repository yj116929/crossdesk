#include "runtime/account_session.h"
#include "runtime/connection_auth_state.h"
#include "runtime/trusted_devices.h"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <chrono>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace crossdesk {

// The tests use already-bound sessions, so the device signing key is never
// asked to sign an installation challenge.
std::string TrustedDevices::Sign(std::string_view) const { return {}; }

namespace {
struct CredentialState {
  std::map<std::string, std::string> values;
};

class FakeCredentialStore final : public AccountCredentialStore {
 public:
  explicit FakeCredentialStore(std::shared_ptr<CredentialState> state)
      : state_(std::move(state)) {}
  bool Available() const override { return true; }
  std::optional<std::string> Read(const std::string& key) override {
    const auto found = state_->values.find(key);
    return found == state_->values.end()
        ? std::nullopt : std::optional<std::string>(found->second);
  }
  bool Write(const std::string& key, const std::string& value) override {
    state_->values[key] = value;
    return true;
  }
  bool Remove(const std::string& key) override {
    state_->values.erase(key);
    return true;
  }

 private:
  std::shared_ptr<CredentialState> state_;
};

class FakeTransport final : public AccountHttpTransport {
 public:
  struct Call {
    std::string method;
    std::string path;
    std::string bearer;
    nlohmann::json body;
  };

  AccountHttpResponse Request(const std::string&, const std::string& method,
      const std::string& path, const std::string& bearer,
      const nlohmann::json& body) override {
    calls.push_back({method, path, bearer, body});
    assert(!responses.empty());
    auto response = std::move(responses.front());
    responses.pop_front();
    return response;
  }

  std::deque<AccountHttpResponse> responses;
  std::vector<Call> calls;
};

AccountHttpResponse Ok(int status, nlohmann::json body) {
  return {status, std::move(body), false};
}

AccountHttpResponse Unavailable() {
  return {0, nlohmann::json::object(), true};
}

AccountHttpResponse AccountServiceInfo() {
  return Ok(200, {{"service", "crossdesk-account-service"}, {"apiVersion", 3},
      {"capabilities", nlohmann::json::array({"email-register-otp-v1",
          "password-login-v1", "password-reset-otp-v1",
          "account-installations-v1", "short-access-token-v1",
          "device-refresh-v1", "turn-access-v1",
          "admin-account-pagination-v1"})}});
}

int64_t NowMilliseconds() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
}

void SeedLoggedInSession(AccountSession& session, FakeTransport& transport,
                         const std::string& accountId, const std::string& email,
                         const std::string& refreshToken, int64_t expiresAt,
                         const std::string& linkedHost = {}) {
  transport.responses.push_back(AccountServiceInfo());
  transport.responses.push_back(Ok(200, {{"user", {{"id", accountId}, {"email", email}, {"admin", false}}},
      {"accessToken", "access-token-" + accountId}, {"refreshToken", refreshToken},
      {"expiresAt", expiresAt}, {"installationId", "installation-123456789"}}));
  transport.responses.push_back(Ok(200, {{"user", {{"id", accountId}, {"email", email}, {"admin", false}}},
      {"installationId", "installation-123456789"}}));
  nlohmann::json hosts = nlohmann::json::array();
  if (!linkedHost.empty()) hosts.push_back({{"id", linkedHost}, {"online", true}});
  transport.responses.push_back(Ok(200, {{"installations", nlohmann::json::array({
      {{"installationId", "installation-123456789"}, {"name", "Desktop"},
       {"platform", "macos"}, {"current", true}, {"hosts", std::move(hosts)}}})}}));
  assert(session.PasswordLogin(email, "private-test-password").ok);
}

void TestExpiredAccessTokenRefreshesSilently() {
  auto credentialState = std::make_shared<CredentialState>();
  auto transport = std::make_unique<FakeTransport>();
  auto* fakeTransport = transport.get();
  AccountSession session(std::make_unique<FakeCredentialStore>(credentialState),
                        std::move(transport));
  assert(session.Configure("https://accounts.example.test", nullptr));
  const auto expiry = NowMilliseconds() + 60'000;
  SeedLoggedInSession(session, *fakeTransport, "account-a", "a@example.test",
                      std::string(43, 'a'), expiry, "123456789");
  assert(session.IdConnectionsAllowed());
  assert(session.Snapshot().installations.size() == 1);
  assert(session.OwnsHostDevice("123456789"));
  assert(!session.OwnsHostDevice("987654321"));

  fakeTransport->responses.push_back(Ok(200, {
      {"user", {{"id", "account-a"}, {"email", "a@example.test"}, {"admin", false}}},
      {"accessToken", "renewed-access"}, {"refreshToken", std::string(43, 'b')},
      {"expiresAt", expiry + 15 * 60'000}, {"installationId", "installation-123456789"}}));
  assert(session.RefreshIfNeeded(expiry + 1).ok);
  assert(credentialState->values.at(AccountCredentialKey("https://accounts.example.test")) ==
         std::string(43, 'b'));
  assert(session.IdConnectionsAllowed());
  assert(fakeTransport->calls.back().path == "/api/auth/refresh");
}

void TestTransientFailurePreservesCredentialAndRecovers() {
  auto credentialState = std::make_shared<CredentialState>();
  credentialState->values[AccountCredentialKey("https://accounts.example.test")] =
      std::string(43, 'c');
  auto transport = std::make_unique<FakeTransport>();
  auto* fakeTransport = transport.get();
  AccountSession session(std::make_unique<FakeCredentialStore>(credentialState),
                        std::move(transport));
  assert(session.Configure("https://accounts.example.test", nullptr));
  assert(session.LoadPersistentCredential());

  fakeTransport->responses.push_back(AccountServiceInfo());
  fakeTransport->responses.push_back(Unavailable());
  const auto offline = session.RefreshNow();
  assert(!offline.ok && offline.transient);
  assert(session.Snapshot().status == AccountStatus::OfflineRetry);
  assert(session.HasPersistentCredential());
  assert(credentialState->values.at(AccountCredentialKey("https://accounts.example.test")) ==
         std::string(43, 'c'));

  fakeTransport->responses.push_back(Ok(503, {
      {"error", "account_service_error"}, {"message", "service unavailable"}}));
  const auto serverError = session.RefreshNow();
  assert(!serverError.ok && serverError.transient);
  assert(session.HasPersistentCredential());
  assert(credentialState->values.at(AccountCredentialKey("https://accounts.example.test")) ==
         std::string(43, 'c'));

  fakeTransport->responses.push_back(Ok(200, {
      {"user", {{"id", "account-c"}, {"email", "c@example.test"}, {"admin", false}}},
      {"accessToken", "recovered-access"}, {"refreshToken", std::string(43, 'd')},
      {"expiresAt", NowMilliseconds() + 15 * 60'000},
      {"installationId", "installation-123456789"}}));
  assert(session.RefreshNow().ok);
  assert(session.Snapshot().status == AccountStatus::SignedIn);
  assert(session.IdConnectionsAllowed());
  assert(credentialState->values.at(AccountCredentialKey("https://accounts.example.test")) ==
         std::string(43, 'd'));
}

void TestSignalAssertionForUnlinkedHost() {
  auto credentialState = std::make_shared<CredentialState>();
  auto transport = std::make_unique<FakeTransport>();
  auto* fakeTransport = transport.get();
  AccountSession session(std::make_unique<FakeCredentialStore>(credentialState),
                        std::move(transport));
  assert(session.Configure("https://accounts.example.test", nullptr));
  SeedLoggedInSession(session, *fakeTransport, "account-a", "a@example.test",
                      std::string(43, 'a'), NowMilliseconds() + 60'000);

  fakeTransport->responses.push_back(Ok(200, {
      {"assertion", "short-lived-account-assertion"},
      {"expiresAt", NowMilliseconds() + 120'000}}));
  std::string assertion;
  const auto result = session.SignalAssertionForHost("123456789", &assertion);
  assert(result.ok);
  assert(assertion == "short-lived-account-assertion");
  assert(fakeTransport->calls.back().path == "/api/auth/signal-assertion");
  assert(fakeTransport->calls.back().bearer == "access-token-account-a");
}

void TestLinkedHostUsesPersistentDeviceAuthorization() {
  auto credentialState = std::make_shared<CredentialState>();
  auto transport = std::make_unique<FakeTransport>();
  auto* fakeTransport = transport.get();
  AccountSession session(std::make_unique<FakeCredentialStore>(credentialState),
                        std::move(transport));
  assert(session.Configure("https://accounts.example.test", nullptr));
  SeedLoggedInSession(session, *fakeTransport, "account-a", "a@example.test",
                      std::string(43, 'a'), NowMilliseconds() + 60'000,
                      "123456789");
  const auto requestCount = fakeTransport->calls.size();

  std::string assertion;
  const auto result = session.SignalAssertionForHost("123456789", &assertion);
  assert(result.ok);
  assert(assertion.empty());
  assert(fakeTransport->calls.size() == requestCount);
}

void TestSignalAssertionFailurePreservesRefreshCredential() {
  auto credentialState = std::make_shared<CredentialState>();
  auto transport = std::make_unique<FakeTransport>();
  auto* fakeTransport = transport.get();
  AccountSession session(std::make_unique<FakeCredentialStore>(credentialState),
                        std::move(transport));
  assert(session.Configure("https://accounts.example.test", nullptr));
  SeedLoggedInSession(session, *fakeTransport, "account-a", "a@example.test",
                      std::string(43, 'a'), NowMilliseconds() + 60'000);
  fakeTransport->responses.push_back(Unavailable());

  std::string assertion;
  const auto result = session.SignalAssertionForHost("123456789", &assertion);
  assert(!result.ok && result.transient);
  assert(assertion.empty());
  assert(session.HasPersistentCredential());
  assert(credentialState->values.at(AccountCredentialKey("https://accounts.example.test")) ==
         std::string(43, 'a'));
}

void TestPasswordLoginDoesNotRequestEmailCode() {
  auto credentialState = std::make_shared<CredentialState>();
  auto transport = std::make_unique<FakeTransport>();
  auto* fakeTransport = transport.get();
  AccountSession session(std::make_unique<FakeCredentialStore>(credentialState),
                        std::move(transport));
  assert(session.Configure("https://accounts.example.test", nullptr));
  fakeTransport->responses.push_back(AccountServiceInfo());
  fakeTransport->responses.push_back(Ok(200, {
      {"user", {{"id", "account-login"}, {"email", "user@example.test"}, {"admin", false}}},
      {"accessToken", "access-token-login"}, {"refreshToken", std::string(43, 'l')},
      {"expiresAt", NowMilliseconds() + 15 * 60'000},
      {"installationId", "installation-login"}}));
  fakeTransport->responses.push_back(Ok(200, {
      {"user", {{"id", "account-login"}, {"email", "user@example.test"}, {"admin", false}}},
      {"installationId", "installation-login"}}));
  fakeTransport->responses.push_back(Ok(200, {{"installations", nlohmann::json::array()}}));

  const auto result = session.PasswordLogin("user@example.test", "test-password");
  assert(result.ok);
  assert(fakeTransport->calls.size() == 4);
  assert(fakeTransport->calls[1].path == "/api/auth/password-login");
  assert(fakeTransport->calls[1].body == nlohmann::json({
      {"email", "user@example.test"}, {"password", "test-password"}}));
  assert(fakeTransport->calls[1].body.find("code") == fakeTransport->calls[1].body.end());
}

void TestExpiredSessionRecoversAfterProcessRestart() {
  auto credentialState = std::make_shared<CredentialState>();
  const auto key = AccountCredentialKey("https://accounts.example.test");
  credentialState->values[key] = std::string(43, 'r');
  {
    auto transport = std::make_unique<FakeTransport>();
    AccountSession first(std::make_unique<FakeCredentialStore>(credentialState),
                         std::move(transport));
    assert(first.Configure("https://accounts.example.test", nullptr));
    assert(first.LoadPersistentCredential());
    assert(first.HasPersistentCredential());
  }

  auto transport = std::make_unique<FakeTransport>();
  auto* fakeTransport = transport.get();
  AccountSession restarted(std::make_unique<FakeCredentialStore>(credentialState),
                           std::move(transport));
  assert(restarted.Configure("https://accounts.example.test", nullptr));
  assert(restarted.LoadPersistentCredential());
  fakeTransport->responses.push_back(AccountServiceInfo());
  fakeTransport->responses.push_back(Ok(200, {
      {"user", {{"id", "account-r"}, {"email", "r@example.test"}, {"admin", false}}},
      {"accessToken", "recovered-after-restart"}, {"refreshToken", std::string(43, 's')},
      {"expiresAt", NowMilliseconds() + 15 * 60'000},
      {"installationId", "installation-123456789"}}));
  assert(restarted.RefreshNow().ok);
  assert(restarted.IdConnectionsAllowed());
  assert(credentialState->values.at(key) == std::string(43, 's'));
}

void TestRevocationClearsPersistentCredential() {
  auto credentialState = std::make_shared<CredentialState>();
  const auto key = AccountCredentialKey("https://accounts.example.test");
  credentialState->values[key] = std::string(43, 'e');
  auto transport = std::make_unique<FakeTransport>();
  auto* fakeTransport = transport.get();
  AccountSession session(std::make_unique<FakeCredentialStore>(credentialState),
                        std::move(transport));
  assert(session.Configure("https://accounts.example.test", nullptr));
  assert(session.LoadPersistentCredential());
  fakeTransport->responses.push_back(AccountServiceInfo());
  fakeTransport->responses.push_back(Ok(401, {
      {"error", "refresh_revoked"}, {"message", "device revoked"}}));
  const auto result = session.RefreshNow();
  assert(!result.ok && !result.transient);
  assert(session.Snapshot().status == AccountStatus::DeviceRevoked);
  assert(!session.HasPersistentCredential());
  assert(!credentialState->values.contains(key));
  assert(!session.IdConnectionsAllowed());
}

void TestAccountSwitchClearsPreviousDeviceDirectory() {
  auto credentialState = std::make_shared<CredentialState>();
  auto transport = std::make_unique<FakeTransport>();
  auto* fakeTransport = transport.get();
  AccountSession session(std::make_unique<FakeCredentialStore>(credentialState),
                        std::move(transport));
  assert(session.Configure("https://accounts.example.test", nullptr));
  const auto expiry = NowMilliseconds() + 60'000;
  SeedLoggedInSession(session, *fakeTransport, "account-a", "a@example.test",
                      std::string(43, 'f'), expiry);
  assert(session.Snapshot().installations.size() == 1);

  fakeTransport->responses.push_back(Ok(200, {
      {"user", {{"id", "account-b"}, {"email", "b@example.test"}, {"admin", false}}},
      {"accessToken", "account-b-access"}, {"refreshToken", std::string(43, 'g')},
      {"expiresAt", NowMilliseconds() + 15 * 60'000},
      {"installationId", "installation-223456789"}}));
  assert(session.RefreshNow().ok);
  assert(session.Snapshot().user.id == "account-b");
  assert(session.Snapshot().installations.empty());
}

void TestPasswordResetClearsDeviceCredential() {
  auto credentialState = std::make_shared<CredentialState>();
  auto transport = std::make_unique<FakeTransport>();
  auto* fakeTransport = transport.get();
  AccountSession session(std::make_unique<FakeCredentialStore>(credentialState),
                        std::move(transport));
  assert(session.Configure("https://accounts.example.test", nullptr));
  SeedLoggedInSession(session, *fakeTransport, "account-h", "h@example.test",
                      std::string(43, 'h'), NowMilliseconds() + 60'000);
  assert(session.HasPersistentCredential());

  fakeTransport->responses.push_back(Ok(202, {{"challengeId", "reset-challenge"}}));
  assert(session.PasswordResetStart("h@example.test").ok);
  fakeTransport->responses.push_back(Ok(200, {{"ok", true}}));
  assert(session.PasswordResetComplete("654321", "new-test-password").ok);
  assert(!session.HasPersistentCredential());
  assert(session.Snapshot().status == AccountStatus::DeviceRevoked);
  assert(!credentialState->values.contains(
      AccountCredentialKey("https://accounts.example.test")));
  assert(session.CredentialClearPending());
}

void TestInvalidRegistrationPasswordKeepsVerificationStep() {
  auto credentialState = std::make_shared<CredentialState>();
  auto transport = std::make_unique<FakeTransport>();
  auto* fakeTransport = transport.get();
  AccountSession session(std::make_unique<FakeCredentialStore>(credentialState),
                        std::move(transport));
  assert(session.Configure("https://accounts.example.test", nullptr));
  fakeTransport->responses.push_back(AccountServiceInfo());
  fakeTransport->responses.push_back(Ok(202, {{"challengeId", "register-challenge"}}));
  assert(session.RegisterStart("new@example.test").ok);
  assert(session.HasPendingChallengeFor("register"));
  assert(!session.HasPendingChallengeFor("password-reset"));

  const auto result = session.RegisterVerify("123456", "short");
  assert(!result.ok && result.errorCode == "invalid_password");
  assert(fakeTransport->calls.size() == 2);
  assert(session.Snapshot().status == AccountStatus::AwaitingVerification);
  assert(session.HasPendingChallengeFor("register"));

  auto resetCredentialState = std::make_shared<CredentialState>();
  auto resetTransport = std::make_unique<FakeTransport>();
  auto* fakeResetTransport = resetTransport.get();
  AccountSession resetSession(
      std::make_unique<FakeCredentialStore>(resetCredentialState),
      std::move(resetTransport));
  assert(resetSession.Configure("https://accounts.example.test", nullptr));
  fakeResetTransport->responses.push_back(AccountServiceInfo());
  fakeResetTransport->responses.push_back(Ok(202, {{"challengeId", "reset-challenge"}}));
  assert(resetSession.PasswordResetStart("existing@example.test").ok);
  const auto resetResult = resetSession.PasswordResetComplete("123456", "short");
  assert(!resetResult.ok && resetResult.errorCode == "invalid_password");
  assert(fakeResetTransport->calls.size() == 2);
  assert(resetSession.Snapshot().status == AccountStatus::AwaitingVerification);
  assert(resetSession.HasPendingChallengeFor("password-reset"));
}

}  // namespace
}  // namespace crossdesk

int main() {
  crossdesk::ConnectionAuthState connectionAuth;
  const auto now = crossdesk::ConnectionAuthState::Clock::now();
  assert(connectionAuth.Begin("", now, true));
  assert(!connectionAuth.Get(now).password_required);
  assert(!connectionAuth.Begin("", now));
  assert(connectionAuth.Get(now).password_required);

  crossdesk::TestExpiredAccessTokenRefreshesSilently();
  crossdesk::TestTransientFailurePreservesCredentialAndRecovers();
  crossdesk::TestSignalAssertionForUnlinkedHost();
  crossdesk::TestLinkedHostUsesPersistentDeviceAuthorization();
  crossdesk::TestSignalAssertionFailurePreservesRefreshCredential();
  crossdesk::TestPasswordLoginDoesNotRequestEmailCode();
  crossdesk::TestExpiredSessionRecoversAfterProcessRestart();
  crossdesk::TestRevocationClearsPersistentCredential();
  crossdesk::TestAccountSwitchClearsPreviousDeviceDirectory();
  crossdesk::TestPasswordResetClearsDeviceCredential();
  crossdesk::TestInvalidRegistrationPasswordKeepsVerificationStep();
  return 0;
}
