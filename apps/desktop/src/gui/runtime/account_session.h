#ifndef CROSSDESK_DESKTOP_ACCOUNT_SESSION_H_
#define CROSSDESK_DESKTOP_ACCOUNT_SESSION_H_

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace crossdesk {

class TrustedDevices;

enum class AccountStatus {
  SignedOut,
  AwaitingVerification,
  SignedIn,
  OfflineRetry,
  DeviceRevoked,
  AccountDisabled,
};

struct AccountUser {
  std::string id;
  std::string email;
  bool admin = false;
};

struct AccountHostDevice {
  std::string id;
  bool online = false;
  std::string platform;
  std::string clientVersion;
};

struct AccountInstallation {
  std::string id;
  std::string name;
  std::string platform;
  bool current = false;
  std::vector<AccountHostDevice> hosts;
};

struct AccountAdminRow {
  std::string id;
  std::string email;
  bool disabled = false;
  bool relayAvailable = false;
  int installations = 0;
};

struct AccountSnapshot {
  AccountStatus status = AccountStatus::SignedOut;
  AccountUser user;
  std::string message;
  std::string errorCode;
  std::vector<AccountInstallation> installations;
  std::vector<std::string> registrationEmails;
  std::vector<AccountAdminRow> accounts;
  int adminPage = 1;
  int adminPages = 1;
};

struct AccountOperationResult {
  bool ok = false;
  bool transient = false;
  std::string errorCode;
  std::string message;
};

struct AccountHttpResponse {
  int status = 0;
  nlohmann::json body;
  bool transportFailure = false;
};

class AccountCredentialStore {
 public:
  virtual ~AccountCredentialStore() = default;
  virtual bool Available() const = 0;
  virtual std::optional<std::string> Read(const std::string& key) = 0;
  virtual bool Write(const std::string& key, const std::string& value) = 0;
  virtual bool Remove(const std::string& key) = 0;
};

class AccountHttpTransport {
 public:
  virtual ~AccountHttpTransport() = default;
  virtual AccountHttpResponse Request(const std::string& serviceUrl,
      const std::string& method, const std::string& path,
      const std::string& bearer, const nlohmann::json& body) = 0;
};

std::unique_ptr<AccountCredentialStore> CreateSystemAccountCredentialStore();
std::string AccountCredentialKey(const std::string& serviceUrl);

class AccountSession {
 public:
  AccountSession();
  AccountSession(std::unique_ptr<AccountCredentialStore> credentialStore,
                std::unique_ptr<AccountHttpTransport> transport);
  ~AccountSession();

  bool Configure(std::string serviceUrl, TrustedDevices* identity);
  bool LoadPersistentCredential();
  bool AdoptPersistentCredential(const std::string& refreshToken,
                                 bool preserveAccessToken = false);
  void ClearPersistentCredential();
  uint64_t CredentialGeneration() const;
  bool SetCredentialGeneration(uint64_t generation);
  bool CredentialClearPending() const;
  bool SetCredentialClearPending(bool pending);
  AccountSnapshot Snapshot() const;
  bool IdConnectionsAllowed() const { return id_connections_allowed_.load(); }
  bool HasPersistentCredential() const;
  bool HasPendingChallengeFor(const std::string& purpose) const;
  bool OwnsHostDevice(const std::string& hostDeviceId) const;
  std::string ServiceUrl() const;
  std::string RefreshCredentialForHostService() const;
  AccountOperationResult SignalAssertionForHost(
      const std::string& hostDeviceId, std::string* assertion);

  AccountOperationResult RegisterStart(const std::string& email);
  AccountOperationResult RegisterVerify(const std::string& code,
                                       const std::string& password);
  AccountOperationResult PasswordLogin(const std::string& email,
                                       const std::string& password);
  AccountOperationResult PasswordResetStart(const std::string& email);
  AccountOperationResult PasswordResetComplete(const std::string& code,
                                               const std::string& password);
  AccountOperationResult RefreshIfNeeded(int64_t nowMilliseconds);
  AccountOperationResult RefreshNow();
  AccountOperationResult ReloadAccountData();
  AccountOperationResult LinkHostDevice(const std::string& hostDeviceId);
  AccountOperationResult RemoveInstallation(const std::string& installationId);
  AccountOperationResult Logout();
  AccountOperationResult AddRegistrationEmail(const std::string& email);
  AccountOperationResult RemoveRegistrationEmail(const std::string& email);
  AccountOperationResult LoadAdminPage(int page);
  AccountOperationResult SetTurnAccess(const std::string& accountId, bool enabled);
  AccountOperationResult DisableAccount(const std::string& accountId);

 private:
  AccountOperationResult RequestCode(const std::string& path,
                                     const std::string& purpose,
                                     const std::string& email,
                                     const std::string& password = {});
  AccountOperationResult CompleteAuthentication(const nlohmann::json& response);
  AccountOperationResult BindInstallation();
  AccountOperationResult AuthenticatedRequest(const std::string& method,
      const std::string& path, const nlohmann::json& body,
      nlohmann::json* response);
  AccountOperationResult Request(const std::string& method,
      const std::string& path, const nlohmann::json& body,
      const std::string& bearer, nlohmann::json* response);
  AccountOperationResult HandleFailure(const AccountHttpResponse& response);
  void SetFailure(const AccountOperationResult& result);
  void ClearSession(AccountStatus status, const std::string& code,
                    const std::string& message);
  bool PersistRefreshToken();
  void UpdateUser(const nlohmann::json& user);
  void ClearAccountScopedData();
  bool HasHostBinding(const std::string& hostDeviceId) const;

  mutable std::recursive_mutex operation_mutex_;
  std::unique_ptr<AccountCredentialStore> credential_store_;
  std::unique_ptr<AccountHttpTransport> transport_;
  TrustedDevices* identity_ = nullptr;
  std::string service_url_;
  bool service_verified_ = false;
  std::string credential_key_;
  std::string refresh_token_;
  std::string access_token_;
  int64_t access_expires_at_ = 0;
  std::string installation_id_;
  std::string challenge_id_;
  std::string pending_email_;
  std::string pending_purpose_;
  std::string previous_account_id_;
  AccountSnapshot snapshot_;
  std::atomic<bool> id_connections_allowed_{false};
};

}  // namespace crossdesk

#endif
