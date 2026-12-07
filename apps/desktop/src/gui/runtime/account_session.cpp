#include "runtime/account_session.h"

#include <httplib.h>
#include <openssl/crypto.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <mutex>
#include <string_view>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#elif defined(__APPLE__)
#include <unistd.h>
#else
#include <unistd.h>
#endif

#include "runtime/trusted_devices.h"

namespace crossdesk {
namespace {

struct ParsedServiceUrl {
  std::string host;
  int port = 443;
  std::string prefix;
};

std::optional<ParsedServiceUrl> ParseServiceUrl(const std::string& url) {
  constexpr std::string_view scheme = "https://";
  if (url.rfind(scheme, 0) != 0 || url.find_first_of(" \t\r\n@?#") != std::string::npos)
    return std::nullopt;
  const auto authorityStart = scheme.size();
  const auto pathStart = url.find('/', authorityStart);
  const auto authority = url.substr(authorityStart,
      pathStart == std::string::npos ? std::string::npos : pathStart - authorityStart);
  if (authority.empty()) return std::nullopt;
  ParsedServiceUrl parsed;
  parsed.prefix = pathStart == std::string::npos ? "" : url.substr(pathStart);
  while (!parsed.prefix.empty() && parsed.prefix.back() == '/') parsed.prefix.pop_back();
  if (authority.front() == '[') {
    const auto close = authority.find(']');
    if (close == std::string::npos) return std::nullopt;
    parsed.host = authority.substr(1, close - 1);
    if (close + 1 < authority.size()) {
      if (authority[close + 1] != ':') return std::nullopt;
      try { parsed.port = std::stoi(authority.substr(close + 2)); }
      catch (...) { return std::nullopt; }
    }
  } else {
    const auto colon = authority.rfind(':');
    if (colon != std::string::npos) {
      if (authority.find(':') != colon) return std::nullopt;
      parsed.host = authority.substr(0, colon);
      try { parsed.port = std::stoi(authority.substr(colon + 1)); }
      catch (...) { return std::nullopt; }
    } else {
      parsed.host = authority;
    }
  }
  if (parsed.host.empty() || parsed.port < 1 || parsed.port > 65535)
    return std::nullopt;
  auto normalizedHost = parsed.host;
  std::transform(normalizedHost.begin(), normalizedHost.end(), normalizedHost.begin(),
      [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
  while (!normalizedHost.empty() && normalizedHost.back() == '.') normalizedHost.pop_back();
  if (normalizedHost == "api.crossdesk.cn") return std::nullopt;
  return parsed;
}

class HttpsAccountTransport final : public AccountHttpTransport {
 public:
  AccountHttpResponse Request(const std::string& serviceUrl,
      const std::string& method, const std::string& path,
      const std::string& bearer, const nlohmann::json& body) override {
    const auto parsed = ParseServiceUrl(serviceUrl);
    if (!parsed) return {.transportFailure = true};
    httplib::SSLClient client(parsed->host, parsed->port);
    client.set_connection_timeout(5, 0);
    client.set_read_timeout(10, 0);
    client.set_write_timeout(5, 0);
    client.set_follow_location(false);
    client.set_keep_alive(false);
    client.enable_server_certificate_verification(true);
    httplib::Headers headers;
    headers.emplace("Accept", "application/json");
    if (!bearer.empty()) headers.emplace("Authorization", "Bearer " + bearer);
    const std::string target = parsed->prefix + path;
    const std::string encoded = body.is_null() ? std::string{} : body.dump();
    httplib::Result result;
    if (method == "GET") {
      result = client.Get(target, headers);
    } else if (method == "DELETE") {
      result = client.Delete(target, headers, encoded, "application/json");
    } else if (method == "PUT") {
      result = client.Put(target, headers, encoded, "application/json");
    } else {
      result = client.Post(target, headers, encoded, "application/json");
    }
    if (!result) return {.transportFailure = true};
    AccountHttpResponse response;
    response.status = result->status;
    if (result->body.size() > 2 * 1024 * 1024) {
      response.status = 502;
      response.body = {{"error", "response_too_large"}};
      return response;
    }
    response.body = nlohmann::json::parse(result->body, nullptr, false);
    if (response.body.is_discarded() || !response.body.is_object())
      response.body = nlohmann::json::object();
    return response;
  }
};

int64_t NowMilliseconds() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string MachineName() {
#ifdef _WIN32
  char name[MAX_COMPUTERNAME_LENGTH + 1]{};
  DWORD size = sizeof(name);
  if (GetComputerNameA(name, &size)) return std::string(name, size);
#else
  char name[256]{};
  if (gethostname(name, sizeof(name) - 1) == 0 && name[0]) return name;
#endif
  return "PerchDesk desktop";
}

std::string PlatformName() {
#ifdef _WIN32
  return "windows";
#elif defined(__APPLE__)
  return "macos";
#elif defined(__linux__)
  return "linux";
#else
  return "desktop";
#endif
}

std::string ReadString(const nlohmann::json& value, const char* key) {
  const auto it = value.find(key);
  return it != value.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

bool IsUnauthorizedCode(const std::string& code) {
  return code == "authentication_required" || code == "refresh_invalid" || code == "refresh_revoked" ||
         code == "refresh_replayed" || code == "session_unavailable" ||
         code == "account_unavailable" || code == "installation_not_found" ||
         code == "installation_revoked";
}

bool IsValidNewPassword(std::string_view password) {
  if (password.size() > 240) return false;
  size_t utf16CodeUnits = 0;
  for (const unsigned char byte : password) {
    if ((byte & 0xc0) == 0x80) continue;
    utf16CodeUnits += byte >= 0xf0 ? 2 : 1;
  }
  return utf16CodeUnits >= 10;
}

}  // namespace

AccountSession::AccountSession()
    : credential_store_(CreateSystemAccountCredentialStore()),
      transport_(std::make_unique<HttpsAccountTransport>()) {}

AccountSession::AccountSession(
    std::unique_ptr<AccountCredentialStore> credentialStore,
    std::unique_ptr<AccountHttpTransport> transport)
    : credential_store_(std::move(credentialStore)),
      transport_(std::move(transport)) {}

AccountSession::~AccountSession() {
  if (!refresh_token_.empty()) OPENSSL_cleanse(refresh_token_.data(), refresh_token_.size());
  if (!access_token_.empty()) OPENSSL_cleanse(access_token_.data(), access_token_.size());
}

bool AccountSession::Configure(std::string serviceUrl, TrustedDevices* identity) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  identity_ = identity;
  if (!service_url_.empty() && service_url_ != serviceUrl) {
    if (!refresh_token_.empty()) OPENSSL_cleanse(refresh_token_.data(), refresh_token_.size());
    if (!access_token_.empty()) OPENSSL_cleanse(access_token_.data(), access_token_.size());
    refresh_token_.clear();
    access_token_.clear();
    access_expires_at_ = 0;
    installation_id_.clear();
    snapshot_.user = {};
    ClearAccountScopedData();
    id_connections_allowed_ = false;
  }
  if (serviceUrl.empty()) {
    service_url_.clear();
    credential_key_.clear();
    snapshot_.status = AccountStatus::SignedOut;
    snapshot_.message = "请先在自建服务器设置中配置账号服务地址";
    snapshot_.errorCode = "account_service_unconfigured";
    return true;
  }
  if (!ParseServiceUrl(serviceUrl)) {
    service_url_.clear();
    credential_key_.clear();
    snapshot_.status = AccountStatus::SignedOut;
    snapshot_.errorCode = "account_service_url_invalid";
    snapshot_.message = "账号服务地址必须是有效的 HTTPS 地址";
    return true;
  }
  if (service_url_ != serviceUrl) service_verified_ = false;
  service_url_ = std::move(serviceUrl);
  credential_key_ = AccountCredentialKey(service_url_);
  return true;
}

bool AccountSession::LoadPersistentCredential() {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (!credential_store_ || !credential_store_->Available() || credential_key_.empty()) {
    snapshot_.message = "系统安全凭据存储不可用";
    snapshot_.errorCode = "credential_store_unavailable";
    snapshot_.status = AccountStatus::SignedOut;
    return false;
  }
  const auto saved = credential_store_->Read(credential_key_);
  if (!saved || saved->empty()) return false;
  refresh_token_ = *saved;
  snapshot_.status = AccountStatus::OfflineRetry;
  snapshot_.message = "正在恢复账号会话";
  return true;
}

bool AccountSession::AdoptPersistentCredential(const std::string& refreshToken,
                                               bool preserveAccessToken) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (refreshToken.empty() || credential_key_.empty() || !credential_store_ ||
      !credential_store_->Available()) return false;
  refresh_token_ = refreshToken;
  if (!preserveAccessToken) {
    access_token_.clear();
    access_expires_at_ = 0;
  }
  if (!PersistRefreshToken()) return false;
  snapshot_.status = preserveAccessToken && access_expires_at_ > NowMilliseconds()
      ? AccountStatus::SignedIn : AccountStatus::OfflineRetry;
  snapshot_.message = preserveAccessToken && access_expires_at_ > NowMilliseconds()
      ? std::string{} : "正在恢复账号会话";
  snapshot_.errorCode.clear();
  id_connections_allowed_ = false;
  return true;
}

void AccountSession::ClearPersistentCredential() {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  ClearSession(AccountStatus::SignedOut, {}, "已退出账号");
}

uint64_t AccountSession::CredentialGeneration() const {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (!credential_store_ || !credential_store_->Available() || credential_key_.empty())
    return 0;
  const auto value = credential_store_->Read(credential_key_ + "/generation");
  if (!value || value->empty()) return 0;
  try {
    size_t consumed = 0;
    const auto generation = std::stoull(*value, &consumed);
    return consumed == value->size() ? generation : 0;
  } catch (...) {
    return 0;
  }
}

bool AccountSession::SetCredentialGeneration(uint64_t generation) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (!credential_store_ || !credential_store_->Available() || credential_key_.empty())
    return false;
  return credential_store_->Write(credential_key_ + "/generation",
                                  std::to_string(generation));
}

bool AccountSession::CredentialClearPending() const {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (!credential_store_ || !credential_store_->Available() || credential_key_.empty())
    return false;
  const auto value = credential_store_->Read(credential_key_ + "/clear-pending");
  return value && *value == "1";
}

bool AccountSession::SetCredentialClearPending(bool pending) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (!credential_store_ || !credential_store_->Available() || credential_key_.empty())
    return false;
  return credential_store_->Write(credential_key_ + "/clear-pending",
                                  pending ? "1" : "0");
}

AccountSnapshot AccountSession::Snapshot() const {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  return snapshot_;
}

bool AccountSession::HasPersistentCredential() const {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  return !refresh_token_.empty();
}

bool AccountSession::HasPendingChallengeFor(const std::string& purpose) const {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  return !challenge_id_.empty() && pending_purpose_ == purpose;
}

bool AccountSession::OwnsHostDevice(const std::string& hostDeviceId) const {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (hostDeviceId.empty()) return false;
  for (const auto& installation : snapshot_.installations) {
    if (std::any_of(installation.hosts.begin(), installation.hosts.end(),
        [&](const AccountHostDevice& host) { return host.id == hostDeviceId; }))
      return true;
  }
  return false;
}

std::string AccountSession::ServiceUrl() const {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  return service_url_;
}

std::string AccountSession::RefreshCredentialForHostService() const {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  return refresh_token_;
}

bool AccountSession::HasHostBinding(const std::string& hostDeviceId) const {
  if (hostDeviceId.empty() || installation_id_.empty()) return false;
  const auto current = std::find_if(snapshot_.installations.begin(),
      snapshot_.installations.end(), [&](const AccountInstallation& item) {
        return item.id == installation_id_;
      });
  if (current == snapshot_.installations.end()) return false;
  return std::any_of(current->hosts.begin(), current->hosts.end(),
      [&](const AccountHostDevice& host) { return host.id == hostDeviceId; });
}

AccountOperationResult AccountSession::SignalAssertionForHost(
    const std::string& hostDeviceId, std::string* assertion) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (!assertion)
    return {false, false, "invalid_argument", "信令账号授权输出无效"};
  assertion->clear();
  if (HasHostBinding(hostDeviceId)) return {true, false, {}, {}};
  if (refresh_token_.empty())
    return {false, false, "authentication_required", "请先登录账号并绑定此设备"};

  nlohmann::json response;
  auto result = AuthenticatedRequest("POST", "/api/auth/signal-assertion",
      nlohmann::json::object(), &response);
  if (!result.ok) return result;
  *assertion = ReadString(response, "assertion");
  if (assertion->empty())
    return {false, false, "signal_assertion_invalid", "账号服务未返回有效的信令授权"};
  return {true, false, {}, {}};
}

AccountOperationResult AccountSession::Request(const std::string& method,
    const std::string& path, const nlohmann::json& body,
    const std::string& bearer, nlohmann::json* response) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (!transport_ || service_url_.empty()) {
    AccountOperationResult failure{false, true, "service_unavailable",
                                   "账号服务地址未配置"};
    SetFailure(failure);
    return failure;
  }
  if (path != "/api/info" && !service_verified_) {
    const auto serviceInfo = transport_->Request(service_url_, "GET", "/api/info", {}, nullptr);
    if (serviceInfo.transportFailure || serviceInfo.status == 0 || serviceInfo.status >= 500) {
      auto failure = HandleFailure(serviceInfo);
      SetFailure(failure);
      return failure;
    }
    const auto capabilities = serviceInfo.body.find("capabilities");
    const auto hasCapability = [&](const char* name) {
      return capabilities != serviceInfo.body.end() && capabilities->is_array() &&
          std::find(capabilities->begin(), capabilities->end(), name) != capabilities->end();
    };
    if (serviceInfo.status != 200 ||
        ReadString(serviceInfo.body, "service") != "crossdesk-account-service" ||
        serviceInfo.body.value("apiVersion", 0) < 2 ||
        !hasCapability("email-register-otp-v1") ||
        !hasCapability("password-login-v1") ||
        !hasCapability("password-reset-otp-v1") ||
        !hasCapability("account-installations-v1") ||
        !hasCapability("short-access-token-v1") ||
        !hasCapability("device-refresh-v1") ||
        !hasCapability("turn-access-v1") ||
        !hasCapability("admin-account-pagination-v1")) {
      AccountOperationResult failure{false, false, "account_service_incompatible",
                                     "账号服务版本不兼容"};
      SetFailure(failure);
      return failure;
    }
    service_verified_ = true;
  }
  auto result = transport_->Request(service_url_, method, path, bearer, body);
  if (result.transportFailure || result.status < 200 || result.status >= 300) {
    auto failure = HandleFailure(result);
    SetFailure(failure);
    return failure;
  }
  if (response) *response = std::move(result.body);
  return {true, false, {}, {}};
}

AccountOperationResult AccountSession::HandleFailure(
    const AccountHttpResponse& response) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (response.transportFailure || response.status == 0) {
    return {false, true, "service_unavailable", "账号服务暂不可用，稍后将自动重试"};
  }
  const auto code = ReadString(response.body, "error");
  const auto message = ReadString(response.body, "message");
  if (response.status >= 500) {
    if (code == "email_delivery_failed") {
      return {false, true, code, "验证码邮件发送失败，请稍后重试"};
    }
    return {false, true, "service_unavailable", "账号服务暂不可用，稍后将自动重试"};
  }
  return {false, false, code.empty() ? "account_request_failed" : code,
          message.empty() ? "账号请求失败" : message};
}

void AccountSession::SetFailure(const AccountOperationResult& result) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  snapshot_.message = result.message;
  snapshot_.errorCode = result.errorCode;
  if (result.transient && !refresh_token_.empty()) {
    snapshot_.status = AccountStatus::OfflineRetry;
    id_connections_allowed_ = access_expires_at_ > NowMilliseconds() &&
                              !installation_id_.empty();
  }
}

AccountOperationResult AccountSession::RequestCode(const std::string& path,
    const std::string& purpose, const std::string& email,
    const std::string& password) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  nlohmann::json body{{"email", email}};
  if (!password.empty()) body["password"] = password;
  nlohmann::json response;
  const auto result = Request("POST", path, body, {}, &response);
  if (!result.ok) return result;
  challenge_id_ = ReadString(response, "challengeId");
  pending_email_ = email;
  pending_purpose_ = purpose;
  if (challenge_id_.empty()) {
    AccountOperationResult failure{false, false, "challenge_invalid",
                                   "服务端未返回验证码挑战"};
    SetFailure(failure);
    return failure;
  }
  snapshot_.status = AccountStatus::AwaitingVerification;
  snapshot_.message = "验证码已发送，请查收邮箱";
  snapshot_.errorCode.clear();
  return {true, false, {}, snapshot_.message};
}

AccountOperationResult AccountSession::RegisterStart(const std::string& email) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  return RequestCode("/api/auth/register/start", "register", email);
}

AccountOperationResult AccountSession::RegisterVerify(const std::string& code,
                                                       const std::string& password) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (pending_purpose_ != "register" || challenge_id_.empty())
    return {false, false, "challenge_invalid", "请先申请注册验证码"};
  if (!IsValidNewPassword(password)) {
    AccountOperationResult failure{false, false, "invalid_password",
        "密码至少 10 个字符，最多 240 字节"};
    SetFailure(failure);
    return failure;
  }
  nlohmann::json response;
  auto result = Request("POST", "/api/auth/register/verify",
      {{"challengeId", challenge_id_}, {"code", code}, {"password", password}},
      {}, &response);
  if (!result.ok) return result;
  challenge_id_.clear();
  pending_purpose_.clear();
  return CompleteAuthentication(response);
}

AccountOperationResult AccountSession::PasswordLogin(
    const std::string& email, const std::string& password) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  nlohmann::json response;
  auto result = Request("POST", "/api/auth/password-login",
      {{"email", email}, {"password", password}}, {}, &response);
  if (!result.ok) return result;
  challenge_id_.clear();
  pending_email_.clear();
  pending_purpose_.clear();
  return CompleteAuthentication(response);
}

AccountOperationResult AccountSession::PasswordResetStart(const std::string& email) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  return RequestCode("/api/auth/password-reset/start", "password-reset", email);
}

AccountOperationResult AccountSession::PasswordResetComplete(
    const std::string& code, const std::string& password) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (pending_purpose_ != "password-reset" || challenge_id_.empty())
    return {false, false, "challenge_invalid", "请先申请找回密码验证码"};
  if (!IsValidNewPassword(password)) {
    AccountOperationResult failure{false, false, "invalid_password",
        "密码至少 10 个字符，最多 240 字节"};
    SetFailure(failure);
    return failure;
  }
  nlohmann::json response;
  auto result = Request("POST", "/api/auth/password-reset/complete",
      {{"challengeId", challenge_id_}, {"code", code}, {"password", password}},
      {}, &response);
  if (!result.ok) return result;
  challenge_id_.clear();
  pending_purpose_.clear();
  ClearSession(AccountStatus::DeviceRevoked, "password_reset",
               "密码已重置，请重新登录并重新绑定此设备");
  return {true, false, {}, snapshot_.message};
}

AccountOperationResult AccountSession::CompleteAuthentication(
    const nlohmann::json& response) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  const auto newRefreshToken = ReadString(response, "refreshToken");
  const auto newAccessToken = ReadString(response, "accessToken");
  if (newRefreshToken.empty() || newAccessToken.empty())
    return {false, false, "session_invalid", "服务端未返回有效登录凭据"};
  const auto oldAccount = snapshot_.user.id;
  const auto user = response.find("user");
  const auto newAccount = user != response.end() && user->is_object()
      ? ReadString(*user, "id") : std::string{};
  if (newAccount.empty()) return {false, false, "session_invalid", "账号资料无效"};
  if (!oldAccount.empty() && oldAccount != newAccount) ClearAccountScopedData();
  refresh_token_ = newRefreshToken;
  access_token_ = newAccessToken;
  access_expires_at_ = response.value("expiresAt", int64_t{0});
  installation_id_ = ReadString(response, "installationId");
  UpdateUser(*user);
  if (!PersistRefreshToken()) {
    ClearSession(AccountStatus::SignedOut, "credential_store_unavailable",
                 "无法将设备授权保存到系统安全凭据存储");
    return {false, false, snapshot_.errorCode, snapshot_.message};
  }
  snapshot_.status = AccountStatus::SignedIn;
  snapshot_.errorCode.clear();
  snapshot_.message.clear();

  if (installation_id_.empty()) {
    auto bound = BindInstallation();
    if (!bound.ok) {
      id_connections_allowed_ = false;
      if (!bound.transient) SetFailure(bound);
      return {true, bound.transient, bound.errorCode, bound.message};
    }
  }
  auto loaded = ReloadAccountData();
  id_connections_allowed_ = !installation_id_.empty() &&
                             access_expires_at_ > NowMilliseconds();
  if (!loaded.ok && !loaded.transient) {
    return {true, false, loaded.errorCode, loaded.message};
  }
  return {true, false, {}, snapshot_.message};
}

AccountOperationResult AccountSession::BindInstallation() {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (!identity_)
    return {false, false, "installation_key_missing", "本机设备签名密钥不可用"};
  const std::string publicKey = identity_->PublicKey();
  nlohmann::json challenge;
  auto result = AuthenticatedRequest("POST", "/api/devices/challenge",
      {{"clientType", "desktop"}, {"name", MachineName()},
       {"platform", PlatformName()}, {"publicKey", publicKey}}, &challenge);
  if (!result.ok) return result;
  const auto transcript = ReadString(challenge, "transcript");
  challenge_id_ = ReadString(challenge, "challengeId");
  if (transcript.empty() || challenge_id_.empty())
    return {false, false, "installation_proof_invalid", "设备绑定挑战无效"};
  nlohmann::json completed;
  result = AuthenticatedRequest("POST", "/api/devices/complete",
      {{"challengeId", challenge_id_}, {"signature", identity_->Sign(transcript)}},
      &completed);
  challenge_id_.clear();
  if (!result.ok) return result;
  const auto installation = completed.find("installation");
  if (installation == completed.end() || !installation->is_object())
    return {false, false, "installation_proof_invalid", "服务端未确认设备绑定"};
  installation_id_ = ReadString(*installation, "installationId");
  if (installation_id_.empty())
    return {false, false, "installation_proof_invalid", "服务端未返回设备标识"};
  return {true, false, {}, {}};
}

AccountOperationResult AccountSession::AuthenticatedRequest(
    const std::string& method, const std::string& path,
    const nlohmann::json& body, nlohmann::json* response) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (refresh_token_.empty())
    return {false, false, "authentication_required", "请先登录账号"};
  auto refreshed = RefreshIfNeeded(NowMilliseconds());
  if (!refreshed.ok) return refreshed;
  auto result = Request(method, path, body, access_token_, response);
  if (result.ok || result.transient || !IsUnauthorizedCode(result.errorCode))
    return result;
  refreshed = RefreshNow();
  if (!refreshed.ok) return refreshed;
  return Request(method, path, body, access_token_, response);
}

AccountOperationResult AccountSession::RefreshIfNeeded(int64_t nowMilliseconds) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (refresh_token_.empty()) return {false, false, "authentication_required", "请先登录账号"};
  if (!access_token_.empty() && access_expires_at_ > nowMilliseconds + 30'000)
    return {true, false, {}, {}};
  return RefreshNow();
}

AccountOperationResult AccountSession::RefreshNow() {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (refresh_token_.empty())
    return {false, false, "authentication_required", "请先登录账号"};
  const std::string previousRefresh = refresh_token_;
  nlohmann::json response;
  auto result = Request("POST", "/api/auth/refresh",
      {{"refreshToken", previousRefresh}}, {}, &response);
  if (!result.ok) {
    if (!result.transient && IsUnauthorizedCode(result.errorCode)) {
      const bool disabled = result.errorCode == "account_unavailable";
      ClearSession(disabled ? AccountStatus::AccountDisabled : AccountStatus::DeviceRevoked,
                   result.errorCode, result.message);
    } else if (result.transient) {
      snapshot_.status = AccountStatus::OfflineRetry;
      id_connections_allowed_ = access_expires_at_ > NowMilliseconds() &&
                                !installation_id_.empty();
    }
    return result;
  }
  const auto nextRefresh = ReadString(response, "refreshToken");
  const auto nextAccess = ReadString(response, "accessToken");
  if (nextRefresh.empty() || nextAccess.empty())
    return {false, true, "session_invalid", "续期响应不完整，稍后将重试"};
  refresh_token_ = nextRefresh;
  if (!PersistRefreshToken()) {
    refresh_token_ = previousRefresh;
    snapshot_.status = AccountStatus::OfflineRetry;
    snapshot_.message = "系统安全凭据存储暂不可用，设备授权仍保留并将重试";
    snapshot_.errorCode = "credential_store_unavailable";
    id_connections_allowed_ = access_expires_at_ > NowMilliseconds() &&
                              !installation_id_.empty();
    return {false, true, snapshot_.errorCode, snapshot_.message};
  }
  access_token_ = nextAccess;
  access_expires_at_ = response.value("expiresAt", int64_t{0});
  installation_id_ = ReadString(response, "installationId");
  if (const auto user = response.find("user"); user != response.end() && user->is_object())
    UpdateUser(*user);
  snapshot_.status = AccountStatus::SignedIn;
  snapshot_.errorCode.clear();
  snapshot_.message.clear();
  id_connections_allowed_ = !installation_id_.empty() &&
                            access_expires_at_ > NowMilliseconds();
  return {true, false, {}, {}};
}

bool AccountSession::PersistRefreshToken() {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (!credential_store_ || !credential_store_->Available() ||
      credential_key_.empty() || !credential_store_->Write(credential_key_, refresh_token_))
    return false;
  return SetCredentialClearPending(false);
}

void AccountSession::ClearAccountScopedData() {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  snapshot_.installations.clear();
  snapshot_.registrationEmails.clear();
  snapshot_.accounts.clear();
  snapshot_.adminPage = 1;
  snapshot_.adminPages = 1;
}

void AccountSession::UpdateUser(const nlohmann::json& user) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  const auto id = ReadString(user, "id");
  if (!snapshot_.user.id.empty() && !id.empty() && snapshot_.user.id != id)
    ClearAccountScopedData();
  snapshot_.user.id = id;
  snapshot_.user.email = ReadString(user, "email");
  snapshot_.user.admin = user.value("admin", false);
}

AccountOperationResult AccountSession::ReloadAccountData() {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (installation_id_.empty() && identity_) {
    auto bound = BindInstallation();
    if (!bound.ok) return bound;
  }
  nlohmann::json me;
  auto result = AuthenticatedRequest("GET", "/api/me", nullptr, &me);
  if (!result.ok) return result;
  const auto user = me.find("user");
  if (user == me.end() || !user->is_object())
    return {false, false, "account_response_invalid", "账号资料响应无效"};
  UpdateUser(*user);
  const auto meInstallation = ReadString(me, "installationId");
  if (!meInstallation.empty()) installation_id_ = meInstallation;
  nlohmann::json directory;
  result = AuthenticatedRequest("GET", "/api/devices", nullptr, &directory);
  if (!result.ok) return result;
  std::vector<AccountInstallation> installations;
  const auto entries = directory.find("installations");
  if (entries != directory.end() && entries->is_array()) {
    for (const auto& entry : *entries) {
      if (!entry.is_object()) continue;
      AccountInstallation item;
      item.id = ReadString(entry, "installationId");
      item.name = ReadString(entry, "name");
      item.platform = ReadString(entry, "platform");
      item.current = entry.value("current", false);
      const auto hosts = entry.find("hosts");
      if (hosts != entry.end() && hosts->is_array()) {
        for (const auto& host : *hosts) {
          if (!host.is_object()) continue;
          item.hosts.push_back({ReadString(host, "id"), host.value("online", false),
              ReadString(host, "platform"), ReadString(host, "clientVersion")});
        }
      }
      installations.push_back(std::move(item));
    }
  }
  snapshot_.installations = std::move(installations);
  snapshot_.status = AccountStatus::SignedIn;
  snapshot_.message.clear();
  snapshot_.errorCode.clear();
  id_connections_allowed_ = !installation_id_.empty() &&
                            access_expires_at_ > NowMilliseconds();
  return {true, false, {}, {}};
}

AccountOperationResult AccountSession::LinkHostDevice(const std::string& hostDeviceId) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (installation_id_.empty())
    return {false, false, "installation_session_required", "本机尚未完成账号设备绑定"};
  nlohmann::json response;
  auto result = AuthenticatedRequest("POST",
      "/api/devices/" + installation_id_ + "/host-links",
      {{"hostDeviceId", hostDeviceId}}, &response);
  if (result.ok) return ReloadAccountData();
  return result;
}

AccountOperationResult AccountSession::RemoveInstallation(
    const std::string& installationId) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  nlohmann::json response;
  auto result = AuthenticatedRequest("DELETE", "/api/devices/" + installationId,
                                    nullptr, &response);
  if (!result.ok) return result;
  if (installationId == installation_id_) {
    ClearSession(AccountStatus::DeviceRevoked, "installation_revoked",
                 "此设备授权已撤销，请重新登录");
    return {true, false, {}, snapshot_.message};
  }
  return ReloadAccountData();
}

AccountOperationResult AccountSession::Logout() {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (!refresh_token_.empty()) {
    nlohmann::json ignored;
    AuthenticatedRequest("POST", "/api/auth/logout", nullptr, &ignored);
  }
  ClearSession(AccountStatus::SignedOut, {}, "已退出账号");
  return {true, false, {}, snapshot_.message};
}

void AccountSession::ClearSession(AccountStatus status, const std::string& code,
                                  const std::string& message) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  if (credential_store_ && !credential_key_.empty()) {
    credential_store_->Remove(credential_key_);
    SetCredentialClearPending(true);
  }
  if (!refresh_token_.empty()) OPENSSL_cleanse(refresh_token_.data(), refresh_token_.size());
  if (!access_token_.empty()) OPENSSL_cleanse(access_token_.data(), access_token_.size());
  refresh_token_.clear();
  access_token_.clear();
  access_expires_at_ = 0;
  installation_id_.clear();
  challenge_id_.clear();
  pending_email_.clear();
  pending_purpose_.clear();
  previous_account_id_.clear();
  ClearAccountScopedData();
  snapshot_.user = {};
  snapshot_.status = status;
  snapshot_.errorCode = code;
  snapshot_.message = message;
  id_connections_allowed_ = false;
}

AccountOperationResult AccountSession::AddRegistrationEmail(const std::string& email) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  nlohmann::json response;
  auto result = AuthenticatedRequest("POST", "/api/admin/registration-emails",
                                    {{"email", email}}, &response);
  if (!result.ok) return result;
  snapshot_.registrationEmails.clear();
  if (const auto emails = response.find("emails"); emails != response.end() && emails->is_array())
    for (const auto& value : *emails) {
      const auto address = value.is_string() ? value.get<std::string>() : ReadString(value, "email");
      if (!address.empty()) snapshot_.registrationEmails.push_back(address);
    }
  return {true, false, {}, "白名单已更新"};
}

AccountOperationResult AccountSession::RemoveRegistrationEmail(const std::string& email) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  nlohmann::json response;
  auto result = AuthenticatedRequest("DELETE", "/api/admin/registration-emails",
                                    {{"email", email}}, &response);
  if (!result.ok) return result;
  snapshot_.registrationEmails.clear();
  if (const auto emails = response.find("emails"); emails != response.end() && emails->is_array())
    for (const auto& value : *emails) {
      const auto address = value.is_string() ? value.get<std::string>() : ReadString(value, "email");
      if (!address.empty()) snapshot_.registrationEmails.push_back(address);
    }
  return {true, false, {}, "白名单已更新"};
}

AccountOperationResult AccountSession::LoadAdminPage(int page) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  page = std::max(1, page);
  nlohmann::json whitelist;
  auto result = AuthenticatedRequest("GET", "/api/admin/registration-emails",
                                    nullptr, &whitelist);
  if (!result.ok) return result;
  std::vector<std::string> emails;
  if (const auto values = whitelist.find("emails"); values != whitelist.end() && values->is_array())
    for (const auto& value : *values) {
      const auto address = value.is_string() ? value.get<std::string>() : ReadString(value, "email");
      if (!address.empty()) emails.push_back(address);
    }
  nlohmann::json response;
  result = AuthenticatedRequest("GET", "/api/admin/accounts?page=" +
      std::to_string(page) + "&pageSize=20", nullptr, &response);
  if (!result.ok) return result;
  snapshot_.registrationEmails = std::move(emails);
  snapshot_.accounts.clear();
  const auto rows = response.find("accounts");
  if (rows != response.end() && rows->is_array()) {
    for (const auto& row : *rows) {
      if (!row.is_object()) continue;
      snapshot_.accounts.push_back({ReadString(row, "accountId"),
          ReadString(row, "email"), row.value("disabled", false),
          row.value("turnAccess", false), row.value("installationCount", 0)});
    }
  }
  snapshot_.adminPage = response.value("page", page);
  snapshot_.adminPages = std::max(1, response.value("pages", 1));
  return {true, false, {}, {}};
}

AccountOperationResult AccountSession::SetTurnAccess(const std::string& accountId,
                                                       bool enabled) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  nlohmann::json response;
  auto result = AuthenticatedRequest("PUT",
      "/api/admin/accounts/" + accountId + "/turn-access",
      {{"enabled", enabled}}, &response);
  if (!result.ok) return result;
  return LoadAdminPage(snapshot_.adminPage);
}

AccountOperationResult AccountSession::DisableAccount(const std::string& accountId) {
  std::lock_guard<std::recursive_mutex> lock(operation_mutex_);
  nlohmann::json response;
  auto result = AuthenticatedRequest("POST",
      "/api/admin/accounts/" + accountId + "/disable", nullptr, &response);
  if (!result.ok) return result;
  return LoadAdminPage(snapshot_.adminPage);
}

}  // namespace crossdesk
