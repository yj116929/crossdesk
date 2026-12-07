#include "runtime/account_session.h"

#include <openssl/sha.h>

#include <array>
#include <cstdio>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <wincred.h>
#elif defined(__APPLE__)
#include <Security/Security.h>
#elif defined(__linux__)
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#endif

namespace crossdesk {
namespace {

std::string Hex(const unsigned char* bytes, size_t count) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string result;
  result.reserve(count * 2);
  for (size_t index = 0; index < count; ++index) {
    result.push_back(digits[bytes[index] >> 4]);
    result.push_back(digits[bytes[index] & 0x0f]);
  }
  return result;
}

#ifdef _WIN32
std::wstring Wide(const std::string& value) {
  if (value.empty()) return {};
  const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
      value.data(), static_cast<int>(value.size()), nullptr, 0);
  if (size <= 0) return {};
  std::wstring result(static_cast<size_t>(size), L'\0');
  if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
          static_cast<int>(value.size()), result.data(), size) != size)
    return {};
  return result;
}

class SystemCredentialStore final : public AccountCredentialStore {
 public:
  bool Available() const override { return true; }
  std::optional<std::string> Read(const std::string& key) override {
    const auto target = Wide(key);
    if (target.empty()) return std::nullopt;
    PCREDENTIALW credential = nullptr;
    if (!CredReadW(target.c_str(), CRED_TYPE_GENERIC, 0, &credential))
      return std::nullopt;
    std::string result(static_cast<const char*>(credential->CredentialBlob),
                       credential->CredentialBlobSize);
    CredFree(credential);
    return result;
  }
  bool Write(const std::string& key, const std::string& value) override {
    const auto target = Wide(key);
    if (target.empty() || value.empty() || value.size() > CRED_MAX_CREDENTIAL_BLOB_SIZE)
      return false;
    CREDENTIALW credential{};
    credential.Type = CRED_TYPE_GENERIC;
    credential.TargetName = const_cast<wchar_t*>(target.c_str());
    credential.CredentialBlobSize = static_cast<DWORD>(value.size());
    credential.CredentialBlob = reinterpret_cast<LPBYTE>(const_cast<char*>(value.data()));
    credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
    credential.UserName = const_cast<wchar_t*>(L"CrossDesk account refresh");
    return CredWriteW(&credential, 0) != FALSE;
  }
  bool Remove(const std::string& key) override {
    const auto target = Wide(key);
    return !target.empty() &&
        (CredDeleteW(target.c_str(), CRED_TYPE_GENERIC, 0) ||
         GetLastError() == ERROR_NOT_FOUND);
  }
};
#elif defined(__APPLE__)
class SystemCredentialStore final : public AccountCredentialStore {
 public:
  bool Available() const override { return true; }
  std::optional<std::string> Read(const std::string& key) override {
    CFStringRef service = CFSTR("cn.crossdesk.desktop.account");
    CFStringRef account = String(key);
    if (!account) return std::nullopt;
    const void* keys[] = {kSecClass, kSecAttrService, kSecAttrAccount,
                          kSecReturnData, kSecMatchLimit};
    const void* values[] = {kSecClassGenericPassword, service, account,
                            kCFBooleanTrue, kSecMatchLimitOne};
    CFDictionaryRef query = CFDictionaryCreate(kCFAllocatorDefault, keys, values,
        5, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFRelease(account);
    CFTypeRef result = nullptr;
    const OSStatus status = SecItemCopyMatching(query, &result);
    CFRelease(query);
    if (status != errSecSuccess || !result) {
      if (status != errSecItemNotFound)
        std::fprintf(stderr, "macOS account keychain read failed; status=%d\n",
                     static_cast<int>(status));
      return std::nullopt;
    }
    CFDataRef data = static_cast<CFDataRef>(result);
    std::string text(reinterpret_cast<const char*>(CFDataGetBytePtr(data)),
                     static_cast<size_t>(CFDataGetLength(data)));
    CFRelease(result);
    return text;
  }
  bool Write(const std::string& key, const std::string& value) override {
    CFStringRef account = String(key);
    if (!account || value.empty()) return false;
    CFDataRef data = CFDataCreate(kCFAllocatorDefault,
        reinterpret_cast<const UInt8*>(value.data()), static_cast<CFIndex>(value.size()));
    const void* queryKeys[] = {kSecClass, kSecAttrService, kSecAttrAccount};
    const void* queryValues[] = {kSecClassGenericPassword,
        CFSTR("cn.crossdesk.desktop.account"), account};
    CFDictionaryRef query = CFDictionaryCreate(kCFAllocatorDefault, queryKeys,
        queryValues, 3, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    const void* addKeys[] = {kSecClass, kSecAttrService, kSecAttrAccount,
                             kSecValueData, kSecAttrAccessible};
    const void* addValues[] = {kSecClassGenericPassword,
        CFSTR("cn.crossdesk.desktop.account"), account, data,
        kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly};
    CFDictionaryRef attributes = CFDictionaryCreate(kCFAllocatorDefault,
        addKeys, addValues, 5, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    OSStatus status = SecItemUpdate(query, attributes);
    if (status == errSecItemNotFound) status = SecItemAdd(attributes, nullptr);
    CFRelease(attributes);
    CFRelease(query);
    CFRelease(data);
    CFRelease(account);
    if (status != errSecSuccess)
      std::fprintf(stderr, "macOS account keychain write failed; status=%d\n",
                   static_cast<int>(status));
    return status == errSecSuccess;
  }
  bool Remove(const std::string& key) override {
    CFStringRef account = String(key);
    if (!account) return false;
    const void* keys[] = {kSecClass, kSecAttrService, kSecAttrAccount};
    const void* values[] = {kSecClassGenericPassword,
        CFSTR("cn.crossdesk.desktop.account"), account};
    CFDictionaryRef query = CFDictionaryCreate(kCFAllocatorDefault, keys,
        values, 3, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    CFRelease(account);
    const OSStatus status = SecItemDelete(query);
    CFRelease(query);
    return status == errSecSuccess || status == errSecItemNotFound;
  }

 private:
  static CFStringRef String(const std::string& value) {
    return CFStringCreateWithBytes(kCFAllocatorDefault,
        reinterpret_cast<const UInt8*>(value.data()),
        static_cast<CFIndex>(value.size()), kCFStringEncodingUTF8, false);
  }
};
#elif defined(__linux__)
struct ProcessResult {
  bool launched = false;
  int status = -1;
  std::string output;
};

ProcessResult RunSecretTool(const std::vector<std::string>& arguments,
                            const std::string& input = {}) {
  int outputPipe[2] = {-1, -1};
  int inputPipe[2] = {-1, -1};
  if (pipe(outputPipe) != 0) return {};
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, inputPipe) != 0) {
    close(outputPipe[0]);
    close(outputPipe[1]);
    return {};
  }
  const pid_t child = fork();
  if (child < 0) {
    close(outputPipe[0]); close(outputPipe[1]);
    close(inputPipe[0]); close(inputPipe[1]);
    return {};
  }
  if (child == 0) {
    dup2(inputPipe[0], STDIN_FILENO);
    dup2(outputPipe[1], STDOUT_FILENO);
    const int nullOutput = open("/dev/null", O_WRONLY);
    if (nullOutput >= 0) dup2(nullOutput, STDERR_FILENO);
    close(outputPipe[0]); close(outputPipe[1]);
    close(inputPipe[0]); close(inputPipe[1]);
    std::vector<char*> argv;
    argv.reserve(arguments.size() + 2);
    argv.push_back(const_cast<char*>("secret-tool"));
    for (const auto& argument : arguments)
      argv.push_back(const_cast<char*>(argument.c_str()));
    argv.push_back(nullptr);
    execvp(argv[0], argv.data());
    _exit(127);
  }
  close(outputPipe[1]);
  close(inputPipe[0]);
  size_t written = 0;
  while (written < input.size()) {
    const ssize_t count = send(inputPipe[1], input.data() + written,
                               input.size() - written, MSG_NOSIGNAL);
    if (count < 0) {
      if (errno == EINTR) continue;
      break;
    }
    written += static_cast<size_t>(count);
  }
  close(inputPipe[1]);
  ProcessResult result;
  std::array<char, 512> buffer{};
  for (;;) {
    const ssize_t count = read(outputPipe[0], buffer.data(), buffer.size());
    if (count > 0) result.output.append(buffer.data(), static_cast<size_t>(count));
    else if (count < 0 && errno == EINTR) continue;
    else break;
  }
  close(outputPipe[0]);
  int status = 0;
  if (waitpid(child, &status, 0) == child) {
    result.launched = true;
    result.status = WIFEXITED(status) ? WEXITSTATUS(status) : 128;
  }
  return result;
}

class SystemCredentialStore final : public AccountCredentialStore {
 public:
  bool Available() const override {
    const auto result = RunSecretTool({"--help"});
    return result.launched && result.status == 0;
  }
  std::optional<std::string> Read(const std::string& key) override {
    const auto result = RunSecretTool({"lookup", "application", "crossdesk",
                                       "account", key});
    if (!result.launched || result.status != 0) return std::nullopt;
    std::string value = result.output;
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r'))
      value.pop_back();
    return value;
  }
  bool Write(const std::string& key, const std::string& value) override {
    if (value.empty()) return false;
    const auto result = RunSecretTool({"store", "--label=CrossDesk account",
        "application", "crossdesk", "account", key}, value + "\n");
    return result.launched && result.status == 0;
  }
  bool Remove(const std::string& key) override {
    const auto result = RunSecretTool({"clear", "application", "crossdesk",
                                       "account", key});
    return result.launched && result.status == 0;
  }
};
#else
class SystemCredentialStore final : public AccountCredentialStore {
 public:
  bool Available() const override { return false; }
  std::optional<std::string> Read(const std::string&) override { return std::nullopt; }
  bool Write(const std::string&, const std::string&) override { return false; }
  bool Remove(const std::string&) override { return false; }
};
#endif

}  // namespace

std::unique_ptr<AccountCredentialStore> CreateSystemAccountCredentialStore() {
  return std::make_unique<SystemCredentialStore>();
}

std::string AccountCredentialKey(const std::string& serviceUrl) {
  std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
  SHA256(reinterpret_cast<const unsigned char*>(serviceUrl.data()),
         serviceUrl.size(), digest.data());
#ifdef _WIN32
  return "CrossDesk/Account/" + Hex(digest.data(), digest.size());
#else
  return Hex(digest.data(), digest.size());
#endif
}

}  // namespace crossdesk
