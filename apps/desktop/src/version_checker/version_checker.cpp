/*
 * @Author: DI JUNKUN
 * @Date: 2025-11-11
 * Copyright (c) 2025 by DI JUNKUN, All Rights Reserved.
 */

#include "version_checker.h"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "rd_log.h"
#include "linux_update_download.h"
#ifndef __OHOS__
#include "updater/update_core.h"
#include "updater/update_platform.h"
#endif

#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

namespace crossdesk {

namespace {

void LogHttpError(const httplib::Result& result) {
  LOG_WARN("Failed to fetch GitHub release metadata: error={}, message={}",
           static_cast<int>(result.error()), httplib::to_string(result.error()));
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
  LOG_WARN("GitHub release metadata SSL error={}, OpenSSL error={}", result.ssl_error(),
           result.ssl_openssl_error());
#endif
}

#if defined(CPPHTTPLIB_OPENSSL_SUPPORT) && defined(__linux__)
bool PathExists(const std::string& path) {
  if (path.empty()) {
    return false;
  }

  std::error_code ec;
  return std::filesystem::exists(path, ec);
}

std::string GetEnvPathIfExists(const char* key) {
  const char* value = std::getenv(key);
  if (!value) {
    return "";
  }

  const std::string path = value;
  return PathExists(path) ? path : "";
}

std::string FindFirstExistingPath(
    const std::vector<std::string>& candidates) {
  for (const auto& candidate : candidates) {
    if (PathExists(candidate)) {
      return candidate;
    }
  }
  return "";
}

void ConfigureLinuxCaCerts(httplib::Client* cli) {
  const std::string ca_file = [&]() {
    const std::string env_path = GetEnvPathIfExists("SSL_CERT_FILE");
    if (!env_path.empty()) {
      return env_path;
    }

    return FindFirstExistingPath({
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    });
  }();

  const std::string ca_dir = [&]() {
    const std::string env_path = GetEnvPathIfExists("SSL_CERT_DIR");
    if (!env_path.empty()) {
      return env_path;
    }

    return FindFirstExistingPath({
        "/etc/ssl/certs",
        "/etc/pki/tls/certs",
        "/etc/openssl/certs",
    });
  }();

  if (ca_file.empty() && ca_dir.empty()) {
    LOG_WARN("No Linux CA bundle found for GitHub release metadata request; relying on OpenSSL defaults");
    return;
  }

  cli->set_ca_cert_path(ca_file, ca_dir);
  LOG_DEBUG("Configured GitHub release metadata TLS CA bundle: file={}, dir={}",
            ca_file.empty() ? "<none>" : ca_file,
            ca_dir.empty() ? "<none>" : ca_dir);
}
#endif

}  // namespace

std::optional<VersionInfo> CheckUpdate() {
  httplib::Client cli("https://api.github.com");

  cli.set_connection_timeout(5);
  cli.set_read_timeout(5);
  cli.set_write_timeout(5);
  cli.set_max_timeout(15000);
  cli.set_follow_location(true);

#if defined(CPPHTTPLIB_OPENSSL_SUPPORT) && defined(__linux__)
  ConfigureLinuxCaCerts(&cli);
#endif

  httplib::Headers headers = {
      {"Accept", "application/vnd.github+json"},
      {"X-GitHub-Api-Version", "2022-11-28"},
      {"User-Agent", "PerchDesk"},
  };
  auto res = cli.Get("/repos/yj116929/crossdesk/releases/latest", headers);
  if (res) {
    if (res->status == 200) {
      try {
        const auto release = nlohmann::json::parse(res->body);
        if (!release.is_object() || release.value("draft", true) ||
            release.value("prerelease", true)) {
          return std::nullopt;
        }
        auto version_tag = release.value("tag_name", "");
        if (version_tag.compare(0, 4, "ios-") == 0 ||
            version_tag.compare(0, 8, "android-") == 0) {
          version_tag.erase(0, version_tag.find('-') + 1);
        }
        if (!version_tag.empty() && (version_tag.front() == 'v' || version_tag.front() == 'V')) {
          version_tag.erase(version_tag.begin());
        }
        const auto published_at = release.value("published_at", "");
        auto info = ParseVersionInfo(nlohmann::json{
            {"version", version_tag},
            {"releaseName", release.value("name", "")},
            {"releaseNotes", release.value("body", "")},
            {"releaseDate", published_at.size() >= 10 ? published_at.substr(0, 10) : ""},
        });
        if (info) {
#if defined(__linux__) && !defined(__OHOS__)
          std::string architecture;
#if defined(__x86_64__)
          architecture = "amd64";
#elif defined(__aarch64__)
          architecture = "arm64";
#endif
          std::error_code error;
          const auto executable = std::filesystem::read_symlink("/proc/self/exe", error);
          info->download_url = LinuxUpdateDownloadUrl(
              release, *info, architecture,
              error ? std::filesystem::path{} : executable.parent_path());
#endif
#ifndef __OHOS__
          const auto platform = updater::PlatformKey(updater::ExecutablePath(),
#if CROSSDESK_PORTABLE
                                                     true
#else
                                                     false
#endif
          );
          if (platform != "linux-amd64" && platform != "linux-arm64" &&
              !platform.empty()) {
            std::string filename;
            if (platform == "windows-x64") filename = "crossdesk-win-x64-v" + info->version + ".exe";
            else if (platform == "windows-x64-portable") filename = "crossdesk-win-x64-portable-v" + info->version + ".zip";
            else if (platform == "macos-x64" || platform == "macos-arm64")
              filename = "crossdesk-" + platform + "-v" + info->version + ".pkg";
            const auto assets = release.value("assets", nlohmann::json::array());
            for (const auto& asset : assets) {
              if (filename.empty() || asset.value("name", "") != filename) continue;
              const auto url = asset.value("browser_download_url", "");
              constexpr std::string_view prefix =
                  "https://github.com/yj116929/crossdesk/releases/download/";
              if (url.compare(0, prefix.size(), prefix) == 0)
                info->download_url = url;
              break;
            }
          }
#endif
          LOG_INFO("Fetched GitHub release: version={}, releaseDate={}, patch={}",
                   info->version, info->release_date, info->patch);
        } else {
          LOG_WARN("GitHub release does not contain a valid version");
        }
        return info;
      } catch (const std::exception& e) {
        LOG_WARN("Failed to parse GitHub release metadata: {}", e.what());
        return std::nullopt;
      }
    } else {
      LOG_WARN("Failed to fetch GitHub release metadata: HTTP status={}", res->status);
      return std::nullopt;
    }
  } else {
    LogHttpError(res);
    return std::nullopt;
  }
}

}  // namespace crossdesk
