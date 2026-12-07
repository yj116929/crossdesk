#include "linux_update_download.h"

#include <fstream>
#include <nlohmann/json.hpp>

namespace crossdesk {

std::string LinuxUpdateDownloadUrl(const nlohmann::json& manifest,
                                   const VersionInfo& latest,
                                   const std::string& architecture,
                                   const std::filesystem::path& executable_dir) {
  const std::string fallback = "https://github.com/yj116929/crossdesk/releases";
  if ((architecture != "amd64" && architecture != "arm64") ||
      executable_dir.empty()) {
    return fallback;
  }

  std::string package_name = "crossdesk";
  const auto marker = executable_dir / "package-name";
  std::error_code error;
  const bool has_marker = std::filesystem::exists(marker, error);
  if (error) return fallback;
  if (has_marker) {
    std::ifstream file(marker);
    if (!std::getline(file, package_name)) return fallback;
  }
  std::string key = "linux-" + architecture;
  if (package_name == "crossdesk-virtual-desktop-xfce") {
    key += "-virtual-desktop-xfce";
  } else if (package_name != "crossdesk") {
    return fallback;
  }

  try {
    const std::string filename = package_name + "-linux-" + architecture +
                                 "-v" + latest.version + ".deb";
    for (const auto& asset : manifest.at("assets")) {
      if (asset.value("name", "") != filename) continue;
      const std::string url = asset.value("browser_download_url", "");
      constexpr std::string_view prefix =
          "https://github.com/yj116929/crossdesk/releases/download/";
      if (url.compare(0, prefix.size(), prefix) == 0) return url;
    }
  } catch (const nlohmann::json::exception&) {
  }
  return fallback;
}

}  // namespace crossdesk
