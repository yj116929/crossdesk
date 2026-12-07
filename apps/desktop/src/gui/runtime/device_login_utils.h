#ifndef CROSSDESK_DEVICE_LOGIN_UTILS_H_
#define CROSSDESK_DEVICE_LOGIN_UTILS_H_

#include <openssl/crypto.h>

#include <nlohmann/json.hpp>

namespace crossdesk::device_login_detail {

inline void RemoveAccountAssertion(nlohmann::json& request) {
  if (!request.is_object()) return;
  const auto assertion = request.find("account_assertion");
  if (assertion != request.end() && assertion->is_string()) {
    auto& value = assertion->get_ref<std::string&>();
    OPENSSL_cleanse(value.data(), value.size());
  }
  request.erase("account_assertion");
}

}  // namespace crossdesk::device_login_detail

#endif
