/*
 * @Author: DI JUNKUN
 * @Date: 2026-10-09
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _SIGNAL_SERVER_SETTINGS_H_
#define _SIGNAL_SERVER_SETTINGS_H_

#include <tuple>

#include "config_center.h"

namespace crossdesk {

// Include the identity namespace and configured endpoint in peer identity so
// changing the server re-establishes the signaling connection.
inline auto GetSignalServerSettings(const ConfigCenter& config) {
  return std::make_tuple(
      true,
      config.GetSignalServerHost(),
      config.GetSignalServerPort());
}

}  // namespace crossdesk

#endif
