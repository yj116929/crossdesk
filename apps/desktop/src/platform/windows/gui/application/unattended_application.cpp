#include "application/gui_application.h"

#include <Windows.h>
#include <SDL3/SDL.h>

#include "rd_log.h"
#include "unattended_config.h"
#include "shared_identity.h"
#include "platform/windows/winrt_apartment.h"

namespace crossdesk {

int GuiApplication::RunUnattended(void* stop_event, void* heartbeat) {
  if (!stop_event || !IsLocalSystemProcess() ||
      !RepairUnattendedDirectory(false) ||
      (!IsUnattendedEnabled() && !SharedHostIdentity::GuiPresent()))
    return 1;
  unattended_host_ = true;
  DWORD session = 0;
  if (!ProcessIdToSessionId(GetCurrentProcessId(), &session) || session == 0)
    return 1;

  path_manager_ = std::make_unique<PathManager>("CrossDesk");
  std::string identity_error;
  shared_identity_ = SharedHostIdentity::AcquireHost(identity_error);
  if (!shared_identity_) {
    LOG_ERROR("Cannot acquire the unattended host identity: {}", identity_error);
    return 1;
  }
  cache_path_ = shared_identity_->CachePath().string();
  const auto log_directory = UnattendedLogPath();
  if (log_directory.empty()) return 1;
  exec_log_path_ = log_directory.string();
  dll_log_path_ = exec_log_path_;
  InitializeLogger();
  LOG_INFO("Unattended host initialized in session {}", session);
  // Reconnect starts WGC on this main thread, whereas the first unlock can
  // start it on the capture recovery thread. Both need their own WinRT scope.
  ScopedWinRtApartment apartment;
  if (!apartment.ready()) return 1;
  config_center_ = std::make_unique<ConfigCenter>(cache_path_ + "/config.ini");
  InitializeTrustedDevices(shared_identity_->TrustedDevicesPath());
  if (config_center_->SetPrivacyScreen(false) != 0 ||
      config_center_->SetSaveRemotePreviews(false) != 0)
    return 1;
  if (!InitializeSettings()) return 1;
  if (!InitializeAccountSession()) return 1;
  account_had_persistent_credential_ = account_session_.HasPersistentCredential();
  unattended_account_credential_generation_ = account_session_.CredentialGeneration();

  // The transport and device controllers do not need a Slint window, an SDL
  // video driver, a tray icon, or a logged-in user's audio/clipboard session.
  if (!SDL_Init(SDL_INIT_EVENTS)) return 1;
  devices_.Initialize();
  local_host_ = std::make_shared<LocalHostChannel>(true);
  ULONGLONG next_heartbeat = 0;
  ULONGLONG next_status_check = 0;
  ULONGLONG next_status_heartbeat = 0;
  bool published_online = false;
  std::string published_identity;
  ULONGLONG next_peer_attempt = 0;
  ULONGLONG next_account_refresh = 0;
  std::future<AccountOperationResult> account_refresh;
  std::string last_reported_refresh_token;
  std::string last_reported_account_id;
  while (WaitForSingleObject(stop_event, 16) == WAIT_TIMEOUT) {
    HandleSessionCleanup();
    HandlePasswordChangeResult();
    HandleCredentialRecovery();
    TickLocalHost();
    const auto now = GetTickCount64();
    if (account_refresh.valid() &&
        account_refresh.wait_for(std::chrono::milliseconds(0)) ==
            std::future_status::ready) {
      AccountOperationResult refreshed;
      try {
        refreshed = account_refresh.get();
      } catch (const std::exception&) {
        refreshed = {false, true, "service_unavailable", {}};
      }
      if (refreshed.ok && local_gui_ready_ &&
          account_session_.HasPersistentCredential()) {
        const auto refreshToken = account_session_.RefreshCredentialForHostService();
        if (refreshToken != last_reported_refresh_token) {
          local_host_->Send({{"op", "account_credentials_result"},
              {"service_url", account_session_.ServiceUrl()},
              {"account_id", account_session_.Snapshot().user.id},
              {"generation", unattended_account_credential_generation_},
              {"refresh_token", refreshToken}});
          last_reported_refresh_token = refreshToken;
          last_reported_account_id = account_session_.Snapshot().user.id;
        }
      } else if (!refreshed.ok && !refreshed.transient &&
                 (refreshed.errorCode == "refresh_revoked" ||
                  refreshed.errorCode == "refresh_invalid" ||
                  refreshed.errorCode == "refresh_replayed" ||
                  refreshed.errorCode == "account_unavailable" ||
                  refreshed.errorCode == "installation_revoked") &&
                 local_gui_ready_) {
        unattended_account_credential_revoked_ = true;
        local_host_->Send({{"op", "account_credentials_revoked"},
            {"service_url", account_session_.ServiceUrl()},
            {"account_id", last_reported_account_id},
            {"generation", unattended_account_credential_generation_}});
        last_reported_refresh_token.clear();
      }
      next_account_refresh = now + 60'000;
    }
    if (!account_refresh.valid()) {
      if (unattended_account_session_changed_) {
        InitializeAccountSession();
        account_had_persistent_credential_ = account_session_.HasPersistentCredential();
        unattended_account_credential_generation_ = account_session_.CredentialGeneration();
        last_reported_refresh_token.clear();
        next_account_refresh = 0;
        unattended_account_session_changed_ = false;
      }
      if (unattended_account_credential_clear_pending_) {
        account_session_.ClearPersistentCredential();
        unattended_account_credential_clear_pending_ = false;
        unattended_account_credential_revoked_ = false;
        unattended_account_credential_update_.clear();
        last_reported_refresh_token.clear();
        last_reported_account_id.clear();
      } else if (!unattended_account_credential_update_.empty()) {
        account_session_.AdoptPersistentCredential(
            unattended_account_credential_update_);
        unattended_account_credential_revoked_ = false;
        unattended_account_credential_update_.clear();
        next_account_refresh = 0;
      }
      if (unattended_account_credential_clear_ack_pending_ && local_gui_ready_ &&
          local_host_->Send({{"op", "account_credentials_clear_ack"},
              {"service_url", unattended_account_credential_clear_ack_url_},
              {"generation", unattended_account_credential_clear_ack_generation_}})) {
        unattended_account_credential_clear_ack_pending_ = false;
        unattended_account_credential_clear_ack_url_.clear();
      }
      if (unattended_account_credential_read_pending_) {
        unattended_account_credential_read_pending_ = false;
        if (account_session_.HasPersistentCredential()) {
          const auto refreshToken = account_session_.RefreshCredentialForHostService();
          local_host_->Send({{"op", "account_credentials_result"},
              {"service_url", account_session_.ServiceUrl()},
              {"account_id", account_session_.Snapshot().user.id},
              {"generation", unattended_account_credential_generation_},
              {"refresh_token", refreshToken}});
          last_reported_refresh_token = refreshToken;
          last_reported_account_id = account_session_.Snapshot().user.id;
        } else if (local_gui_ready_) {
          if (unattended_account_credential_revoked_) {
            local_host_->Send({{"op", "account_credentials_revoked"},
                {"service_url", account_session_.ServiceUrl()},
                {"account_id", last_reported_account_id},
                {"generation", unattended_account_credential_generation_}});
          } else {
            local_host_->Send({{"op", "account_credentials_missing"},
                {"service_url", account_session_.ServiceUrl()},
                {"generation", unattended_account_credential_generation_}});
          }
        }
      }
      if (account_session_.HasPersistentCredential() && now >= next_account_refresh) {
        next_account_refresh = now + 60'000;
        account_refresh = std::async(std::launch::async, [this] {
          const auto current = std::chrono::duration_cast<std::chrono::milliseconds>(
              std::chrono::system_clock::now().time_since_epoch()).count();
          return account_session_.RefreshIfNeeded(current);
        });
      }
    }
    if (!peer_ && now >= next_peer_attempt) {
      next_peer_attempt = now + 3000;
      if (CreateConnectionPeer() != 0) CloseConnectionPeer();
    }
    TickControllerTrust();
    // The GUI owns presence/announcement subscriptions on this transport.
    // Publishing an empty headless subscription would replace its device list.
    HandleScreenLock();
    HandleWindowsServiceIntegration();
    devices_.UpdateInteractions();
    ShareLocalCursorState();
    if (heartbeat && now >= next_heartbeat) {
      SetEvent(heartbeat);
      next_heartbeat = now + 1000;
    }
    if (now >= next_status_check) {
      next_status_check = now + 250;
      const bool online = signal_connected_.load();
      const auto identity = settings_.ActiveIdentity();
      if (now >= next_status_heartbeat || online != published_online ||
          identity != published_identity) {
        std::string diagnostic;
        if (WriteUnattendedStatus(identity, online, session, &diagnostic)) {
          published_online = online;
          published_identity = identity;
          // The CLI expires samples at ten seconds and also checks the PID.
          next_status_heartbeat = now + 5000;
          if (!diagnostic.empty())
            LOG_WARN("Repaired machine identity directory permissions: {}", diagnostic);
        } else {
          next_status_check = now + 1000;
          LOG_WARN("Could not publish unattended host status: {}", diagnostic);
        }
      }
    }
    // Pump native device messages without constructing an application window.
    MSG message{};
    for (unsigned count = 0;
         count < 64 && PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE); ++count) {
      TranslateMessage(&message);
      DispatchMessageW(&message);
    }
  }

  // Quiesce network callbacks before destroying the controllers they use.
  remote_input_.Stop();
  CloseAllRemoteSessions();
  WaitForSessionCleanup();
  local_host_.reset();
  keyboard_.ReleaseAllRemotePressedKeys("unattended_host_exit");
  devices_.DestroyDevices();
  devices_.DestroyFactories();
  privacy_.Shutdown();
  HandleScreenLock();
  WriteUnattendedStatus(settings_.ActiveIdentity(), false, session);
  SDL_Quit();
  return 0;
}
}  // namespace crossdesk
