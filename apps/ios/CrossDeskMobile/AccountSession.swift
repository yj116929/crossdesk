import Foundation
import Security
import UIKit

struct MobileAccountUser: Equatable {
    let id: String
    let email: String
    let admin: Bool
}

struct MobileAccountFailure: LocalizedError {
    let code: String
    let message: String
    let status: Int
    var errorDescription: String? { message }
}

/// Shared API/session semantics for iOS and iPadOS. Access tokens stay in memory.
final class MobileAccountSession {
    private let lock = NSRecursiveLock()
    private(set) var serviceURL = ""
    private(set) var user: MobileAccountUser?
    private(set) var installationID = ""
    private(set) var accessToken = ""
    private var refreshToken = ""
    private var expiresAt: Int64 = 0
    private var challengeID = ""
    private var challengePurpose = ""
    private var pendingEmail = ""
    private var eventID: Int64 = 0
    private(set) var devices: [[String: Any]] = []
    private(set) var registrationEmails: [String] = []
    private(set) var accounts: [[String: Any]] = []
    private(set) var adminPage = 1
    private(set) var adminPages = 1
    private(set) var relayAvailable = false
    var onChange: (() -> Void)?
    var onRevoked: (() -> Void)?

    var signedIn: Bool { user != nil && !installationID.isEmpty && !refreshToken.isEmpty }
    var hasPendingChallenge: Bool { !challengeID.isEmpty }

    func ownsHostDevice(_ hostID: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard signedIn, !hostID.isEmpty else { return false }
        return devices.contains { installation in
            (installation["hosts"] as? [[String: Any]] ?? []).contains {
                ($0["id"] as? String) == hostID
            }
        }
    }

    func configure(_ value: String) {
        lock.lock(); defer { lock.unlock() }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if trimmed == serviceURL { return }
        serviceURL = Self.validServiceURL(trimmed) ? trimmed : ""
        clearMemory(clearUser: true)
        onChange?()
    }

    func restore() throws {
        lock.lock(); defer { lock.unlock() }
        guard !serviceURL.isEmpty, let saved = readRefreshToken(), !saved.isEmpty else { return }
        refreshToken = saved
        do { try refresh(); try reloadLocked() }
        catch let error as MobileAccountFailure where Self.isRevoked(error.code) {
            clearCredentials(removeDeviceProof: true)
            onRevoked?()
        }
    }

    func startRegistration(email: String) throws {
        lock.lock(); defer { lock.unlock() }
        pendingEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        challengePurpose = "register"
        challengeID = try request("POST", "/api/auth/register/start", body: ["email": pendingEmail]).string("challengeId")
    }

    func completeRegistration(code: String, password: String) throws {
        lock.lock(); defer { lock.unlock() }
        try requireChallenge("register")
        let response = try request("POST", "/api/auth/register/verify", body: [
            "challengeId": challengeID, "code": code, "password": password,
        ])
        try completeAuthentication(response)
        challengeID = ""; challengePurpose = ""
    }

    func passwordLogin(email: String, password: String) throws {
        lock.lock(); defer { lock.unlock() }
        pendingEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let response = try request("POST", "/api/auth/password-login", body: [
            "email": pendingEmail, "password": password,
        ])
        try completeAuthentication(response)
        challengeID = ""; challengePurpose = ""
    }

    func startPasswordReset(email: String) throws {
        lock.lock(); defer { lock.unlock() }
        pendingEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        challengePurpose = "password-reset"
        challengeID = try request("POST", "/api/auth/password-reset/start", body: ["email": pendingEmail]).string("challengeId")
    }

    func completePasswordReset(code: String, password: String) throws {
        lock.lock(); defer { lock.unlock() }
        try requireChallenge("password-reset")
        _ = try request("POST", "/api/auth/password-reset/complete", body: [
            "challengeId": challengeID, "code": code, "password": password,
        ])
        challengeID = ""; challengePurpose = ""
        clearCredentials(removeDeviceProof: true); onRevoked?()
    }

    func reload() throws {
        lock.lock(); defer { lock.unlock() }
        try reloadLocked()
    }

    func pollRevocations() throws {
        lock.lock(); defer { lock.unlock() }
        guard signedIn else { return }
        let response = try authenticated("GET", "/api/devices/events?afterEventId=\(eventID)&limit=100")
        for event in response.array("events") {
            eventID = max(eventID, event.int64("eventId"))
            if event.string("installationId") == installationID && event.string("eventType") == "revoked" {
                clearCredentials(removeDeviceProof: true); onRevoked?(); return
            }
        }
        if !response.array("events").isEmpty { try reloadLocked() }
    }

    func removeInstallation(_ id: String) throws {
        lock.lock(); defer { lock.unlock() }
        _ = try authenticated("DELETE", "/api/devices/\(id.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? id)")
        if id == installationID { clearCredentials(removeDeviceProof: true); onRevoked?() }
        else { try reloadLocked() }
    }

    func logout() {
        lock.lock(); defer { lock.unlock() }
        if !accessToken.isEmpty { _ = try? authenticated("POST", "/api/auth/logout", body: [:]) }
        clearCredentials(); onChange?()
    }

    func loadAdminPage(_ page: Int) throws {
        lock.lock(); defer { lock.unlock() }
        guard user?.admin == true else { throw MobileAccountFailure(code: "admin_required", message: "需要管理员权限", status: 403) }
        let accountPage = try authenticated("GET", "/api/admin/accounts?page=\(max(1, page))&pageSize=20")
        let whitelist = try authenticated("GET", "/api/admin/registration-emails")
        accounts = accountPage.array("accounts")
        registrationEmails = whitelist.array("emails").compactMap { $0["email"] as? String }
        adminPage = accountPage.int("page")
        adminPages = max(1, accountPage.int("pages"))
        onChange?()
    }

    func setRegistrationEmail(_ email: String, enabled: Bool) throws {
        lock.lock(); defer { lock.unlock() }
        _ = try authenticated(enabled ? "POST" : "DELETE", "/api/admin/registration-emails", body: ["email": email])
        try loadAdminPage(adminPage)
    }

    func setTurnAccess(accountID: String, enabled: Bool) throws {
        lock.lock(); defer { lock.unlock() }
        _ = try authenticated("PUT", "/api/admin/accounts/\(accountID)/turn-access", body: ["enabled": enabled])
        try loadAdminPage(adminPage)
    }

    func disableAccount(_ accountID: String) throws {
        lock.lock(); defer { lock.unlock() }
        _ = try authenticated("POST", "/api/admin/accounts/\(accountID)/disable", body: [:])
        try loadAdminPage(adminPage)
    }

    /// Called synchronously by MiniRTC before sending login and when a login challenge arrives.
    func exchangeSignal(stage: Int, message: String) throws -> String? {
        lock.lock(); defer { lock.unlock() }
        if stage == 0 {
            try ensureAccess()
            guard signedIn, let accountID = user?.id else { throw MobileAccountFailure(code: "authentication_required", message: "请先登录账号", status: 401) }
            guard let info = CrossDeskRTCBridge.accountDeviceTrustInfo(forAccountID: accountID),
                  let pairingText = info["pairing"],
                  let pairingData = pairingText.data(using: .utf8),
                  let pairing = try JSONSerialization.jsonObject(with: pairingData) as? [String: Any],
                  let publicKey = pairing["public_key"] as? String else {
                throw MobileAccountFailure(code: "installation_key_missing", message: "本机设备签名密钥不可用", status: 503)
            }
            let assertion = try authenticated("POST", "/api/auth/signal-assertion", body: [:]).string("assertion")
            let initial: [String: Any] = ["type": "login", "user_id": "", "account_assertion": assertion,
                "device_key": ["version": 1, "public_key": publicKey],
                "session_resume_version": 1, "heartbeat_version": 1]
            return try Self.json(initial)
        }
        guard let data = message.data(using: .utf8), let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let type = object["type"] as? String else {
            throw MobileAccountFailure(code: "signal_message_invalid", message: "信令消息无效", status: 400)
        }
        if type == "login_challenge" {
            let userID = object["user_id"] as? String ?? ""
            let nonce = object["nonce"] as? String ?? ""
            guard let accountID = user?.id else { throw MobileAccountFailure(code: "authentication_required", message: "请先登录账号", status: 401) }
            guard userID == "A-\(installationID)", nonce.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
                  let info = CrossDeskRTCBridge.accountDeviceTrustInfo(forAccountID: accountID),
                  let pairingText = info["pairing"], let pairingData = pairingText.data(using: .utf8),
                  let pairing = try JSONSerialization.jsonObject(with: pairingData) as? [String: Any],
                  let publicKey = pairing["public_key"] as? String else {
                throw MobileAccountFailure(code: "signal_challenge_invalid", message: "信令设备挑战无效", status: 401)
            }
            let transcript = try Self.json(["crossdesk.device-login.v1", userID, publicKey, nonce])
            guard let signature = CrossDeskRTCBridge.signAccountTranscript(transcript, accountID: accountID) else {
                throw MobileAccountFailure(code: "installation_key_missing", message: "本机设备签名失败", status: 503)
            }
            return try Self.json(["type": "login", "user_id": userID,
                "device_key": ["version": 1, "public_key": publicKey, "nonce": nonce, "signature": signature],
                "session_resume_version": 1, "heartbeat_version": 1])
        }
        if type == "login", object["status"] as? String == "success" {
            let capabilities = Set(object["capabilities"] as? [String] ?? [])
            let required: Set<String> = ["device-key-login-v1", "account-host-links-v1", "account-installations-v1", "account-assertions-v1", "account-turn-access-v1", "same-account-passwordless-join-v1"]
            guard object["service"] as? String == "crossdesk-signal-server", (object["api_version"] as? Int) == 1,
                  object["account_host_links"] as? Bool == true, required.isSubset(of: capabilities),
                  object["user_id"] as? String == "A-\(installationID)" else {
                throw MobileAccountFailure(code: "signal_service_incompatible", message: "信令服务账号能力不兼容", status: 502)
            }
        }
        return nil
    }

    private func completeAuthentication(_ response: [String: Any]) throws {
        guard let refresh = response["refreshToken"] as? String, let access = response["accessToken"] as? String,
              let userInfo = response["user"] as? [String: Any], let id = userInfo["id"] as? String,
              let email = userInfo["email"] as? String else {
            throw MobileAccountFailure(code: "session_invalid", message: "账号服务未返回有效会话", status: 502)
        }
        if let user, user.id != id { clearDirectory() }
        refreshToken = refresh; accessToken = access; expiresAt = (response["expiresAt"] as? NSNumber)?.int64Value ?? 0
        user = MobileAccountUser(id: id, email: email, admin: userInfo["admin"] as? Bool ?? false)
        installationID = response["installationId"] as? String ?? ""
        try writeRefreshToken(refresh)
        if installationID.isEmpty { try bindInstallation() }
        try reloadLocked()
        onChange?()
    }

    private func bindInstallation() throws {
        guard let accountID = user?.id,
              let info = CrossDeskRTCBridge.accountDeviceTrustInfo(forAccountID: accountID),
              let pairingText = info["pairing"], let pairingData = pairingText.data(using: .utf8),
              let pairing = try JSONSerialization.jsonObject(with: pairingData) as? [String: Any],
              let publicKey = pairing["public_key"] as? String else {
            throw MobileAccountFailure(code: "installation_key_missing", message: "本机设备签名密钥不可用", status: 503)
        }
        let challenge = try authenticated("POST", "/api/devices/challenge", body: [
            "clientType": "ios", "name": UIDevice.current.name, "platform": "ios", "publicKey": publicKey,
        ])
        guard let transcript = challenge["transcript"] as? String,
              let signature = CrossDeskRTCBridge.signAccountTranscript(transcript, accountID: accountID) else {
            throw MobileAccountFailure(code: "installation_proof_invalid", message: "浏览器安装证明无效", status: 401)
        }
        let complete = try authenticated("POST", "/api/devices/complete", body: [
            "challengeId": challenge.string("challengeId"), "signature": signature,
        ])
        installationID = (complete["installation"] as? [String: Any])?.string("installationId") ?? ""
        guard !installationID.isEmpty else { throw MobileAccountFailure(code: "installation_proof_invalid", message: "服务端未确认本机绑定", status: 502) }
    }

    private func reloadLocked() throws {
        guard !refreshToken.isEmpty else { return }
        let me = try authenticated("GET", "/api/me")
        let info = me["user"] as? [String: Any] ?? [:]
        if let id = info["id"] as? String, let email = info["email"] as? String {
            if let user, user.id != id { clearDirectory() }
            user = MobileAccountUser(id: id, email: email, admin: info["admin"] as? Bool ?? false)
        }
        installationID = me["installationId"] as? String ?? installationID
        relayAvailable = me["relayAvailable"] as? Bool ?? false
        devices = try authenticated("GET", "/api/devices").array("installations")
        onChange?()
    }

    private func ensureAccess() throws {
        guard !refreshToken.isEmpty else { throw MobileAccountFailure(code: "authentication_required", message: "请先登录账号", status: 401) }
        if accessToken.isEmpty || expiresAt <= Int64(Date().timeIntervalSince1970 * 1000) + 30_000 {
            do { try refresh() }
            catch let error as MobileAccountFailure where Self.isRevoked(error.code) { clearCredentials(removeDeviceProof: true); onRevoked?(); throw error }
        }
    }

    private func refresh() throws {
        let result = try request("POST", "/api/auth/refresh", body: ["refreshToken": refreshToken])
        guard let nextRefresh = result["refreshToken"] as? String, let nextAccess = result["accessToken"] as? String else {
            throw MobileAccountFailure(code: "session_invalid", message: "账号续期响应无效", status: 502)
        }
        try writeRefreshToken(nextRefresh)
        refreshToken = nextRefresh; accessToken = nextAccess
        expiresAt = (result["expiresAt"] as? NSNumber)?.int64Value ?? 0
        installationID = result["installationId"] as? String ?? installationID
        if let info = result["user"] as? [String: Any], let id = info["id"] as? String, let email = info["email"] as? String {
            if let user, user.id != id { clearDirectory() }
            user = MobileAccountUser(id: id, email: email, admin: info["admin"] as? Bool ?? false)
        }
        if installationID.isEmpty, user != nil { try bindInstallation() }
    }

    private func authenticated(_ method: String, _ path: String, body: [String: Any]? = nil) throws -> [String: Any] {
        try ensureAccess()
        do { return try request(method, path, bearer: accessToken, body: body) }
        catch let error as MobileAccountFailure {
            if error.status == 401 && Self.isRevoked(error.code) { clearCredentials(removeDeviceProof: true); onRevoked?(); throw error }
            guard error.status == 401, error.code == "authentication_required" else { throw error }
            try refresh()
            return try request(method, path, bearer: accessToken, body: body)
        }
    }

    private func request(_ method: String, _ path: String, bearer: String? = nil, body: [String: Any]? = nil) throws -> [String: Any] {
        guard !serviceURL.isEmpty, let url = URL(string: serviceURL + path), url.scheme == "https" else {
            throw MobileAccountFailure(code: "account_service_unconfigured", message: "请先配置 HTTPS 账号服务地址", status: 503)
        }
        var request = URLRequest(url: url); request.httpMethod = method
        request.timeoutInterval = 10; request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        if let bearer { request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization") }
        if let body { request.setValue("application/json", forHTTPHeaderField: "Content-Type"); request.httpBody = try JSONSerialization.data(withJSONObject: body) }
        let semaphore = DispatchSemaphore(value: 0)
        var result: Result<(Data, URLResponse), Error>!
        URLSession(configuration: .ephemeral).dataTask(with: request) { data, response, error in
            if let error { result = .failure(error) }
            else if let response { result = .success((data ?? Data(), response)) }
            else { result = .failure(URLError(.badServerResponse)) }
            semaphore.signal()
        }.resume()
        semaphore.wait()
        let (data, response) = try result.get()
        guard let http = response as? HTTPURLResponse else { throw MobileAccountFailure(code: "service_unavailable", message: "账号服务暂不可用", status: 503) }
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard (200..<300).contains(http.statusCode) else {
            throw MobileAccountFailure(code: json["error"] as? String ?? "account_request_failed",
                message: json["message"] as? String ?? "账号服务请求失败", status: http.statusCode)
        }
        return json
    }

    private func writeRefreshToken(_ value: String) throws {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "cn.crossdesk.mobile.account-refresh.v1",
            kSecAttrAccount as String: serviceURL]
        let attributes: [String: Any] = [kSecValueData as String: Data(value.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess { return }
        var item = query; item.merge(attributes) { _, next in next }
        guard updateStatus == errSecItemNotFound, SecItemAdd(item as CFDictionary, nil) == errSecSuccess else {
            throw MobileAccountFailure(code: "credential_store_unavailable", message: "无法保存系统安全凭据", status: 503)
        }
    }

    private func readRefreshToken() -> String? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "cn.crossdesk.mobile.account-refresh.v1",
            kSecAttrAccount as String: serviceURL, kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private func clearCredentials(removeDeviceProof: Bool = false) {
        let previousAccountID = user?.id
        SecItemDelete([kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "cn.crossdesk.mobile.account-refresh.v1",
            kSecAttrAccount as String: serviceURL] as CFDictionary)
        if removeDeviceProof, let previousAccountID {
            SecItemDelete([kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "cn.crossdesk.mobile.account-device-trust.\(previousAccountID)",
                kSecAttrAccount as String: "v1"] as CFDictionary)
            UserDefaults.standard.removeObject(forKey: "CrossDeskAccountTrustInitialized.\(previousAccountID)")
        }
        accessToken = ""; refreshToken = ""; expiresAt = 0; installationID = ""; user = nil
        relayAvailable = false
        clearDirectory()
    }

    private func clearMemory(clearUser: Bool) {
        accessToken = ""; refreshToken = ""; expiresAt = 0; installationID = ""
        if clearUser { user = nil }
        relayAvailable = false
        clearDirectory()
    }

    private func clearDirectory() {
        devices = []; accounts = []; registrationEmails = []; adminPage = 1; adminPages = 1; eventID = 0
    }

    private func requireChallenge(_ purpose: String) throws {
        guard challengePurpose == purpose, !challengeID.isEmpty else {
            throw MobileAccountFailure(code: "challenge_invalid", message: "请先申请邮箱验证码", status: 400)
        }
    }

    private static func isRevoked(_ code: String) -> Bool {
        ["refresh_invalid", "refresh_revoked", "refresh_replayed", "account_unavailable", "installation_revoked", "installation_not_found"].contains(code)
    }

    private static func validServiceURL(_ value: String) -> Bool {
        guard let url = URL(string: value), url.scheme == "https", url.host != nil,
              url.user == nil, url.password == nil, url.query == nil, url.fragment == nil else { return false }
        return true
    }

    private static func json(_ value: Any) throws -> String {
        let data = try JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed])
        guard let text = String(data: data, encoding: .utf8) else { throw MobileAccountFailure(code: "json_invalid", message: "账号数据无效", status: 400) }
        return text
    }
}

extension Dictionary where Key == String, Value == Any {
    func string(_ key: String) -> String { self[key] as? String ?? "" }
    func int(_ key: String) -> Int { (self[key] as? NSNumber)?.intValue ?? 1 }
    func int64(_ key: String) -> Int64 { (self[key] as? NSNumber)?.int64Value ?? 0 }
    func array(_ key: String) -> [[String: Any]] { self[key] as? [[String: Any]] ?? [] }
}
