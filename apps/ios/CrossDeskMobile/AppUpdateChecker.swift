import Foundation
import Combine

/// Main-thread checks of the latest PerchDesk GitHub release.
final class AppUpdateChecker: ObservableObject {
    enum Status { case idle, checking, upToDate, available, unavailable, requiresNewerOS, failed }
    // Fetchers complete asynchronously on the main thread.
    typealias Fetch = (@escaping (Data?) -> Void) -> (() -> Void)
    @Published private(set) var status: Status = .idle
    @Published private(set) var availableVersion = ""
    @Published private(set) var releaseURL: URL?
    @Published private(set) var requiredOSVersion = ""
    var updateAvailable: Bool { !availableVersion.isEmpty && releaseURL != nil }
    let currentVersion: String

    private let fetch: Fetch
    private let now: () -> Date
    private var nextAutomaticCheck: Date?
    private var statusBeforeCheck: Status = .idle
    private var enabled = false
    private var generation = UUID()
    private var cancelRequest: (() -> Void)?

    init(currentVersion: String = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "",
         fetch: Fetch? = nil,
         now: @escaping () -> Date = Date.init) {
        self.currentVersion = currentVersion
        self.fetch = fetch ?? { AppUpdateChecker.fetchRelease(completion: $0) }
        self.now = now
    }

    deinit {
        cancelRequest?()
    }

    func setEnabled(_ value: Bool) {
        guard enabled != value else { return }
        enabled = value
        if enabled { checkIfNeeded(); return }
        generation = UUID()
        cancelRequest?()
        cancelRequest = nil
        if status == .checking {
            status = statusBeforeCheck
        }
    }

    /// Reuse this run's result for six hours; failed requests can retry after 15 minutes.
    func checkIfNeeded() {
        if let nextAutomaticCheck, now() < nextAutomaticCheck { return }
        checkNow()
    }

    /// Manual checks bypass the automatic cooldown, but still require consent and foreground.
    func checkNow() {
        guard enabled, status != .checking else { return }
        statusBeforeCheck = status
        status = .checking
        let token = UUID()
        generation = token
        cancelRequest = fetch { [weak self] data in
            guard let self, self.enabled, self.generation == token else { return }
            self.cancelRequest = nil
            // A cancelled request does not consume the automatic-check interval.
            self.nextAutomaticCheck = self.now().addingTimeInterval(15 * 60)
            guard let data, let release = Self.parseRelease(data),
                  let newer = Self.isNewerVersion(release.version, than: self.currentVersion) else {
                self.status = .failed
                return
            }
            self.clearUpdate()
            if newer {
                self.availableVersion = release.version
                self.releaseURL = release.url
                self.status = .available
            } else {
                self.status = .upToDate
            }
            self.nextAutomaticCheck = self.now().addingTimeInterval(6 * 60 * 60)
        }
    }

    private func clearUpdate() {
        availableVersion = ""
        releaseURL = nil
        requiredOSVersion = ""
    }

    struct Release {
        let version: String
        let url: URL
    }

    static func parseRelease(_ data: Data) -> Release? {
        guard data.count <= 256 * 1024,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              json["draft"] as? Bool == false,
              json["prerelease"] as? Bool == false,
              let tag = json["tag_name"] as? String,
              let url = URL(string: "https://github.com/yj116929/crossdesk/releases"),
              let version = marketingVersion(from: tag),
              versionComponents(version) != nil else { return nil }
        return Release(version: version, url: url)
    }

    /// Compare numeric marketing versions while ignoring release build dates.
    static func isNewerVersion(_ version: String, than current: String) -> Bool? {
        guard let latest = versionComponents(version), let installed = versionComponents(current) else { return nil }
        return installed.lexicographicallyPrecedes(latest)
    }

    private static func versionComponents(_ version: String) -> [UInt64]? {
        let parts = version.split(separator: ".", omittingEmptySubsequences: false)
        guard (1...3).contains(parts.count) else { return nil }
        var components: [UInt64] = []
        for part in parts {
            guard !part.isEmpty, part.utf8.allSatisfy({ (48...57).contains($0) }),
                  let value = UInt64(part) else { return nil }
            components.append(value)
        }
        return components + Array(repeating: 0, count: 3 - components.count)
    }

    private static func marketingVersion(from tag: String) -> String? {
        var value = tag
        if value.hasPrefix("ios-") || value.hasPrefix("android-") {
            value = String(value.drop { $0 != "-" }.dropFirst())
        }
        if value.hasPrefix("v") || value.hasPrefix("V") { value.removeFirst() }
        let version = value.split(separator: "-", maxSplits: 1).first.map(String.init) ?? ""
        return version.isEmpty ? nil : version
    }

    private static func fetchRelease(completion: @escaping (Data?) -> Void) -> (() -> Void) {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 10
        configuration.timeoutIntervalForResource = 15
        let session = URLSession(configuration: configuration)
        let task = Task { @MainActor in
            defer { session.finishTasksAndInvalidate() }
            guard let url = URL(string: "https://api.github.com/repos/yj116929/crossdesk/releases/latest") else {
                completion(nil)
                return
            }
            do {
                var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
                request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
                request.setValue("2022-11-28", forHTTPHeaderField: "X-GitHub-Api-Version")
                request.setValue("PerchDesk-iOS", forHTTPHeaderField: "User-Agent")
                let (data, response) = try await session.data(for: request)
                guard !Task.isCancelled else { return }
                let valid = (response as? HTTPURLResponse)?.statusCode == 200 && data.count <= 256 * 1024
                completion(valid ? data : nil)
            } catch {
                if !Task.isCancelled { completion(nil) }
            }
        }
        return { task.cancel(); session.invalidateAndCancel() }
    }
}
