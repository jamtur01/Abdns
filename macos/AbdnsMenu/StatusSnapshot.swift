import Foundation

struct StatusSnapshot: Decodable, Sendable {
    struct Network: Decodable, Sendable {
        let name: String
        let interface: String
    }

    let service: String
    let mode: String
    let systemDns: String
    let answeringServer: String?
    let network: Network?
    let portalRemainingSeconds: Int?
    let blockedSuffixes: Int?

    var presentation: StatusPresentation {
        switch (service, systemDns, mode, answeringServer) {
        case ("running", "relay", "local", _): .plaintext
        case ("running", "relay", "encrypted", .some): .encrypted
        case ("running", "relay", "encrypted", nil): .degraded
        case ("running", "other", _, _): .outsideCoverage
        case ("running", "unmanaged", _, _): .unmanaged
        case ("running", _, _, _): .unknown
        default: .unavailable
        }
    }

    static func executable(in bundle: Bundle, config: String?) -> URL? {
        let nix = URL(fileURLWithPath: "/run/current-system/sw/bin/abdns")
        let usesSystemConfig = config == nil || config == "/etc/abdns/config.toml"
        if usesSystemConfig, FileManager.default.isExecutableFile(atPath: nix.path) {
            return nix
        }
        return bundle.url(forAuxiliaryExecutable: "abdns")
    }

    static func read(cli: URL, config: String?) -> StatusSnapshot? {
        let process = Process()
        let output = Pipe()
        process.executableURL = cli
        process.arguments = (config.map { ["--config", $0] } ?? []) + ["--json", "status"]
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            let data = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            guard process.terminationStatus == 0 else { return nil }
            let decoder = JSONDecoder()
            decoder.keyDecodingStrategy = .convertFromSnakeCase
            return try decoder.decode(Self.self, from: data)
        } catch {
            return nil
        }
    }
}

enum StatusPresentation {
    case checking, encrypted, plaintext, degraded, outsideCoverage, unmanaged, unknown, unavailable

    var title: String {
        switch self {
        case .checking: String(localized: "Checking DNS")
        case .encrypted: String(localized: "Encrypted DNS")
        case .plaintext: String(localized: "Plaintext DNS")
        case .degraded: String(localized: "Encrypted resolver unavailable")
        case .outsideCoverage: String(localized: "Active interface uses other DNS")
        case .unmanaged: String(localized: "System DNS is unmanaged")
        case .unknown: String(localized: "Active interface coverage unknown")
        case .unavailable: String(localized: "Abdns status unavailable")
        }
    }

    var symbol: String {
        switch self {
        case .checking, .unknown: "questionmark.circle"
        case .encrypted: "lock.shield"
        case .plaintext: "lock.open"
        case .degraded: "exclamationmark.shield"
        case .outsideCoverage, .unmanaged: "arrow.turn.up.right"
        case .unavailable: "xmark.circle"
        }
    }
}
