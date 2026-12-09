import AppKit

@main
enum AbdnsMenuApplication {
    @MainActor
    static func main() {
        let application = NSApplication.shared
        let delegate = StatusMenu()
        application.delegate = delegate
        application.setActivationPolicy(.accessory)
        withExtendedLifetime(delegate) {
            application.run()
        }
    }
}

@MainActor
final class StatusMenu: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private var refreshTimer: Timer?
    private var refreshing = false
    private let menu = NSMenu()
    private let headline = NSMenuItem()
    private let network = NSMenuItem()
    private let resolver = NSMenuItem()
    private let portal = NSMenuItem()
    private let filtering = NSMenuItem()

    func applicationDidFinishLaunching(_: Notification) {
        for row in [headline, network, resolver, portal, filtering] {
            row.isEnabled = false
            menu.addItem(row)
        }
        menu.addItem(.separator())
        let refresh = NSMenuItem(
            title: String(localized: "Refresh Now"),
            action: #selector(refreshStatus),
            keyEquivalent: "r"
        )
        refresh.target = self
        menu.addItem(refresh)
        menu.addItem(NSMenuItem(
            title: String(localized: "Quit Abdns Menu"),
            action: #selector(NSApplication.terminate(_:)),
            keyEquivalent: "q"
        ))
        menu.autoenablesItems = false
        menu.delegate = self
        item.menu = menu
        update(.checking, snapshot: nil)
        let timer = Timer(
            timeInterval: 5,
            target: self,
            selector: #selector(refreshStatus),
            userInfo: nil,
            repeats: true
        )
        RunLoop.main.add(timer, forMode: .common)
        refreshTimer = timer
        refreshStatus()
    }

    func applicationWillTerminate(_: Notification) {
        refreshTimer?.invalidate()
    }

    func menuWillOpen(_: NSMenu) {
        refreshStatus()
    }

    @objc private func refreshStatus() {
        guard !refreshing else { return }
        let args = CommandLine.arguments
        let config = args.firstIndex(of: "--config").flatMap { index in
            args.indices.contains(index + 1) ? args[index + 1] : nil
        }
        guard let cli = StatusSnapshot.executable(in: .main, config: config) else {
            update(.unavailable, snapshot: nil)
            return
        }
        refreshing = true
        Task { [weak self] in
            let snapshot = await Task.detached(priority: .utility) { StatusSnapshot.read(cli: cli, config: config) }
                .value
            self?.refreshing = false
            self?.update(snapshot?.presentation ?? .unavailable, snapshot: snapshot)
        }
    }

    private func update(_ presentation: StatusPresentation, snapshot: StatusSnapshot?) {
        headline.title = presentation.title
        let icon = NSImage(systemSymbolName: presentation.symbol, accessibilityDescription: presentation.title)
        icon?.isTemplate = true
        item.button?.image = icon
        item.button?.title = icon == nil ? "DNS" : ""
        item.button?.toolTip = presentation.title
        item.button?.setAccessibilityLabel(presentation.title)

        set(network, snapshot?.network.map { String(localized: "Network: \($0.name) (\($0.interface))") })
        set(resolver, snapshot?.answeringServer.map { String(localized: "Resolver: \($0)") })
        let rules = snapshot?.blockedSuffixes ?? 0
        set(filtering, rules > 0 ? String(localized: "Local blocklist: \(rules) rules") : nil)
        set(portal, snapshot?.portalRemainingSeconds.map { seconds in
            let minutes = max(1, (seconds + 59) / 60)
            return String(localized: "Portal time remaining: \(minutes) min")
        })
    }

    private func set(_ row: NSMenuItem, _ title: String?) {
        row.title = title ?? ""
        row.isHidden = title == nil
    }
}
