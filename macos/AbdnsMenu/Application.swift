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
    private var applying = false
    private var snapshot: StatusSnapshot?
    private let config: String? = {
        let args = CommandLine.arguments
        return args.firstIndex(of: "--config").flatMap { index in
            args.indices.contains(index + 1) ? args[index + 1] : nil
        }
    }()

    private let menu = NSMenu()
    private let headline = NSMenuItem()
    private let network = NSMenuItem()
    private let resolver = NSMenuItem()
    private let portal = NSMenuItem()
    private let filtering = NSMenuItem()
    private let feedback = NSMenuItem()
    private let mode = NSMenuItem()
    private var controls: [MenuAction: NSMenuItem] = [:]

    func applicationDidFinishLaunching(_: Notification) {
        for row in [headline, network, resolver, portal, filtering, feedback] {
            row.isEnabled = false
            menu.addItem(row)
        }
        menu.addItem(.separator())
        addControls()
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
        set(feedback, nil)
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

    func menuDidClose(_: NSMenu) {
        if !applying {
            set(feedback, nil)
        }
    }

    private func addControls() {
        addControl(.portalLogin, title: String(localized: "Open Portal Sign-In"), to: menu)
        mode.title = String(localized: "DNS Mode")
        let modes = NSMenu()
        modes.autoenablesItems = false
        addControl(.automatic, title: String(localized: "Automatic"), to: modes)
        addControl(.encrypted, title: String(localized: "Encrypted Only"), to: modes)
        mode.submenu = modes
        menu.addItem(mode)
        addControl(.reload, title: String(localized: "Reload Configuration"), to: menu)
    }

    private func addControl(_ action: MenuAction, title: String, to menu: NSMenu) {
        let row = NSMenuItem(title: title, action: #selector(performControl(_:)), keyEquivalent: "")
        row.target = self
        row.tag = action.rawValue
        controls[action] = row
        menu.addItem(row)
    }

    @objc private func performControl(_ sender: NSMenuItem) {
        guard !applying, snapshot?.service == "running", let action = MenuAction(rawValue: sender.tag),
              let cli = StatusSnapshot.executable(in: .main, config: config) else { return }
        let config = config
        applying = true
        set(feedback, String(localized: "Sending request…"))
        updateControls()
        Task { [weak self] in
            let error = await Task.detached(priority: .utility) {
                StatusSnapshot.request(action, cli: cli, config: config)
            }.value
            guard let self else { return }
            applying = false
            set(feedback, error == nil ? action.confirmation : nil)
            updateControls()
            refreshStatus()
            if let error {
                showControlError(error)
            }
        }
    }

    private func showControlError(_ message: String) {
        let alert = NSAlert()
        alert.messageText = String(localized: "Abdns could not apply the request")
        alert.informativeText = message
        alert.runModal()
    }

    private func updateControls() {
        let available = !applying && snapshot?.service == "running"
        mode.isEnabled = available
        for row in controls.values {
            row.isEnabled = available
        }
        controls[.automatic]?.state = snapshot?.forced == "auto" ? .on : .off
        controls[.encrypted]?.state = snapshot?.forced == "encrypted" ? .on : .off
        if snapshot?.portalRemainingSeconds != nil {
            controls[.portalLogin]?.title = String(localized: "Retry Portal Sign-In")
        } else {
            controls[.portalLogin]?.title = String(localized: "Open Portal Sign-In")
        }
    }

    @objc private func refreshStatus() {
        guard !refreshing else { return }
        let config = config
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
        self.snapshot = snapshot
        updateControls()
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
