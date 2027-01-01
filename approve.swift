// Asks you to approve one agent request in a single window: who sent it, the exact
// request text, and the Touch ID fingerprint embedded below them, so nothing can come
// between text and approval. Without Touch ID (lid closed, no Touch ID
// keyboard) it falls back to the system prompt, which also takes the login password.
// Exit 0 approved, 1 denied, 2 timed out.
//
// Usage:
//   approve <prompt.json>
//     prompt.json: {"title", "request", "reason", "hint", "deny", "timeout_seconds",
//                   optional "secrets": [...], optional "secrets_label": "...",
//                   optional "keychain_service": "...",
//                   optional "file", "file_size", "file_label", "confirm"}
//     With "confirm" the window approves with that button instead of Touch ID (opening a
//     file to sign gives nothing away; sending it back does, and takes Touch ID in the panel).
//     When both "secrets" and "keychain_service" are set, reads those exact items from
//     macOS Keychain ONLY after Touch ID succeeds and writes {"secrets", "missing"} JSON
//     to stdout.
//   approve keychain list <service>
//   approve keychain set <service> <name>   (reads secret value from stdin; requires Touch ID)
//   approve keychain rm <service> <name>    (requires Touch ID)
//   approve panel <panel.json>
//     A floating panel next to a file an agent asked you to sign: it shows whether the file
//     changed since it opened, and exits 0 once you send it back with Touch ID, 1 on Cancel.

import AppKit
import CryptoKit
import Foundation
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import Security

func stderr(_ text: String) {
    FileHandle.standardError.write(Data(text.utf8))
}

func stdoutJSON(_ object: Any) {
    guard let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]) else {
        stderr("failed to serialize json\n")
        exit(1)
    }
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data("\n".utf8))
}

func requireTouchIDSync(reason: String) -> Bool {
    let context = LAContext()
    var error: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
        stderr("auth unavailable: \(error?.localizedDescription ?? "unknown")\n")
        return false
    }
    let semaphore = DispatchSemaphore(value: 0)
    var approved = false
    context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, err in
        if !success {
            stderr("auth denied: \(err?.localizedDescription ?? "unknown")\n")
        }
        approved = success
        semaphore.signal()
    }
    semaphore.wait()
    return approved
}

func keychainList(service: String) -> [[String: String]] {
    SecKeychainSetUserInteractionAllowed(false)
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecMatchLimit as String: kSecMatchLimitAll,
        kSecReturnAttributes as String: true,
    ]
    var ref: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &ref)
    if status == errSecItemNotFound {
        return []
    }
    guard status == errSecSuccess, let items = ref as? [[String: Any]] else {
        stderr("keychain list failed: \(status) \(SecCopyErrorMessageString(status, nil) ?? "" as CFString)\n")
        exit(1)
    }
    var byName: [String: String] = [:]
    for item in items {
        guard let name = item[kSecAttrAccount as String] as? String else { continue }
        let desc = (item[kSecAttrComment as String] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        byName[name] = desc
    }
    return byName.keys.sorted().map { name in
        var entry: [String: String] = ["name": name]
        if let desc = byName[name], !desc.isEmpty {
            entry["description"] = desc
        }
        return entry
    }
}

func keychainDescriptions(service: String, names: [String]) -> [String: String] {
    SecKeychainSetUserInteractionAllowed(false)
    var out: [String: String] = [:]
    for name in names {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: name,
            kSecReturnAttributes as String: true,
        ]
        var ref: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &ref)
        if status == errSecSuccess,
           let attrs = ref as? [String: Any],
           let comment = attrs[kSecAttrComment as String] as? String
        {
            let trimmed = comment.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                out[name] = trimmed
            }
        }
    }
    return out
}

func keychainRead(service: String, names: [String]) -> ([String: String], [String]) {
    SecKeychainSetUserInteractionAllowed(false)
    var found: [String: String] = [:]
    var missing: [String] = []
    for name in names {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: name,
            kSecReturnData as String: true,
        ]
        var ref: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &ref)
        if status == errSecItemNotFound {
            missing.append(name)
            continue
        }
        guard status == errSecSuccess, let data = ref as? Data, let value = String(data: data, encoding: .utf8) else {
            stderr("keychain read failed for \(name): \(status) \(SecCopyErrorMessageString(status, nil) ?? "" as CFString)\n")
            exit(3)
        }
        found[name] = value
    }
    return (found, missing)
}

func keychainSet(service: String, name: String, value: Data, description: String?) {
    guard String(data: value, encoding: .utf8) != nil else {
        stderr("secret value must be valid UTF-8\n")
        exit(64)
    }
    guard requireTouchIDSync(reason: "save secret '\(name)' in \(service)") else {
        exit(1)
    }
    var trustedSelf: SecTrustedApplication?
    let trustStatus = SecTrustedApplicationCreateFromPath(nil, &trustedSelf)
    guard trustStatus == errSecSuccess, let selfApp = trustedSelf else {
        stderr("SecTrustedApplicationCreateFromPath failed: \(trustStatus)\n")
        exit(1)
    }
    var access: SecAccess?
    let accessStatus = SecAccessCreate("\(service): \(name)" as CFString, [selfApp] as CFArray, &access)
    guard accessStatus == errSecSuccess, let itemAccess = access else {
        stderr("SecAccessCreate failed: \(accessStatus)\n")
        exit(1)
    }
    let matchQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: name,
    ]
    var addQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: name,
        kSecValueData as String: value,
        kSecAttrAccess as String: itemAccess,
    ]
    if let desc = description {
        addQuery[kSecAttrComment as String] = desc
    }
    let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
    if addStatus == errSecDuplicateItem {
        var updateAttrs: [String: Any] = [
            kSecValueData as String: value,
            kSecAttrAccess as String: itemAccess,
        ]
        if let desc = description {
            updateAttrs[kSecAttrComment as String] = desc
        }
        let updStatus = SecItemUpdate(matchQuery as CFDictionary, updateAttrs as CFDictionary)
        guard updStatus == errSecSuccess else {
            stderr("keychain update failed: \(updStatus) \(SecCopyErrorMessageString(updStatus, nil) ?? "" as CFString)\n")
            exit(1)
        }
        return
    }
    guard addStatus == errSecSuccess else {
        stderr("keychain add failed: \(addStatus) \(SecCopyErrorMessageString(addStatus, nil) ?? "" as CFString)\n")
        exit(1)
    }
}

func keychainDelete(service: String, name: String) {
    guard requireTouchIDSync(reason: "delete secret '\(name)' from \(service)") else {
        exit(1)
    }
    let deleteQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: name,
    ]
    let status = SecItemDelete(deleteQuery as CFDictionary)
    if status == errSecItemNotFound {
        stderr("secret '\(name)' not found\n")
        exit(44)
    }
    guard status == errSecSuccess else {
        stderr("keychain delete failed: \(status) \(SecCopyErrorMessageString(status, nil) ?? "" as CFString)\n")
        exit(1)
    }
}

func isUnsafeScalar(_ s: UnicodeScalar) -> Bool {
    let v = s.value
    return v < 0x20 || v == 0x7f || (v >= 0x80 && v <= 0x9f)
        || v == 0x200e || v == 0x200f
        || (v >= 0x202a && v <= 0x202e)
        || (v >= 0x2066 && v <= 0x2069)
        || v == 0x2028 || v == 0x2029
}

func validKeychainToken(_ value: String) -> Bool {
    !value.isEmpty && value.count <= 128 && !value.unicodeScalars.contains(where: isUnsafeScalar)
}

if CommandLine.arguments.count >= 2 && CommandLine.arguments[1] == "keychain" {
    let args = Array(CommandLine.arguments.dropFirst(2))
    guard args.count >= 2 else {
        stderr("usage: approve keychain <list|set|rm> <service> [name]\n")
        exit(64)
    }
    let action = args[0]
    let service = args[1]
    guard validKeychainToken(service) else {
        stderr("invalid service name\n")
        exit(64)
    }
    switch action {
    case "list":
        guard args.count == 2 else { exit(64) }
        stdoutJSON(keychainList(service: service))
        exit(0)
    case "set":
        guard (args.count == 3 || (args.count == 5 && args[3] == "--description")), validKeychainToken(args[2]) else { exit(64) }
        let desc: String? = args.count == 5 ? args[4] : nil
        if let d = desc, d.count > 240 || d.unicodeScalars.contains(where: isUnsafeScalar) {
            stderr("invalid description\n")
            exit(64)
        }
        let value = FileHandle.standardInput.readDataToEndOfFile()
        guard !value.isEmpty else {
            stderr("secret value on stdin must not be empty\n")
            exit(64)
        }
        keychainSet(service: service, name: args[2], value: value, description: desc)
        exit(0)
    case "rm":
        guard args.count == 3, validKeychainToken(args[2]) else { exit(64) }
        keychainDelete(service: service, name: args[2])
        exit(0)
    default:
        stderr("unknown keychain action: \(action)\n")
        exit(64)
    }
}

struct PanelSpec: Decodable {
    let title: String
    let subtitle: String
    let icon: String?
    let request: String
    let file: String
    let original_sha256: String
    let open: [String]
    let app: String?
    let reason: String
    let send: String
    let cancel: String
    let reopen: String
    let changed: String
    let unchanged: String
    let save_hint: String
    let unchanged_confirm: String
    let unchanged_send: String
    let keep_editing: String
}

func fileSHA256(_ path: String) -> String? {
    guard let data = FileManager.default.contents(atPath: path) else { return nil }
    return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

func panelLabel(_ text: String, size: CGFloat, width: CGFloat, weight: NSFont.Weight = .regular, color: NSColor = .labelColor) -> NSTextField {
    let field = NSTextField(wrappingLabelWithString: text)
    field.font = .systemFont(ofSize: size, weight: weight)
    field.textColor = color
    field.isSelectable = true
    field.preferredMaxLayoutWidth = width
    return field
}

// The app's AppleScript standard suite, for the open document at `path`: nil when the app is not
// running, does not answer, or the owner did not allow agent-inbox to control it.
func documentScript(app: String, path: String, _ command: String, _ tail: String = "") -> NSAppleEventDescriptor? {
    guard !NSRunningApplication.runningApplications(withBundleIdentifier: app).isEmpty else { return nil }
    let quoted = path.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
    let source = "tell application id \"\(app)\" to \(command) (every document whose path is \"\(quoted)\") \(tail)"
    var error: NSDictionary?
    let result = NSAppleScript(source: source)?.executeAndReturnError(&error)
    if let error { stderr("apple events to \(app): \(error)\n") }
    return error == nil ? result : nil
}

@MainActor final class FilePanel: NSObject {
    let spec: PanelSpec
    let status: NSTextField
    var stamp: (Date, Int)?
    var changed = false
    var context: LAContext?

    init(spec: PanelSpec, status: NSTextField) {
        self.spec = spec
        self.status = status
    }

    // Hashes the file again only when its modification time or size moved.
    func refresh() {
        let attrs = try? FileManager.default.attributesOfItem(atPath: spec.file)
        let modified = attrs?[.modificationDate] as? Date ?? .distantPast
        let size = (attrs?[.size] as? NSNumber)?.intValue ?? -1
        if let last = stamp, last.0 == modified, last.1 == size { return }
        stamp = (modified, size)
        changed = fileSHA256(spec.file).map { $0 != spec.original_sha256 } ?? false
        status.stringValue = changed ? "● \(spec.changed)" : "○ \(spec.unchanged)"
        status.textColor = changed ? .systemGreen : .secondaryLabelColor
    }

    // The path the app reports for its document: realpath(3), as Preview reports /private/tmp/...
    // (Foundation's resolvingSymlinksInPath strips /private, and then no document matches).
    var documentPath: String {
        guard let resolved = realpath(spec.file, nil) else { return spec.file }
        defer { free(resolved) }
        return String(cString: resolved)
    }

    var editor: String? {
        spec.app ?? NSWorkspace.shared.urlForApplication(toOpen: URL(fileURLWithPath: spec.file))
            .flatMap { Bundle(url: $0)?.bundleIdentifier }
    }

    // What goes back is what is on disk, so get the app's pending edits there first: a coordinated
    // read asks file presenters (an autosaving NSDocument such as Preview's) to save, and a document
    // that still reports `modified` is saved over Apple Events.
    func flush() {
        var error: NSError?
        NSFileCoordinator(filePresenter: nil).coordinate(readingItemAt: URL(fileURLWithPath: spec.file), options: [], error: &error) { _ in }
        if let app = editor,
           let modified = documentScript(app: app, path: documentPath, "get modified of"),
           (1...max(modified.numberOfItems, 1)).contains(where: { modified.atIndex($0)?.booleanValue == true })
        {
            _ = documentScript(app: app, path: documentPath, "save")
        }
    }

    @objc func send(_ sender: Any?) {
        guard context == nil else { return }
        flush()
        stamp = nil
        refresh()
        NSApp.activate(ignoringOtherApps: true)
        if !changed {
            let alert = NSAlert()
            alert.messageText = spec.unchanged_confirm
            alert.addButton(withTitle: spec.keep_editing)
            alert.addButton(withTitle: spec.unchanged_send)
            guard alert.runModal() == .alertSecondButtonReturn else { return }
        }
        let context = LAContext()
        self.context = context
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: spec.reason) { success, error in
            DispatchQueue.main.async { @MainActor in
                if success {
                    // Close it, saving, before the daemon reads the file: an edit made after Touch ID
                    // still lands, and nothing edits the file once it has gone back.
                    if let app = self.editor {
                        _ = documentScript(app: app, path: self.documentPath, "close", "saving yes")
                    }
                    exit(0)
                }
                stderr("touch id: \(error?.localizedDescription ?? "?")\n")
                self.context = nil
            }
        }
    }

    @objc func cancel(_ sender: Any?) {
        exit(1)
    }

    @objc func reopen(_ sender: Any?) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: spec.open[0])
        process.arguments = Array(spec.open.dropFirst())
        try? process.run()
    }
}

@MainActor func runPanel(_ spec: PanelSpec) -> Never {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let width: CGFloat = 320

    let status = panelLabel("", size: 12, width: width, weight: .medium)
    let controller = FilePanel(spec: spec, status: status)
    controller.refresh()

    let headerText = NSStackView(views: [
        panelLabel(spec.title, size: 13, width: width - 40, weight: .semibold),
        panelLabel(spec.subtitle, size: 11, width: width - 40, color: .secondaryLabelColor),
    ])
    headerText.orientation = .vertical
    headerText.alignment = .leading
    headerText.spacing = 1
    var header: NSView = headerText
    if let path = spec.icon, let image = NSImage(contentsOfFile: path) {
        let iconView = NSImageView(image: image)
        iconView.imageScaling = .scaleProportionallyUpOrDown
        iconView.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            iconView.widthAnchor.constraint(equalToConstant: 28),
            iconView.heightAnchor.constraint(equalToConstant: 28),
        ])
        let row = NSStackView(views: [iconView, headerText])
        row.orientation = .horizontal
        row.alignment = .centerY
        row.spacing = 10
        header = row
    }

    let request = panelLabel(spec.request, size: 11.5, width: width, color: .secondaryLabelColor)
    request.maximumNumberOfLines = 4
    let hint = panelLabel(spec.save_hint, size: 11, width: width, color: .tertiaryLabelColor)

    let reopen = NSButton(title: spec.reopen, target: controller, action: #selector(FilePanel.reopen(_:)))
    reopen.isBordered = false
    reopen.contentTintColor = .linkColor
    let cancel = NSButton(title: spec.cancel, target: controller, action: #selector(FilePanel.cancel(_:)))
    let send = NSButton(title: spec.send, target: controller, action: #selector(FilePanel.send(_:)))
    send.bezelColor = .controlAccentColor
    for button in [reopen, cancel, send] {
        // Never the keyboard focus: typing in the document must not press one.
        button.refusesFirstResponder = true
    }
    let spacer = NSView()
    spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
    let buttons = NSStackView(views: [reopen, spacer, cancel, send])
    buttons.orientation = .horizontal
    buttons.spacing = 8
    buttons.translatesAutoresizingMaskIntoConstraints = false
    buttons.widthAnchor.constraint(equalToConstant: width).isActive = true

    let stack = NSStackView(views: [header, request, status, hint, buttons])
    stack.orientation = .vertical
    stack.alignment = .leading
    stack.spacing = 8
    stack.setCustomSpacing(12, after: hint)
    stack.translatesAutoresizingMaskIntoConstraints = false
    let content = NSView()
    content.addSubview(stack)
    NSLayoutConstraint.activate([
        stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 24),
        stack.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -14),
        stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 16),
        stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -16),
    ])

    let window = NSPanel(
        contentRect: .zero,
        styleMask: [.titled, .fullSizeContentView, .nonactivatingPanel],
        backing: .buffered,
        defer: false
    )
    window.titleVisibility = .hidden
    window.titlebarAppearsTransparent = true
    window.level = .floating
    window.hidesOnDeactivate = false
    window.isMovableByWindowBackground = true
    window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
    window.contentView = content
    window.setContentSize(content.fittingSize)
    if let screen = NSScreen.main {
        let frame = screen.visibleFrame
        window.setFrameTopLeftPoint(NSPoint(x: frame.maxX - window.frame.width - 20, y: frame.maxY - 20))
    }
    window.orderFrontRegardless()

    Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in
        MainActor.assumeIsolated { controller.refresh() }
    }
    app.run()
    exit(0)
}

if CommandLine.arguments.count >= 2 && CommandLine.arguments[1] == "panel" {
    guard CommandLine.arguments.count == 3,
          let data = FileManager.default.contents(atPath: CommandLine.arguments[2]),
          let spec = try? JSONDecoder().decode(PanelSpec.self, from: data),
          let tool = spec.open.first, tool.hasPrefix("/")
    else {
        stderr("usage: approve panel <panel.json>\n")
        exit(64)
    }
    MainActor.assumeIsolated { runPanel(spec) }
}

struct Prompt: Decodable {
    let title: String
    let subtitle: String?
    let icon: String?
    let request: String
    let reason: String
    let hint: String
    let deny: String
    let timeout_seconds: Double
    let secrets: [String]?
    let secrets_label: String?
    let secret_descriptions: [String: String]?
    let keychain_service: String?
    let file: String?
    let file_size: String?
    let file_label: String?
    let confirm: String?
}

guard CommandLine.arguments.count == 2,
      let data = FileManager.default.contents(atPath: CommandLine.arguments[1]),
      let prompt = try? JSONDecoder().decode(Prompt.self, from: data)
else {
    stderr("usage: approve <prompt.json>\n")
    exit(64)
}

let requestedSecrets: [String] = {
    guard let raw = prompt.secrets else { return [] }
    var seen = Set<String>()
    var unique: [String] = []
    for name in raw {
        guard validKeychainToken(name) else {
            stderr("invalid secret name in prompt\n")
            exit(64)
        }
        if seen.insert(name).inserted {
            unique.append(name)
        }
    }
    return unique
}()
if let svc = prompt.keychain_service, !validKeychainToken(svc) {
    stderr("invalid keychain_service in prompt\n")
    exit(64)
}

final class Deny: NSObject {
    @objc func deny(_ sender: Any?) {
        stderr("denied with the deny button\n")
        exit(1)
    }

    @objc func confirm(_ sender: Any?) {
        exit(0)
    }
}

let width: CGFloat = 380
let app = NSApplication.shared
app.setActivationPolicy(.accessory)

var probe: NSError?
let embedded = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &probe)
let policy: LAPolicy = embedded ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication

func label(_ text: String, size: CGFloat, weight: NSFont.Weight = .regular, color: NSColor = .labelColor) -> NSTextField {
    let field = NSTextField(wrappingLabelWithString: text)
    field.font = .systemFont(ofSize: size, weight: weight)
    field.textColor = color
    field.isSelectable = true
    field.preferredMaxLayoutWidth = width
    return field
}

func boxed(_ inner: NSView, fill: NSColor = .quaternaryLabelColor.withAlphaComponent(0.08), border: NSColor = .separatorColor) -> NSBox {
    inner.translatesAutoresizingMaskIntoConstraints = false
    let box = NSBox()
    box.boxType = .custom
    box.fillColor = fill
    box.borderColor = border
    box.borderWidth = 1
    box.cornerRadius = 8
    box.contentViewMargins = .zero
    box.contentView!.addSubview(inner)
    box.translatesAutoresizingMaskIntoConstraints = false
    NSLayoutConstraint.activate([
        box.widthAnchor.constraint(equalToConstant: width),
        inner.topAnchor.constraint(equalTo: box.contentView!.topAnchor, constant: 10),
        inner.bottomAnchor.constraint(equalTo: box.contentView!.bottomAnchor, constant: -10),
        inner.leadingAnchor.constraint(equalTo: box.contentView!.leadingAnchor, constant: 12),
        inner.trailingAnchor.constraint(equalTo: box.contentView!.trailingAnchor, constant: -12),
    ])
    return box
}

// The request in a quiet box: the one piece of text the agent wrote.
// Bounded in height via a scroll view so a tall multiline payload can never push
// the Touch ID sensor or Deny button off-screen.
let request = label(prompt.request, size: 13)
request.preferredMaxLayoutWidth = width - 24
let requestInner: NSView
let requestHeight = request.fittingSize.height
if requestHeight > 220 {
    let scroll = NSScrollView()
    scroll.hasVerticalScroller = true
    scroll.drawsBackground = false
    scroll.borderType = .noBorder
    request.frame = NSRect(x: 0, y: 0, width: width - 24, height: requestHeight)
    scroll.documentView = request
    scroll.translatesAutoresizingMaskIntoConstraints = false
    scroll.heightAnchor.constraint(equalToConstant: 220).isActive = true
    requestInner = scroll
} else {
    requestInner = request
}
let requestBox = boxed(requestInner)

let deny = Deny()
let denyButton = NSButton(title: prompt.deny, target: deny, action: #selector(Deny.deny(_:)))
denyButton.keyEquivalent = "\u{1b}"
// Never the keyboard focus: Space or Return on the way back to the window must not deny.
denyButton.refusesFirstResponder = true

let approval = NSStackView()
approval.orientation = .vertical
approval.alignment = .centerX
approval.spacing = 8
if let confirmTitle = prompt.confirm {
    approval.addArrangedSubview(label(prompt.hint, size: 11, color: .secondaryLabelColor))
    let confirmButton = NSButton(title: confirmTitle, target: deny, action: #selector(Deny.confirm(_:)))
    confirmButton.bezelColor = .controlAccentColor
    confirmButton.refusesFirstResponder = true
    let buttonRow = NSStackView(views: [denyButton, confirmButton])
    buttonRow.orientation = .horizontal
    buttonRow.spacing = 12
    approval.addArrangedSubview(buttonRow)
} else {
    if embedded {
        approval.addArrangedSubview(label(prompt.hint, size: 11, color: .secondaryLabelColor))
    }
    approval.addArrangedSubview(denyButton)
}
approval.translatesAutoresizingMaskIntoConstraints = false
approval.widthAnchor.constraint(equalToConstant: width).isActive = true

let stack = NSStackView()
stack.orientation = .vertical
stack.alignment = .leading
stack.spacing = 12

// Clean macOS-style header: agent-inbox icon on the left, short title + sender subtitle on the right.
let headerIcon: NSImage? = prompt.icon.flatMap { NSImage(contentsOfFile: $0) }
let headerTextWidth = headerIcon != nil ? width - 48 : width
let titleField = label(prompt.title, size: 15, weight: .semibold)
titleField.preferredMaxLayoutWidth = headerTextWidth

let headerTextStack = NSStackView()
headerTextStack.orientation = .vertical
headerTextStack.alignment = .leading
headerTextStack.spacing = 2
headerTextStack.addArrangedSubview(titleField)
if let sub = prompt.subtitle, !sub.isEmpty {
    let subField = label(sub, size: 12, color: .secondaryLabelColor)
    subField.preferredMaxLayoutWidth = headerTextWidth
    headerTextStack.addArrangedSubview(subField)
}

if let iconImg = headerIcon {
    let headerRow = NSStackView()
    headerRow.orientation = .horizontal
    headerRow.alignment = .centerY
    headerRow.spacing = 12
    let iconView = NSImageView(image: iconImg)
    iconView.imageScaling = .scaleProportionallyUpOrDown
    iconView.translatesAutoresizingMaskIntoConstraints = false
    NSLayoutConstraint.activate([
        iconView.widthAnchor.constraint(equalToConstant: 36),
        iconView.heightAnchor.constraint(equalToConstant: 36),
    ])
    headerRow.addArrangedSubview(iconView)
    headerRow.addArrangedSubview(headerTextStack)
    stack.addArrangedSubview(headerRow)
} else {
    stack.addArrangedSubview(headerTextStack)
}

stack.addArrangedSubview(requestBox)

// Whenever secrets are requested, render their exact names directly from requestedSecrets
// as a clean native list with key icons aligned to each name's center and owner-authored
// descriptions (from Keychain kSecAttrComment when keychain_service is set).
if !requestedSecrets.isEmpty {
    stack.setCustomSpacing(14, after: requestBox)
    let headerText = prompt.secrets_label ?? "This grants access to:"
    let headerField = label(headerText, size: 11, weight: .semibold, color: .secondaryLabelColor)
    stack.addArrangedSubview(headerField)
    stack.setCustomSpacing(8, after: headerField)

    var descriptions = prompt.secret_descriptions ?? [:]
    if let service = prompt.keychain_service {
        for (name, desc) in keychainDescriptions(service: service, names: requestedSecrets) {
            descriptions[name] = desc
        }
    }

    let listStack = NSStackView()
    listStack.orientation = .vertical
    listStack.alignment = .leading
    listStack.spacing = 9
    listStack.translatesAutoresizingMaskIntoConstraints = false
    listStack.widthAnchor.constraint(equalToConstant: width).isActive = true

    let symbolConfig = NSImage.SymbolConfiguration(pointSize: 12, weight: .semibold)
    let keySymbol = (NSImage(systemSymbolName: "key.horizontal.fill", accessibilityDescription: nil)
        ?? NSImage(systemSymbolName: "key.fill", accessibilityDescription: nil))?
        .withSymbolConfiguration(symbolConfig)

    let iconWidth: CGFloat = 18
    let iconGap: CGFloat = 8
    let textWidth = width - iconWidth - iconGap

    for name in requestedSecrets {
        let row = NSView()
        row.translatesAutoresizingMaskIntoConstraints = false
        row.widthAnchor.constraint(equalToConstant: width).isActive = true

        let iconView = NSImageView()
        if let keySymbol {
            iconView.image = keySymbol
        }
        iconView.imageAlignment = .alignCenter
        iconView.imageScaling = .scaleProportionallyDown
        iconView.contentTintColor = .systemOrange
        iconView.translatesAutoresizingMaskIntoConstraints = false
        row.addSubview(iconView)

        let nameField = NSTextField(wrappingLabelWithString: name)
        nameField.font = .monospacedSystemFont(ofSize: 13, weight: .semibold)
        nameField.textColor = .labelColor
        nameField.isSelectable = true
        nameField.preferredMaxLayoutWidth = textWidth
        nameField.translatesAutoresizingMaskIntoConstraints = false
        row.addSubview(nameField)

        var constraints: [NSLayoutConstraint] = [
            iconView.leadingAnchor.constraint(equalTo: row.leadingAnchor),
            iconView.widthAnchor.constraint(equalToConstant: iconWidth),
            iconView.heightAnchor.constraint(equalToConstant: 14),
            iconView.centerYAnchor.constraint(equalTo: nameField.centerYAnchor),
            nameField.leadingAnchor.constraint(equalTo: iconView.trailingAnchor, constant: iconGap),
            nameField.trailingAnchor.constraint(lessThanOrEqualTo: row.trailingAnchor),
            nameField.topAnchor.constraint(equalTo: row.topAnchor),
        ]

        if let desc = descriptions[name], !desc.isEmpty {
            let descField = NSTextField(wrappingLabelWithString: desc)
            descField.font = .systemFont(ofSize: 11.5, weight: .regular)
            descField.textColor = .secondaryLabelColor
            descField.isSelectable = true
            descField.preferredMaxLayoutWidth = textWidth
            descField.translatesAutoresizingMaskIntoConstraints = false
            row.addSubview(descField)
            constraints += [
                descField.leadingAnchor.constraint(equalTo: nameField.leadingAnchor),
                descField.trailingAnchor.constraint(lessThanOrEqualTo: row.trailingAnchor),
                descField.topAnchor.constraint(equalTo: nameField.bottomAnchor, constant: 2),
                descField.bottomAnchor.constraint(equalTo: row.bottomAnchor),
            ]
        } else {
            constraints.append(nameField.bottomAnchor.constraint(equalTo: row.bottomAnchor))
        }

        NSLayoutConstraint.activate(constraints)
        listStack.addArrangedSubview(row)
    }

    stack.addArrangedSubview(listStack)
    stack.setCustomSpacing(18, after: listStack)
} else if let fileName = prompt.file {
    stack.setCustomSpacing(14, after: requestBox)
    let headerField = label(prompt.file_label ?? "Opens on this Mac:", size: 11, weight: .semibold, color: .secondaryLabelColor)
    stack.addArrangedSubview(headerField)
    stack.setCustomSpacing(8, after: headerField)

    let iconView = NSImageView()
    iconView.image = NSImage(systemSymbolName: "doc.fill", accessibilityDescription: nil)?
        .withSymbolConfiguration(NSImage.SymbolConfiguration(pointSize: 12, weight: .semibold))
    iconView.contentTintColor = .systemBlue
    let nameField = NSTextField(wrappingLabelWithString: fileName)
    nameField.font = .monospacedSystemFont(ofSize: 13, weight: .semibold)
    nameField.isSelectable = true
    nameField.preferredMaxLayoutWidth = width - 100
    let sizeField = label(prompt.file_size ?? "", size: 11.5, color: .secondaryLabelColor)
    let fileRow = NSStackView(views: [iconView, nameField, sizeField])
    fileRow.orientation = .horizontal
    fileRow.alignment = .firstBaseline
    fileRow.spacing = 8
    stack.addArrangedSubview(fileRow)
    stack.setCustomSpacing(18, after: fileRow)
} else {
    stack.setCustomSpacing(18, after: requestBox)
}

stack.addArrangedSubview(approval)
stack.translatesAutoresizingMaskIntoConstraints = false

let content = NSView()
content.addSubview(stack)
NSLayoutConstraint.activate([
    stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 28),
    stack.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -18),
    stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 24),
    stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -24),
])

let window = NSPanel(
    contentRect: .zero,
    styleMask: [.titled, .fullSizeContentView],
    backing: .buffered,
    defer: false
)
window.titleVisibility = .hidden
window.titlebarAppearsTransparent = true
window.level = .modalPanel
window.hidesOnDeactivate = false
window.isMovableByWindowBackground = true
window.contentView = content
window.setContentSize(content.fittingSize)
window.center()
window.orderFrontRegardless()
window.makeKey()
app.activate(ignoringOtherApps: true)

DispatchQueue.main.asyncAfter(deadline: .now() + prompt.timeout_seconds) { exit(2) }

// macOS cancels the check when the window loses focus (systemCancel); that is not a denial.
// The window stays, and the check starts again, with a fresh fingerprint view, once the
// window is active again. Only the deny button, Escape, the prompt's Cancel or the timeout end it.
var fingerprint: LAAuthenticationView?
var paused = false

@MainActor func evaluate() {
    let context = LAContext()
    if embedded {
        fingerprint?.removeFromSuperview()
        let view = LAAuthenticationView(context: context, controlSize: .regular)
        approval.insertArrangedSubview(view, at: 0)
        fingerprint = view
    }
    context.evaluatePolicy(policy, localizedReason: prompt.reason) { success, error in
        DispatchQueue.main.async { @MainActor in
            if success {
                if let service = prompt.keychain_service, !requestedSecrets.isEmpty {
                    let (found, missing) = keychainRead(service: service, names: requestedSecrets)
                    stdoutJSON(["secrets": found, "missing": missing])
                }
                exit(0)
            }
            let code = (error as? LAError)?.code
            stderr("touch id: \(code.map { String($0.rawValue) } ?? "?") \(error?.localizedDescription ?? "")\n")
            switch code {
            case .systemCancel?, .appCancel?:
                paused = true
                if NSApp.isActive { paused = false; evaluate() }
            default:
                exit(1)
            }
        }
    }
}

NotificationCenter.default.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { _ in
    MainActor.assumeIsolated {
        if paused {
            paused = false
            evaluate()
        }
    }
}

if prompt.confirm == nil {
    MainActor.assumeIsolated { evaluate() }
}
app.run()
