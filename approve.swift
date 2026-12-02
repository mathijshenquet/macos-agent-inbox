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
//                   optional "keychain_service": "..."}
//     When both "secrets" and "keychain_service" are set, reads those exact items from
//     macOS Keychain ONLY after Touch ID succeeds and writes {"secrets", "missing"} JSON
//     to stdout.
//   approve keychain list <service>
//   approve keychain set <service> <name>   (reads secret value from stdin; requires Touch ID)
//   approve keychain rm <service> <name>    (requires Touch ID)

import AppKit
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

func keychainList(service: String) -> [String] {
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
    let names = items.compactMap { $0[kSecAttrAccount as String] as? String }
    return Array(Set(names)).sorted()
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

func keychainSet(service: String, name: String, value: Data) {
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
    let addQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: name,
        kSecValueData as String: value,
        kSecAttrAccess as String: itemAccess,
    ]
    let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
    if addStatus == errSecDuplicateItem {
        let updateAttrs: [String: Any] = [
            kSecValueData as String: value,
            kSecAttrAccess as String: itemAccess,
        ]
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
        guard args.count == 3, validKeychainToken(args[2]) else { exit(64) }
        let value = FileHandle.standardInput.readDataToEndOfFile()
        guard !value.isEmpty else {
            stderr("secret value on stdin must not be empty\n")
            exit(64)
        }
        keychainSet(service: service, name: args[2], value: value)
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

struct Prompt: Decodable {
    let title: String
    let request: String
    let reason: String
    let hint: String
    let deny: String
    let timeout_seconds: Double
    let secrets: [String]?
    let secrets_label: String?
    let keychain_service: String?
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
if embedded {
    approval.addArrangedSubview(label(prompt.hint, size: 11, color: .secondaryLabelColor))
}
approval.addArrangedSubview(denyButton)
approval.translatesAutoresizingMaskIntoConstraints = false
approval.widthAnchor.constraint(equalToConstant: width).isActive = true

let stack = NSStackView()
stack.orientation = .vertical
stack.alignment = .leading
stack.spacing = 10
stack.addArrangedSubview(label(prompt.title, size: 15, weight: .semibold))

// Whenever secrets are requested, render their exact names directly from requestedSecrets
// so no caller can hide which Keychain items will be read on approval.
if !requestedSecrets.isEmpty {
    let baseHeader = prompt.secrets_label ?? "Secrets"
    let header = prompt.keychain_service.map { "\(baseHeader) (\($0))" } ?? baseHeader
    let secretStack = NSStackView()
    secretStack.orientation = .vertical
    secretStack.alignment = .leading
    secretStack.spacing = 4
    secretStack.addArrangedSubview(label(header, size: 11, weight: .semibold, color: .secondaryLabelColor))
    let namesField = NSTextField(wrappingLabelWithString: requestedSecrets.joined(separator: "\n"))
    namesField.font = .monospacedSystemFont(ofSize: 13, weight: .medium)
    namesField.textColor = .labelColor
    namesField.isSelectable = true
    namesField.preferredMaxLayoutWidth = width - 24
    secretStack.addArrangedSubview(namesField)
    stack.addArrangedSubview(boxed(
        secretStack,
        fill: NSColor.systemOrange.withAlphaComponent(0.10),
        border: NSColor.systemOrange.withAlphaComponent(0.45)
    ))
}

stack.addArrangedSubview(requestBox)
stack.setCustomSpacing(18, after: requestBox)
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

MainActor.assumeIsolated { evaluate() }
app.run()
