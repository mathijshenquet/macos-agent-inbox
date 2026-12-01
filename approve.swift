// Asks you to approve one agent request in a single window: who sent it, the exact
// request text, and the Touch ID fingerprint embedded below them, so nothing can come
// between text and approval. Without Touch ID (lid closed, no Touch ID
// keyboard) it falls back to the system prompt, which also takes the login password.
// Exit 0 approved, 1 denied (the owner's reason, if any, on stdout), 2 timed out.
// Usage: approve <prompt.json> with {"title", "request", "reason", "hint", "deny", "deny_reason", "timeout_seconds"}.

import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI

struct Prompt: Decodable {
    let title: String
    let request: String
    let reason: String
    let hint: String
    let deny: String
    let deny_reason: String
    let timeout_seconds: Double
}

guard CommandLine.arguments.count == 2,
      let data = FileManager.default.contents(atPath: CommandLine.arguments[1]),
      let prompt = try? JSONDecoder().decode(Prompt.self, from: data)
else {
    FileHandle.standardError.write("usage: approve <prompt.json>\n".data(using: .utf8)!)
    exit(64)
}

// An optional reason, sent back to the agent with the denial. Return in it denies only once
// something is typed, so Return on the way back to the window never denies by accident.
let reasonField = NSTextField()
reasonField.placeholderString = prompt.deny_reason

final class Deny: NSObject {
    @objc func deny(_ sender: Any?) {
        FileHandle.standardError.write("denied with the deny button\n".data(using: .utf8)!)
        print(String(reasonField.stringValue.prefix(200)), terminator: "")
        exit(1)
    }

    @objc func submitReason(_ sender: Any?) {
        if !reasonField.stringValue.trimmingCharacters(in: .whitespaces).isEmpty { deny(sender) }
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

// The request in a quiet box: the one piece of text the agent wrote.
let request = label(prompt.request, size: 13)
request.preferredMaxLayoutWidth = width - 24
// Pinned on all sides inside the box's content view, so the wrapped text's full height sizes the
// box (as the box's content view itself it was cut off after one line).
request.translatesAutoresizingMaskIntoConstraints = false
let requestBox = NSBox()
requestBox.boxType = .custom
requestBox.fillColor = .quaternaryLabelColor.withAlphaComponent(0.08)
requestBox.borderColor = .separatorColor
requestBox.borderWidth = 1
requestBox.cornerRadius = 8
requestBox.contentViewMargins = .zero
requestBox.contentView!.addSubview(request)
requestBox.translatesAutoresizingMaskIntoConstraints = false
NSLayoutConstraint.activate([
    requestBox.widthAnchor.constraint(equalToConstant: width),
    request.topAnchor.constraint(equalTo: requestBox.contentView!.topAnchor, constant: 10),
    request.bottomAnchor.constraint(equalTo: requestBox.contentView!.bottomAnchor, constant: -10),
    request.leadingAnchor.constraint(equalTo: requestBox.contentView!.leadingAnchor, constant: 12),
    request.trailingAnchor.constraint(equalTo: requestBox.contentView!.trailingAnchor, constant: -12),
])

let deny = Deny()
let denyButton = NSButton(title: prompt.deny, target: deny, action: #selector(Deny.deny(_:)))
denyButton.keyEquivalent = "\u{1b}"
// Never the keyboard focus: Space or Return on the way back to the window must not deny.
denyButton.refusesFirstResponder = true
reasonField.target = deny
reasonField.action = #selector(Deny.submitReason(_:))

let denyRow = NSStackView(views: [reasonField, denyButton])
denyRow.orientation = .horizontal
denyRow.spacing = 8
denyRow.translatesAutoresizingMaskIntoConstraints = false
denyRow.widthAnchor.constraint(equalToConstant: width).isActive = true

let approval = NSStackView()
approval.orientation = .vertical
approval.alignment = .centerX
approval.spacing = 8
if embedded {
    approval.addArrangedSubview(label(prompt.hint, size: 11, color: .secondaryLabelColor))
}
approval.addArrangedSubview(denyRow)
approval.translatesAutoresizingMaskIntoConstraints = false
approval.widthAnchor.constraint(equalToConstant: width).isActive = true

let stack = NSStackView()
stack.orientation = .vertical
stack.alignment = .leading
stack.spacing = 10
stack.addArrangedSubview(label(prompt.title, size: 15, weight: .semibold))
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
            if success { exit(0) }
            let code = (error as? LAError)?.code
            FileHandle.standardError.write("touch id: \(code.map { String($0.rawValue) } ?? "?") \(error?.localizedDescription ?? "")\n".data(using: .utf8)!)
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
