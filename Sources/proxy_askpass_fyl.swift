import AppKit
import Darwin
import Foundation

// The askpass process has no Edit menu. Handle editing inside its own modal window.
@MainActor
private final class AuthApplication: NSApplication {
    weak var form: AuthForm?

    override func sendEvent(_ event: NSEvent) {
        if event.type == .keyDown, let modal = modalWindow {
            let flags = event.modifierFlags.intersection([.command,.option,.shift,.control])
            let key = event.charactersIgnoringModifiers?.lowercased() ?? ""
            if (flags == .command && (key == "w" || key == "q")) || (flags.isEmpty && event.keyCode == 53) {
                // All authentication paths treat this response as cancellation, never approval.
                if !event.isARepeat { stopModal(withCode:.alertSecondButtonReturn) }
                return
            }
            if flags == .command {
                if let form, form.window === modal, form.handle(key) { return }
                if key == "a", modal.firstResponder?.tryToPerform(#selector(NSText.selectAll(_:)), with:nil) == true { return }
                if key == "c", modal.firstResponder?.tryToPerform(#selector(NSText.copy(_:)), with:nil) == true { return }
            }
        }
        super.sendEvent(event)
    }
}

@MainActor
private final class AuthForm: NSView {
    let field = NSSecureTextField()
    let label: NSTextField
    let board: NSPasteboard

    init(prompt:String, board:NSPasteboard = .general) {
        self.board = board
        label = NSTextField(wrappingLabelWithString:prompt)
        label.isSelectable = true
        label.isEditable = false
        label.font = .systemFont(ofSize:NSFont.systemFontSize)
        let width:CGFloat = 340
        let size = label.cell?.cellSize(forBounds:NSRect(x:0,y:0,width:width,height:10000))
        let h = max(20,ceil(size?.height ?? 20))
        super.init(frame:NSRect(x:0,y:0,width:width,height:h+40))
        label.frame = NSRect(x:0,y:40,width:width,height:h)
        field.frame = NSRect(x:0,y:3,width:width,height:24)
        field.placeholderString = "输入或粘贴 SSH 密码或口令"
        field.setAccessibilityLabel("SSH 密码或口令")
        addSubview(label)
        addSubview(field)
    }
    required init?(coder:NSCoder) { fatalError("Programmatic view only") }

    private func pasteSecret() {
        guard let window, field.currentEditor() != nil || window.makeFirstResponder(field),
              let editor = field.currentEditor() as? NSTextView,
              var text = board.string(forType:.string) else { NSSound.beep(); return }
        if text.last?.isNewline == true { text.removeLast() }
        guard !text.isEmpty, !text.contains(where:\.isNewline), !text.utf8.contains(0) else {
            NSSound.beep()
            return
        }
        editor.insertText(text,replacementRange:editor.selectedRange())
    }

    func handle(_ key:String) -> Bool {
        guard let editor = window?.firstResponder as? NSTextView else { return false }
        if editor === field.currentEditor() {
            switch key {
            case "a": editor.selectAll(nil)
            case "v": pasteSecret()
            case "x", "c": break // Never export a password selection.
            default: return false
            }
            return true
        }
        if editor === label.currentEditor() {
            switch key {
            case "a": editor.selectAll(nil)
            case "c":
                let range = editor.selectedRange()
                if range.length > 0, NSMaxRange(range) <= (label.stringValue as NSString).length {
                    let part = (label.stringValue as NSString).substring(with:range)
                    board.clearContents()
                    board.setString(part,forType:.string)
                }
            default: return false
            }
            return true
        }
        return false
    }
}

@main
struct ProxyAskpass {
    @MainActor
    static func main() {
        guard let prompt = CommandLine.arguments.dropFirst().first else { exit(1) }
        let env = ProcessInfo.processInfo.environment
        let sshPID = getppid()
        guard sshPID > 1 else { exit(1) }
        let cancelPath = env["FYL_PROXY_AUTH_CANCEL"]
        let markers = [cancelPath, env["FYL_PROXY_TUNNEL_STOP"]].compactMap { $0 }
        guard !cancelled(markers) else { exit(1) }
        let lock = acquireLock(env["FYL_PROXY_ASKPASS_LOCK"], sshPID: sshPID, markers: markers)
        guard !cancelled(markers) else { exit(1) }
        defer { if let lock { close(lock) } }

        // Capture the initiating app before this separate helper becomes active.
        let panel = env["FYL_PROXY_PANEL_PID"].flatMap { pid_t($0) }
            .flatMap { NSRunningApplication(processIdentifier: $0) }
        let returnTo = panel?.isActive == true ? panel : nil
        let app = AuthApplication.shared
        app.setActivationPolicy(.accessory)
        app.activate(ignoringOtherApps: true)

        let host = env["FYL_PROXY_HOST"] ?? "SSH"
        let hint = env["SSH_ASKPASS_PROMPT"]
        let alert = NSAlert()
        alert.informativeText = prompt.trimmingCharacters(in: .whitespacesAndNewlines)
        alert.window.level = .floating

        // If SSH is stopped while waiting for a reply, dismiss its prompt as well.
        let watcher = Timer(timeInterval: 0.25, repeats: true) { _ in
            if getppid() != sshPID || kill(sshPID, 0) != 0 || cancelled(markers) { exit(1) }
        }
        RunLoop.main.add(watcher, forMode: .common)
        defer { watcher.invalidate() }

        // OpenSSH 10.5 uses RP_ECHO for host-key verification without a confirm hint.
        let hostKeyPrompt = prompt.contains("Are you sure you want to continue connecting (yes/no")
            || prompt.hasPrefix("Please type 'yes' or 'no':")
            || prompt.hasPrefix("Please type 'yes', 'no' or the fingerprint:")
        if hint == "none" || hint == "confirm" || hostKeyPrompt {
            let info = NSTextField(wrappingLabelWithString:alert.informativeText)
            info.isSelectable = true
            info.isEditable = false
            let width: CGFloat = 360
            let size = info.cell?.cellSize(forBounds:NSRect(x:0,y:0,width:width,height:10000))
            info.frame = NSRect(x:0,y:0,width:width,height:max(20,ceil(size?.height ?? 20)))
            alert.informativeText = ""
            alert.accessoryView = info
        }
        if hint == "none" {
            alert.messageText = "\(host) · SSH 验证"
            alert.addButton(withTitle: "关闭")
            _ = alert.runModal()
            return
        }
        if hint == "confirm" || hostKeyPrompt {
            alert.messageText = hostKeyPrompt ? "\(host) · 核对主机指纹" : "\(host) · 确认 SSH 操作"
            alert.alertStyle = .warning
            alert.addButton(withTitle: hostKeyPrompt ? "确认指纹并连接" : "确认")
            alert.addButton(withTitle: "取消")
            // Make cancellation the default until the user has verified the details.
            alert.buttons[0].keyEquivalent = ""
            alert.buttons[1].keyEquivalent = "\r"
            guard alert.runModal() == .alertFirstButtonReturn else { cancel(cancelPath, sshPID: sshPID, returnTo: returnTo) }
            FileHandle.standardOutput.write(Data("yes\n".utf8))
            return
        }

        alert.messageText = "\(host) · SSH 认证"
        alert.addButton(withTitle: "连接")
        alert.addButton(withTitle: "取消")
        alert.buttons[1].keyEquivalent = "\u{1b}"
        let form = AuthForm(prompt:alert.informativeText)
        alert.informativeText = ""
        alert.accessoryView = form
        alert.window.initialFirstResponder = form.field
        (app as? AuthApplication)?.form = form
        guard alert.runModal() == .alertFirstButtonReturn else { cancel(cancelPath, sshPID: sshPID, returnTo: returnTo) }
        FileHandle.standardOutput.write(Data((form.field.stringValue + "\n").utf8))
    }

    private static func cancelled(_ markers: [String]) -> Bool {
        markers.contains { FileManager.default.fileExists(atPath: $0) }
    }

    // A failed askpass alone can prompt again. Record the cancellation before
    // releasing the lock, then stop only the system SSH client awaiting us.
    @MainActor
    private static func cancel(_ path: String?, sshPID: pid_t, returnTo panel: NSRunningApplication?) -> Never {
        guard let path else { exit(1) }
        let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, S_IRUSR | S_IWUSR)
        if fd >= 0 { close(fd) }
        if let panel, !panel.isTerminated, !panel.isHidden, NSApp.isActive {
            if #available(macOS 14.0, *) { NSApp.yieldActivation(to: panel) }
            _ = panel.activate(options: [])
        }
        var bytes = [CChar](repeating: 0, count: Int(PATH_MAX))
        let length = bytes.withUnsafeMutableBytes { proc_pidpath(sshPID, $0.baseAddress, UInt32($0.count)) }
        if length > 0, String(cString: bytes) == "/usr/bin/ssh", getppid() == sshPID {
            _ = kill(sshPID, SIGTERM)
        }
        exit(1)
    }

    private static func acquireLock(_ path: String?, sshPID: pid_t, markers: [String]) -> Int32? {
        guard let path else { return nil }
        let descriptor = open(path, O_CREAT | O_RDWR | O_NOFOLLOW, S_IRUSR | S_IWUSR)
        guard descriptor >= 0 else { exit(1) }
        while flock(descriptor, LOCK_EX | LOCK_NB) != 0 {
            guard errno == EWOULDBLOCK || errno == EINTR, !cancelled(markers), getppid() == sshPID,
                  kill(sshPID, 0) == 0 else { exit(1) }
            Thread.sleep(forTimeInterval: 0.2)
        }
        guard getppid() == sshPID, kill(sshPID, 0) == 0 else { exit(1) }
        return descriptor
    }
}
