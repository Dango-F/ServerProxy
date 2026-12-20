import AppKit
import Network

// EOF means the GUI has gone away. Only write stop markers for registered
// sessions; no signalling by PID, process name or listening port.
func supervisePanel(root: URL, pid: Int32) {
    let fm = FileManager.default
    var sessions = Set<URL>()
    while let path = readLine() {
        let file = URL(fileURLWithPath:path).standardizedFileURL
        let directory = file.deletingLastPathComponent()
        guard file.pathExtension == "status", directory.lastPathComponent.count == 64,
              directory.deletingLastPathComponent().path == root.path else { continue }
        sessions.insert(file)
    }
    let marker = root.appendingPathComponent(".update-\(pid)")
    if let date = try? marker.resourceValues(forKeys:[.contentModificationDateKey]).contentModificationDate,
       (0...30).contains(Date().timeIntervalSince(date)) {
        // A new GUI removes the ticket after taking ownership. Failed update
        // must not leave an indefinitely running proxy.
        for _ in 0..<300 {
            if !fm.fileExists(atPath:marker.path) { return }
            usleep(100_000)
        }
        try? fm.removeItem(at:marker)
    }
    for file in sessions {
        let stop = file.appendingPathExtension("stop")
        guard !fm.fileExists(atPath:stop.path),
              (try? file.deletingLastPathComponent().resourceValues(forKeys:[.isSymbolicLinkKey]).isSymbolicLink) == false,
              let text = try? String(contentsOf:file, encoding:.utf8),
              let phase = text.split(separator:"\t").first,
              ["queued","connecting","connected","reconnecting"].contains(String(phase)) else { continue }
        try? Data().write(to:stop, options:.atomic)
    }
}
if CommandLine.arguments.count == 4 && CommandLine.arguments[1] == "--lifetime",
   let pid = Int32(CommandLine.arguments[3]), pid > 1 {
    supervisePanel(root:URL(fileURLWithPath:CommandLine.arguments[2]).standardizedFileURL, pid:pid)
    exit(0)
}

// Each instance owns exactly one SSH child. Never look up an SSH PID by name.
func superviseSSH() throws {
    let status = CommandLine.arguments[2]
    let child = Process()
    child.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
    child.arguments = Array(CommandLine.arguments.dropFirst(3))
    child.standardInput = FileHandle.standardInput
    child.standardOutput = FileHandle.standardOutput
    child.standardError = FileHandle.standardError
    try child.run()
    let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
    timer.schedule(deadline: .now() + 1, repeating: 1)
    var stoppingSince: TimeInterval?
    timer.setEventHandler {
        if FileManager.default.fileExists(atPath: status + ".stop") {
            // Let the remote guard close gracefully, even if Clash is offline.
            // A blocked handshake cannot read the normal stop command.
            let now = ProcessInfo.processInfo.systemUptime
            if let start = stoppingSince {
                if now - start >= 4, child.isRunning { child.terminate() }
            } else { stoppingSince = now }
            return
        }
        let restart = status + ".restart"
        guard FileManager.default.fileExists(atPath: restart),
              let token = try? String(contentsOfFile: restart, encoding: .utf8),
              !token.isEmpty else { return }
        try? FileManager.default.removeItem(atPath: restart)
        if (try? String(contentsOfFile: status + ".ack", encoding: .utf8)) == token { return }
        if child.isRunning { child.terminate() }
    }
    timer.resume()
    child.waitUntilExit()
    timer.cancel()
    exit(child.terminationStatus)
}
if CommandLine.arguments.count > 3 && CommandLine.arguments[1] == "--ssh" {
    do { try superviseSSH() } catch { fputs("SSH 启动失败\n", stderr); exit(1) }
}

// One observer belongs to one background wrapper. It never opens a network socket
// or sends process signals. Its only output is a coalesced request for a probe.
guard CommandLine.arguments.count == 3, let parent = Int32(CommandLine.arguments[2]),
      parent > 1, getppid() == parent else { exit(0) }
let marker = URL(fileURLWithPath: CommandLine.arguments[1])
let offline = marker.deletingPathExtension().appendingPathExtension("offline")
let lifetime = DispatchSource.makeProcessSource(identifier: parent, eventMask: .exit, queue: .main)
lifetime.setEventHandler { exit(0) }
lifetime.resume()
guard getppid() == parent else { exit(0) }

var pending: DispatchWorkItem?
func scheduleCheck() {
    pending?.cancel()
    let item = DispatchWorkItem {
        guard getppid() == parent else { exit(0) }
        try? Data().write(to: marker, options: .atomic)
    }
    pending = item
    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5, execute: item)
}

let network = NWPathMonitor()
var previous: NWPath?
network.pathUpdateHandler = { path in
    DispatchQueue.main.async {
        defer { previous = path }
        // Pause only new attempts on a confirmed loss of the network.
        // A usable existing SSH path still takes priority over NWPath.
        if path.status == .unsatisfied {
            pending?.cancel()
            try? Data().write(to: offline, options: .atomic)
        } else {
            try? FileManager.default.removeItem(at: offline)
            if let old = previous, old != path, path.status == .satisfied {
                if old.status == .unsatisfied {
                    pending?.cancel()
                    try? Data().write(to: marker, options: .atomic)
                } else { scheduleCheck() }
            }
        }
    }
}
network.start(queue: DispatchQueue(label: "local.fyl.network"))
let wakeToken = NSWorkspace.shared.notificationCenter.addObserver(
    forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
) { _ in scheduleCheck() }
RunLoop.main.run()
