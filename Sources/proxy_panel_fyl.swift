import ServiceManagement
import CoreServices
import UserNotifications
import AppKit
import Combine
import CryptoKit
import Darwin
import SwiftUI
import Network

// Routine panel checks use only local TCP. Candidate validation and remote HTTPS health are separate.
private enum LocalClashProbe {
    private static let queue = DispatchQueue(label: "local.fyl.clash-probe", qos: .utility)

    static func reachable(port: Int) async -> Bool {
        guard !Task.isCancelled, let value = UInt16(exactly: port), value > 0,
              let endpoint = NWEndpoint.Port(rawValue: value) else { return false }

        let parameters = NWParameters.tcp
        parameters.preferNoProxies = true
        let connection = NWConnection(host: .ipv4(.loopback), port: endpoint, using: parameters)
        // A single buffered result also handles an immediate connection, before next() runs.
        let (results, reply) = AsyncStream<Bool>.makeStream(bufferingPolicy: .bufferingOldest(1))
        let deadline = DispatchWorkItem { reply.finish() }
        defer {
            deadline.cancel()
            connection.cancel()
            reply.finish()
        }
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                reply.yield(true)
                reply.finish()
            case .waiting(.posix(.ECONNREFUSED)), .failed, .cancelled:
                reply.finish()
            default:
                break // Other transient states are bounded by the same one-second deadline.
            }
        }
        queue.asyncAfter(deadline: .now() + 1, execute: deadline)
        connection.start(queue: queue)
        var iterator = results.makeAsyncIterator()
        return await iterator.next() ?? false
    }
}

private struct CommandResult: Sendable {
    let code: Int32
    let output: String
}

private func runLocal(_ executable: String, _ arguments: [String],
                      environment: [String: String]? = nil, directory: URL? = nil, inputFile:URL? = nil,
                      timeout:TimeInterval? = nil) async -> CommandResult {
    await Task.detached(priority: .utility) {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        var childEnvironment = environment ?? ProcessInfo.processInfo.environment
        if childEnvironment["HOME"]?.isEmpty != false {
            childEnvironment["HOME"] = FileManager.default.homeDirectoryForCurrentUser.path
        }
        process.environment = childEnvironment
        if let directory { process.currentDirectoryURL = directory }
        let input = inputFile.flatMap { try? FileHandle(forReadingFrom:$0) }
        if inputFile != nil && input == nil { return CommandResult(code:-1,output:"") }
        defer { try? input?.close() }
        process.standardInput = input ?? FileHandle.nullDevice
        process.standardOutput = pipe
        process.standardError = pipe
        do {
            try process.run()
            var deadline:DispatchWorkItem?
            if let timeout {
                let stop = DispatchWorkItem { if process.isRunning { process.terminate() } }
                deadline = stop
                DispatchQueue.global(qos:.utility).asyncAfter(deadline:.now()+timeout,execute:stop)
            }
            defer { deadline?.cancel() }
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return CommandResult(code: process.terminationStatus, output: String(decoding: data, as: UTF8.self))
        } catch {
            return CommandResult(code: -1, output: error.localizedDescription)
        }
    }.value
}

private struct SSHAddress: Sendable {
    let user: String
    let hostname: String
    let port: String

    var endpoint: String {
        let address = hostname.contains(":") ? "[\(hostname)]" : hostname
        return "\(user)@\(address):\(port)"
    }

    init?(config: String) {
        var values: [String: String] = [:]
        for line in config.split(whereSeparator: \.isNewline) {
            let parts = line.split(maxSplits: 1, whereSeparator: \.isWhitespace)
            if parts.count == 2 { values[String(parts[0])] = String(parts[1]) }
        }
        guard let user = values["user"], !user.contains(where: \.isWhitespace),
              let hostname = values["hostname"], !hostname.contains(where: \.isWhitespace),
              let port = values["port"], let number = Int(port), (1...65_535).contains(number) else { return nil }
        self.user = user
        self.hostname = hostname
        self.port = port
    }
}

// Keep the installer outside the long-lived proxy session. Terminal owns the
// PTY and any SSH or sudo prompts. No password is passed to this application.
private enum TmuxInstall {
    static func command(root:Bool) -> String {
        let prefix = root ? "" : "sudo "
        return "\(prefix)apt-get update && \(prefix)apt-get install -y tmux && tmux -V"
    }

    static let remote = """
    if command -v tmux >/dev/null 2>&1; then
        tmux -V
    elif ! command -v apt-get >/dev/null 2>&1; then
        echo '未找到 apt-get，请使用该系统的软件包管理器安装 tmux。' >&2
        exit 1
    elif [ "$(id -u)" = 0 ]; then
        \(command(root:true))
    elif command -v sudo >/dev/null 2>&1; then
        \(command(root:false))
    else
        echo '安装 tmux 需要 root 或 sudo 权限，请联系管理员。' >&2
        exit 1
    fi
    """

    static func launcher(host:String,endpoint:String,config:CommandResult) -> String? {
        guard validAlias(host), config.code == 0, let address=SSHAddress(config:config.output),
              address.endpoint == endpoint,
              address.user.range(of:#"\A[A-Za-z0-9_][A-Za-z0-9_.@-]*\z"#,options:.regularExpression) != nil,
              address.hostname.range(of:#"\A[A-Za-z0-9_:][A-Za-z0-9_.:-]*\z"#,options:.regularExpression) != nil
        else { return nil }
        func quote(_ s:String) -> String { "'" + s.replacingOccurrences(of:"'",with:"'\\''") + "'" }
        let args = ["-tt","-S","none","-o","ControlMaster=no","-o","ClearAllForwardings=yes",
                    "-o","PermitLocalCommand=no","-o","ForwardAgent=no","-o","ConnectTimeout=15",
                    "-o","HostName="+address.hostname,"-l",address.user,"-p",address.port,
                    "--",host,"/bin/sh -c "+quote(remote)]
        return """
        #!/bin/bash
        /bin/rm -f "$0" || exit 1
        echo \(quote("tmux · "+endpoint))
        /usr/bin/ssh \(args.map(quote).joined(separator:" "))
        result=$?
        if [ "$result" != 0 ]; then echo '安装或版本检查未完成，请查看上方终端输出。'; fi
        read -r -p '按回车键结束…' _
        exit "$result"
        """
    }

    static func validAlias(_ host:String) -> Bool {
        host.range(of:#"\A[a-zA-Z0-9_.:][a-zA-Z0-9_.:%-]*\z"#,options:.regularExpression) != nil
    }

    static func writeLauncher(_ script:String, directory:URL = FileManager.default.temporaryDirectory) throws -> URL {
        let file=directory.appendingPathComponent("tmux-"+UUID().uuidString+".command")
        try Data(script.utf8).write(to:file,options:.withoutOverwriting)
        do {
            try FileManager.default.setAttributes([.posixPermissions:0o700],ofItemAtPath:file.path)
        } catch {
            try? FileManager.default.removeItem(at:file)
            throw error
        }
        return file
    }
}

private struct LocalSSHKey: Equatable, Sendable {
    enum Kind: String, Sendable {
        case ed25519 = "ssh-ed25519"
        case rsa = "ssh-rsa"
        var title: String { self == .ed25519 ? "Ed25519" : "RSA" }
        // ssh-rsa is the public file format, not a request for SHA-1 signatures.
        var signatures: [String] { self == .ed25519 ? ["ssh-ed25519"] : ["rsa-sha2-512","rsa-sha2-256"] }
    }
    let kind: Kind
    let publicKey: URL
    let fingerprint: String
    var privateKey: URL { publicKey.deletingPathExtension() }
    var pathLabel: String { (publicKey.path as NSString).abbreviatingWithTildeInPath }

    static func read(_ file:URL) async -> Self? {
        // ssh-copy-id evaluates the basename via a shell. Only pass plain filenames.
        let name = file.lastPathComponent
        guard name.range(of:#"\A[\p{L}0-9_][\p{L}\p{M}0-9_. @+-]*\.pub\z"#,options:.regularExpression) != nil,
              !name.hasSuffix("-cert.pub") else { return nil }
        let fm = FileManager.default
        for url in [file, file.deletingPathExtension()] {
            guard fm.isReadableFile(atPath:url.path),
                  (try? url.resourceValues(forKeys:[.isRegularFileKey]).isRegularFile) == true else { return nil }
        }
        guard let size = try? file.resourceValues(forKeys:[.fileSizeKey]).fileSize, size <= 65536,
              let raw = try? String(contentsOf:file,encoding:.utf8), !raw.contains("\0") else { return nil }
        let lines = raw.split(whereSeparator:\.isNewline)
        guard lines.count == 1 else { return nil }
        let fields = lines[0].split(maxSplits:2,whereSeparator:\.isWhitespace)
        guard fields.count >= 2, let kind = Kind(rawValue:String(fields[0])),
              let blob = Data(base64Encoded:String(fields[1])) else { return nil }
        let hash = Data(SHA256.hash(data:blob)).base64EncodedString().replacingOccurrences(of:"=",with:"")
        let fingerprint = "SHA256:" + hash
        let result = await runLocal("/usr/bin/ssh-keygen",["-l","-E","sha256","-f",file.path])
        let info = result.output.split(whereSeparator:\.isWhitespace)
        guard result.code == 0, info.count >= 3, info[1] == fingerprint,
              info.last == (kind == .rsa ? "(RSA)" : "(ED25519)") else { return nil }
        return LocalSSHKey(kind:kind, publicKey:file, fingerprint:fingerprint)
    }

    static func available(config:String, home:URL = FileManager.default.homeDirectoryForCurrentUser) async -> [Self] {
        var paths = [URL]()
        for line in config.split(whereSeparator:\.isNewline) where line.hasPrefix("identityfile ") {
            let value = String(line.dropFirst("identityfile ".count))
            let path: URL
            if value.hasPrefix("~/") { path = home.appendingPathComponent(String(value.dropFirst(2))) }
            else if value.hasPrefix("/") { path = URL(fileURLWithPath:value) }
            else { continue }
            paths.append(path.pathExtension == "pub" ? path : path.appendingPathExtension("pub"))
        }
        paths += ["id_ed25519.pub","id_rsa.pub"].map { home.appendingPathComponent(".ssh/"+$0) }
        var seen = Set<URL>()
        var result = [Self]()
        for url in paths where seen.insert(url.standardizedFileURL).inserted {
            if let key = await read(url) { result.append(key) }
        }
        return result.sorted { $0.kind == .ed25519 && $1.kind == .rsa }
    }
}

private struct KeyLoginTarget: Identifiable {
    let host: String
    let user: String
    let hostname: String
    let port: String
    let keys: [LocalSSHKey]
    private let allowedSignatures: Set<String>?
    private var index = 0
    var key: LocalSSHKey { keys[index] }
    var id: String { host }

    func selecting(_ choice: Int) -> Self {
        var target = self
        if keys.indices.contains(choice) { target.index = choice }
        return target
    }

    init?(host: String, config: String, keys: [LocalSSHKey]) {
        guard !keys.isEmpty, let address = SSHAddress(config: config) else { return nil }
        self.host = host
        self.user = address.user
        self.hostname = address.hostname
        self.port = address.port
        let policy = config.split(whereSeparator:\.isNewline)
            .first { $0.hasPrefix("pubkeyacceptedalgorithms ") }
            .map { Set($0.dropFirst("pubkeyacceptedalgorithms ".count).split(separator:",").map(String.init)) }
        self.allowedSignatures = policy
        self.keys = keys.filter { key in policy.map { !$0.isDisjoint(with:key.kind.signatures) } ?? true }
        guard !self.keys.isEmpty else { return nil }
    }

    var account: String { "\(user)@\(host)" }
    var options: [String] {
        ["-o", "PubkeyAcceptedAlgorithms=" + key.kind.signatures.filter { allowedSignatures?.contains($0) ?? true }.joined(separator:","),
         "-o", "User=\(user)", "-o", "HostName=\(hostname)", "-o", "Port=\(port)",
         "-o", "ControlPath=none", "-o", "ControlMaster=no", "-o", "ClearAllForwardings=yes",
         "-o", "PermitLocalCommand=no", "-o", "RequestTTY=no", "-o", "ConnectTimeout=15",
         "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2"]
    }
    var verificationArguments: [String] {
        ["-v", "-T", "-i", key.privateKey.path, "-o", "FingerprintHash=sha256", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
         "-o", "PreferredAuthentications=publickey", "-o", "StrictHostKeyChecking=yes",
         "-o", "UpdateHostKeys=no"] + options + ["--", host, "true"]
    }
    var copyArguments: [String] {
        ["-o", "BatchMode=no", "-o", "StdinNull=no"] + options + ["-i", key.publicKey.lastPathComponent, host]
    }
}

private func sshEnvironment(askpass: URL, host: String, lock: URL) -> [String: String] {
    var env = ProcessInfo.processInfo.environment
    env["SSH_ASKPASS"] = askpass.path
    env["SSH_ASKPASS_REQUIRE"] = "force"
    env.removeValue(forKey: "SSH_ASKPASS_PROMPT")
    env["FYL_PROXY_HOST"] = host
    env["FYL_PROXY_PANEL_PID"] = String(getpid())
    env["FYL_PROXY_ASKPASS_LOCK"] = lock.path
    return env
}

private func checkedLogin(_ result: CommandResult, key: LocalSSHKey) -> CommandResult {
    // IdentitiesOnly also permits identities from ssh_config. Do not credit another key.
    let lines = result.output.split(whereSeparator:\.isNewline)
    if result.code == 0 {
        if let accepted = lines.last(where:{ $0.hasPrefix("debug1: Server accepts key: ") }),
           accepted.split(whereSeparator:\.isWhitespace).contains(Substring(key.fingerprint)) {
            return CommandResult(code:0,output:"")
        }
        return CommandResult(code:-1,output:"未能确认选中的公钥，请核对该主机的 IdentityFile。")
    }
    let detail = lines.filter { !$0.hasPrefix("debug") }.suffix(3).joined(separator:"\n")
    return CommandResult(code:result.code,output:detail)
}

private func verifyKeyLogin(_ target: KeyLoginTarget) async -> CommandResult {
    let result = await runLocal("/usr/bin/ssh", target.verificationArguments)
    return checkedLogin(result,key:target.key)
}

private func copyPublicKey(_ target: KeyLoginTarget, environment: [String: String]) async -> CommandResult {
    guard await LocalSSHKey.read(target.key.publicKey) == target.key else {
        return CommandResult(code:-1,output:"本机密钥已变动，请重新选择。")
    }
    return await runLocal("/usr/bin/ssh-copy-id", target.copyArguments, environment: environment,
                          directory:target.key.publicKey.deletingLastPathComponent())
}

private func startBackgroundTunnel(shell: URL, askpass: URL, host: String, status: URL, lock: URL, remotePort: Int, localPort: Int, automatic:Bool) throws {
    let logURL = status.appendingPathExtension("log")
    guard FileManager.default.createFile(atPath: logURL.path, contents: nil,
                                         attributes: [.posixPermissions: 0o600]) else {
        throw CocoaError(.fileWriteUnknown)
    }
    let log = try FileHandle(forWritingTo: logURL)
    defer { try? log.close() }

    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/nohup")
    process.arguments = ["/bin/bash", shell.path, "--track", host, status.path, String(remotePort), String(localPort)]
    process.standardInput = FileHandle.nullDevice
    process.standardOutput = log
    process.standardError = log
    var env = sshEnvironment(askpass: askpass, host: host, lock: lock)
    env["FYL_PROXY_BACKGROUND"] = "1"
    env["FYL_CLASH_RECONNECT"] = automatic ? "1" : "0"
    if automatic { env["SSH_ASKPASS_REQUIRE"] = "never" }
    env["FYL_CLASH_ROUTE"] = lock.deletingLastPathComponent().appendingPathComponent(".clash-route").path
    for (key, name) in [("probeSeconds","FYL_PROBE_SECONDS"), ("ackSeconds","FYL_ACK_SECONDS")] {
        env[name] = String(UserDefaults.standard.integer(forKey: key))
    }
    env["FYL_PORT_LIMIT"] = String(PortConflictWait.resolve(UserDefaults.standard.integer(forKey: "portLimit")))
    process.environment = env
    try process.run()
}

private func processInfo(_ pid: pid_t) -> proc_bsdinfo? {
    guard pid > 0 else { return nil }
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size ? info : nil
}

private func processPath(_ pid: pid_t) -> String? {
    var bytes = [CChar](repeating: 0, count: Int(PATH_MAX))
    let length = bytes.withUnsafeMutableBytes { proc_pidpath(pid, $0.baseAddress, UInt32($0.count)) }
    return length > 0 ? String(cString: bytes) : nil
}

private func sshChildren(of parent: pid_t) -> [proc_bsdinfo] {
    let capacity = max(Int(proc_listchildpids(parent, nil, 0)), 0) + 8
    var pids = [pid_t](repeating: 0, count: capacity)
    let count = pids.withUnsafeMutableBytes { proc_listchildpids(parent, $0.baseAddress, Int32($0.count)) }
    return pids.prefix(max(Int(count), 0)).compactMap { pid in
        guard let info = processInfo(pid), info.pbi_ppid == UInt32(parent),
              info.pbi_uid == geteuid(), processPath(pid) == "/usr/bin/ssh" else { return nil }
        return info
    }
}

private enum TunnelPhase: String {
    case idle, queued, connecting, connected, reconnecting, disconnecting, failed, stopped

    var canRequestStop: Bool { self == .connected || self == .reconnecting || self == .connecting }
}

private struct ProbeReading: Equatable {
    let site: String
    let result: String
    var latency: String?
    var reachable = false
    var summary: String {
        guard let latency else { return "\(site)   \(result)" }
        let label = site == "OpenAI" && result == "401" ? "可达 401" : "HTTP \(result)"
        return "\(site)   \(label) · \(latency)"
    }
}

private struct ProxyCommands: Equatable {
    // "-" encodes an explicit choice, never an empty or invalid text field.
    let token:String
    init?(_ token:String) {
        guard token == "-" || ((1...24).contains(token.utf8.count) && token.utf8.allSatisfy({
            (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 95
        })) else { return nil }
        self.token = token
    }
    var tail:String { token == "-" ? "" : "_" + token }
    var on:String { "proxy_on" + tail }
    var off:String { "proxy_off" + tail }
    var test:String { "proxy_test" + tail }
    var status:String { "proxy_status" + tail }
}

private struct GPUOptions: Codable, Equatable {
    var enabled=true, tray=true, temperature=true, power=true, mib=false
    var foreground=3, background=60
    private var processList:Bool?
    // Optional for decoding preferences saved before per-host process filters.
    private var processOwners:[String:String]?
    func owner(for host:String) -> String? {
        processOwners?[host.lowercased()]
    }
    mutating func selectOwner(_ owner:String?, for host:String) {
        var next=processOwners ?? [:]
        next[host.lowercased()]=owner.flatMap { !$0.isEmpty && GPUJob.safe($0) ? $0 : nil }
        processOwners=next.isEmpty ? nil : next
    }
    var showJobs:Bool {
        get { processList ?? true }
        set { processList=newValue }
    }
    var unit:String { mib ? "MiB" : "GiB" }
    func memory(_ value:Double?) -> String {
        guard let value else { return "—" }
        return mib ? String(format:"%.0f",value) : String(format:"%.1f",value/1024)
    }
}

private struct GPUVersions: Equatable {
    let driver: String
    let cuda: String
    let toolkit: String

    init?(_ response: String, channel: String) {
        guard !channel.isEmpty, response.utf8.count <= 160 else { return nil }
        let fields = response.split(separator: " ").map(String.init)
        guard fields.count == 4, fields[0] == channel else { return nil }
        func valid(_ field: String) -> Bool {
            field == "-" || field.range(of: #"\A[0-9]{1,8}(\.[0-9]{1,8}){1,3}\z"#, options: .regularExpression) != nil
        }
        guard valid(fields[1]), valid(fields[2]), fields[3] == "missing" || valid(fields[3]) else { return nil }
        driver = fields[1] == "-" ? "—" : fields[1]
        cuda = fields[2] == "-" ? "—" : fields[2]
        toolkit = fields[3] == "missing" ? "未找到 nvcc" : (fields[3] == "-" ? "—" : fields[3])
    }
}

private struct GPUDevice: Identifiable, Equatable {
    let index:Int, id:String, name:String
    let used:Double?, total:Double?, free:Double?, load:Double?, temp:Double?, watts:Double?, limit:Double?
    let mig:Bool
    var fraction:Double? {
        guard let used, let total, total>0, used<=total else { return nil }
        return used/total
    }
    var tint:Color {
        guard let value=fraction else { return .secondary }
        switch value {
        case ..<0.30: return .green
        case ..<0.60: return .blue
        case ..<0.85: return .orange
        default: return .red
        }
    }
    var command:String { "export CUDA_VISIBLE_DEVICES=\(index)" }
    var watch:String { "watch -n 2 nvidia-smi -i \(index)" }
    init?(_ line:Substring) {
        let f=line.split(separator:",",omittingEmptySubsequences:false).map{$0.trimmingCharacters(in:.whitespaces)}
        guard (10...11).contains(f.count), let n=Int(f[0]), (0...65535).contains(n),
              f[1].range(of:#"\AGPU-[0-9a-fA-F-]{4,48}\z"#,options:.regularExpression) != nil,
              !f[2].isEmpty, f[2].count<=120, f[2].rangeOfCharacter(from:.controlCharacters)==nil else { return nil }
        func number(_ i:Int,_ maxValue:Double=1e9) -> Double? {
            guard let v=Double(f[i]), v.isFinite, v>=0, v<=maxValue else { return nil }
            return v
        }
        index=n; id=f[1]; name=f[2]
        used=number(3); total=number(4); free=number(5)
        load=number(6,100); temp=number(7,200); watts=number(8); limit=number(9)
        mig=f.count==11 && f[10].lowercased()=="enabled"
    }
}

// Only numeric tmux identities may enter a command. Labels are display data.
private struct GPUPane: Codable, Equatable {
    let server, session, window, pane, paneID, root: Int
    let name: String
    var valid: Bool {
        [server, session, window, pane, paneID, root].allSatisfy { (0...Int(Int32.max)).contains($0) }
            && server > 0 && root > 0 && !name.isEmpty && GPUJob.safe(name)
    }
    var label: String { "\(name):\(window).\(pane)" }
    var command: String {
        // Confirm the original pane still exists and hasn't been renumbered.
        let fields = "#{pid} #{session_id} #{window_index} #{pane_index} #{pane_id} #{pane_pid}"
        let identity = "\(server) $\(session) \(window) \(pane) %\(paneID) \(root)"
        let destination = "'$\(session):\(window).\(pane)'"
        return "if tmux list-panes -a -F '\(fields)' | grep -Fxq '\(identity)'; then " +
            "if [ -n \"${TMUX:-}\" ]; then tmux switch-client -t \(destination); " +
            "else tmux attach-session -E -f ignore-size -t \(destination); fi; " +
            "else echo 'tmux target changed. Refresh GPU details.' >&2; false; fi"
    }
    func arguments(host:String, endpoint:String, config:CommandResult) -> [String]? {
        guard valid, TmuxInstall.validAlias(host), config.code == 0,
              let address=SSHAddress(config:config.output), address.endpoint == endpoint,
              address.user.range(of:#"\A[A-Za-z0-9_][A-Za-z0-9_.@-]*\z"#,options:.regularExpression) != nil,
              address.hostname.range(of:#"\A[A-Za-z0-9_:][A-Za-z0-9_.:-]*\z"#,options:.regularExpression) != nil
        else { return nil }
        return ["-e","/usr/bin/ssh","-tt","-S","none","-o","ControlMaster=no",
                "-o","ClearAllForwardings=yes","-o","PermitLocalCommand=no","-o","ForwardAgent=no",
                "-o","ConnectTimeout=15","-o","HostName="+address.hostname,"-l",address.user,
                "-p",address.port,"--",host,command]
    }
}

private struct GPUJob: Codable, Equatable {
    let gpu: String
    let pid: Int
    let binary, kind: String
    let memory: Int?
    var owner, script: String?
    var seconds: Int?
    var target: GPUPane?
    var lifetime: String?
    var checked: Bool?
    // Local state belongs to a single tunnel generation. Never decode remote timestamps.
    var reviewed: Date?
    var began: Date?
    enum CodingKeys: String, CodingKey {
        case gpu,pid,binary,kind,memory,owner,script,seconds,target,lifetime,checked
    }
    var title: String { (script?.isEmpty == false ? script : nil) ?? binary }
    func duration(at now:Date) -> String {
        guard let seconds else { return "—" }
        let s=began.map { max(0,Int(now.timeIntervalSince($0))) } ?? seconds
        let days = s / 86400
        return (days > 0 ? "\(days) 天 " : "") + String(format:"%02d:%02d:%02d",s/3600%24,s/60%60,s%60)
    }
    var typeName: String {
        switch kind {
        case "C": return "计算"
        case "G": return "图形"
        case "C+G": return "计算与图形"
        case "M", "M+C": return "MPS 计算"
        case "O": return "其他"
        default: return "类型未知"
        }
    }
    static func safe(_ text:String) -> Bool {
        text.utf8.count <= 288 && text.rangeOfCharacter(from:.controlCharacters)==nil
    }
    var valid: Bool {
        (1...Int(Int32.max)).contains(pid) && (0...1_000_000_000).contains(memory ?? 0)
            && (0...10_000_000_000).contains(seconds ?? 0)
            && ["C","G","C+G","M","M+C","O","?"].contains(kind)
            && [gpu,binary,owner ?? "",script ?? ""].allSatisfy(Self.safe)
            && target?.valid != false && validLifetime
    }
    private var validLifetime:Bool {
        guard let lifetime else { return true } // Old tunnel, never eligible for reuse.
        return lifetime.hasPrefix("\(pid)-") && lifetime.utf8.count<=53 &&
            lifetime.range(of:#"\A[0-9]{1,10}-[0-9]{1,20}-[0-9]{1,10}-[0-9]{1,10}\z"#,options:.regularExpression) != nil
    }
    func usage(_ options:GPUOptions) -> String {
        guard let memory else { return "—" }
        if options.mib || memory < 1024 { return "\(memory) MiB" }
        return options.memory(Double(memory))+" GiB"
    }
}

private struct GPUJobReport: Codable, Equatable {
    var rows:[GPUJob]
    let unavailable:[String]
    let truncated:Bool
    var metrics:[String:String]?
    // XML does not guarantee the device ordinal. Keep CSV names and indices by UUID.
    func applying(to devices:[GPUDevice]) -> [GPUDevice]? {
        guard let metrics, !devices.isEmpty, metrics.count==devices.count else { return nil }
        var next=[GPUDevice]()
        for card in devices {
            guard let fields=metrics[card.id], fields.utf8.count<=160,
                  fields.split(separator:",",omittingEmptySubsequences:false).count==8,
                  let value=GPUDevice(Substring("\(card.index),\(card.id),\(card.name),"+fields)),
                  value.mig==card.mig, let used=value.used, let total=value.total, let free=value.free,
                  total>0, used<=total, free<=total,
                  card.load==nil || value.load != nil, card.temp==nil || value.temp != nil,
                  card.watts==nil || value.watts != nil, card.limit==nil || value.limit != nil
            else { return nil }
            next.append(value)
        }
        return next
    }
    static func parse(_ packet:String) -> GPUJobReport? {
        guard packet.utf8.count <= 38400, let bytes=Data(base64Encoded:packet),
              let result=try? JSONDecoder().decode(Self.self,from:bytes),
              result.rows.allSatisfy(\.valid), result.unavailable.allSatisfy(GPUJob.safe)
        else { return nil }
        return result
    }
}

private enum GPUInterest: Int { case idle, overview, details }

private struct GPUJobState: Equatable {
    var interest=GPUInterest.idle
    var queued=false
    var recheck=false
    var coversDevice=false
    var stamp:Date?
    var pending:String?
    var requested=Date.distantPast
    var report:GPUJobReport?
    var error=""
    func rows(_ card:GPUDevice, owner:String?=nil) -> [GPUJob] {
        report?.rows.filter { $0.gpu == card.id && (owner == nil || $0.owner == owner) } ?? []
    }
    private func unknownOwners(_ card:GPUDevice) -> Int {
        guard let report else { return 0 }
        return report.rows.lazy.filter {
            $0.gpu == card.id && ($0.owner?.isEmpty != false || $0.owner == "其他用户")
        }.count
    }
    func countHelp(_ card:GPUDevice, owner:String?) -> String? {
        guard owner != nil, available(card) else { return nil }
        let unknown=unknownOwners(card)
        guard unknown>0 else { return nil }
        return "这张显卡上有 \(unknown) 个进程无法识别所属用户，未计入当前筛选结果。"
    }
    func note(_ card:GPUDevice, owner:String?=nil, compact:Bool=false) -> String {
        guard let report else { return error }
        if !available(card) { return "驱动未提供完整进程信息" }
        if report.truncated { return "进程较多，仅列出部分记录" }
        guard rows(card,owner:owner).isEmpty else { return "" }
        if owner != nil {
            // The compact popover has no count badge to hover over.
            if compact && unknownOwners(card)>0 { return "无匹配进程，部分用户无法识别" }
            return "该用户暂无可见进程"
        }
        return "未发现可见进程"
    }
    func available(_ card:GPUDevice) -> Bool {
        guard let report, !report.unavailable.contains(card.id) else { return false }
        return report.metrics == nil || report.metrics?[card.id] != nil
    }
    func count(_ card:GPUDevice, owner:String?) -> String? {
        guard available(card), let report else { return nil }
        let n=rows(card,owner:owner).count
        // With a filter, count exactly the same rows as the expanded list.
        if owner != nil { return "\(n) 个进程" }
        if report.truncated && n==0 { return nil }
        return String(n)+(report.truncated ? "+":"")+" 个进程"
    }

    // Only bounded numeric identities and cache flags go over the existing control pipe.
    func options(now:Date) -> String {
        var result=interest == .details ? "d":"s"
        var seen=Set<String>()
        for row in report?.rows ?? [] {
            guard let id=row.lifetime, row.owner != nil, seen.insert(id).inserted else { continue }
            let age=row.reviewed.map { now.timeIntervalSince($0) }
            let flag=age.map { !recheck && (0..<30).contains($0) ? "t":"r" } ?? "p"
            let hint=","+flag+id
            if result.utf8.count+hint.utf8.count>2400 { break }
            result+=hint
        }
        return result
    }

    mutating func merge(_ incoming:GPUJobReport, now:Date) {
        var old=[String:GPUJob]()
        for row in report?.rows ?? [] {
            if let id=row.lifetime { old[id]=row }
        }
        var next=incoming
        // Replace membership and memory each sample, sharing metadata across GPUs only
        // for the same PID, start ticks, UID, parent and executable in this connection.
        for i in next.rows.indices {
            var row=next.rows[i]
            guard let id=row.lifetime else { continue }
            if let prior=old[id], prior.binary==row.binary, row.owner==nil || row.owner==prior.owner {
                row.owner=row.owner ?? prior.owner
                row.script=row.script ?? prior.script
                if row.seconds==nil { row.seconds=prior.seconds; row.began=prior.began }
                if row.checked != true { row.target=prior.target; row.reviewed=prior.reviewed }
            }
            if row.checked==true { row.reviewed=now }
            if row.began==nil, let seconds=row.seconds { row.began=now.addingTimeInterval(-Double(seconds)) }
            next.rows[i]=row
        }
        report=next; stamp=now; error=""
    }

    mutating func poll(now:Date, maxAge:Double, read:()->String?, cancel:()->Void) {
        if let stamp, !(0...maxAge).contains(now.timeIntervalSince(stamp)) {
            report=nil; self.stamp=nil
        }
        guard let token=pending else { return }
        if !(0..<10).contains(now.timeIntervalSince(requested)) {
            cancel(); pending=nil; error="进程查询超时"; return
        }
        guard let packet=read(), packet.hasPrefix(token+" ") else { return }
        pending=nil
        if let fresh=GPUJobReport.parse(String(packet.dropFirst(token.count+1))) {
            merge(fresh,now:now)
        } else { error="无法读取进程列表" }
    }
}


private struct GPUSnapshot: Equatable {
    let session:String, channel:String
    var devices:[GPUDevice]=[]
    var jobs=GPUJobState()
    var supportsJobs:Bool { channel.hasPrefix("v2-jobs-") }
    var stamp:Date?
    var requested=Date.distantPast
    var pending:String?
    var refreshVersions = false
    var error=""
    var paused=false
    var fresh:Bool { stamp != nil && error.isEmpty }
    // A faster foreground cadence must not immediately invalidate a background sample.
    mutating func expireIfNeeded(now: Date, background: Int) {
        guard fresh, let stamp else { return }
        let elapsed = now.timeIntervalSince(stamp)
        if elapsed > Double(max(120, background + 15)) || elapsed < 0 { error = "stale" }
    }
    var mostFree: (index: Int, free: Double)? {
        guard fresh else { return nil }
        var winner: (index: Int, free: Double)?
        // receive() sorts by GPU index. Keep the first card on ties.
        for device in devices where !device.mig {
            guard let free = device.free else { continue }
            if let winner, winner.free >= free { continue }
            winner = (device.index, free)
        }
        return winner
    }
    var best: Double? { mostFree?.free }
    var reason:String {
        switch error {
        case "legacy": return "旧版连接，手动重连后可检测 GPU"
        case "empty": return "未检测到可见的 NVIDIA GPU"
        case "missing": return "服务器未提供 nvidia-smi"
        case "notimer": return "缺少 timeout，已暂停查询"
        case "driver": return "无法读取 NVIDIA 驱动"
        case "denied": return "没有 GPU 查询权限"
        case "timeout": return "查询超时"
        case "stale": return "GPU 数据长时间未更新"
        case "io": return "无法提交查询"
        case "": return ""
        default: return "GPU 数据格式异常"
        }
    }
    func summary(_ options:GPUOptions) -> String {
        guard fresh else { return reason }
        if let card = mostFree {
            return "\(devices.count) 张卡 · 最大空闲 \(options.memory(card.free)) \(options.unit) · GPU \(card.index)"
        }
        return "\(devices.count) 张 GPU · " + (devices.allSatisfy(\.mig) ? "MIG 已启用" : "可用显存未知")
    }
    // Connection-scoped schedule. One outstanding query per channel, with a single
    // follow-up for manual refresh or an expansion during a summary request.
    mutating func refresh(now:Date, interval:Int, background:Int, interest:GPUInterest,
                          showJobs:Bool, manual:Bool, readGPU:()->String?,
                          writeGPU:(String)throws->Void, readJobs:()->String?,
                          writeJobs:(String,String?)throws->Void, cancel:()->Void) {
        if manual && channel.hasPrefix("v2-") { refreshVersions=true }
        if pending != nil {
            if !(0..<12).contains(now.timeIntervalSince(requested)) {
                pending=nil; error="timeout"
            } else if let reply=readGPU() { receive(reply,now:now) }
        }
        expireIfNeeded(now:now,background:background)
        let layered=channel.hasPrefix("v2-jobs-layer-")
        var fallback=false
        if supportsJobs && showJobs {
            jobs.poll(now:now,maxAge:Double(max(120,background+15)),read:readJobs,cancel:cancel)
            let age=now.timeIntervalSince(jobs.requested)
            if jobs.coversDevice && (jobs.pending==nil || age>=3 || manual) {
                jobs.coversDevice=false
                if jobs.pending==nil, jobs.error.isEmpty, let next=jobs.report?.applying(to:devices) {
                    devices=next; stamp=now; error=""
                } else { fallback=true }
            }
            let entering=interest.rawValue>jobs.interest.rawValue
            jobs.interest=interest
            let foreground=layered ? interval:(interest == .details ? 3:5)
            let cadence=interest == .idle ? (layered ? background:0) : foreground
            if entering || manual { jobs.queued=true }
            if manual { jobs.recheck=true }
            if interest == .idle && !manual { jobs.queued=false; jobs.recheck=false }
            let delay=jobs.error.isEmpty ? cadence:max(cadence,15)
            let due=cadence>0 && (age>=Double(delay) || age<0)
            let canSample = !paused && (fresh || (layered && (error.isEmpty || error=="stale")))
            if jobs.pending==nil && (manual || (canSample && (jobs.queued || due))) {
                let token=UUID().uuidString.lowercased().replacingOccurrences(of:"-",with:"")
                jobs.requested=now
                do {
                    try writeJobs(token,layered ? jobs.options(now:now):nil)
                    jobs.pending=token
                    if layered && fresh && pending==nil && !refreshVersions && !fallback &&
                        jobs.report?.applying(to:devices) != nil {
                        // The next XML sample also supplies all changing device fields.
                        jobs.coversDevice=true; requested=now
                    }
                } catch { jobs.error="无法提交进程查询"; cancel() }
                jobs.queued=false; jobs.recheck=false
            }
        } else if jobs != GPUJobState() {
            if jobs.pending != nil { cancel() }
            jobs=GPUJobState()
        }
        let age=now.timeIntervalSince(requested)
        let delay=error.isEmpty || error=="stale" ? interval:max(interval,30)
        let due = !paused && interval>0 && (age>=Double(delay) || age<0 || fallback)
        if pending==nil && !jobs.coversDevice && (manual || due || refreshVersions) {
            let token=UUID().uuidString.lowercased().replacingOccurrences(of:"-",with:"")
            requested=now; paused=false
            do {
                let request=refreshVersions ? token+":versions":token
                refreshVersions=false
                try writeGPU(request)
                pending=token
            } catch { self.error="io" }
        }
    }
    mutating func receive(_ text:String, now:Date) {
        guard let pending, text.hasPrefix(pending+" ") else { return }
        self.pending=nil
        let payload=text.dropFirst(pending.count+1)
        guard payload.hasPrefix("ok ") else {
            error=String(payload.prefix(24))
            if error.isEmpty { error="invalid" }
            paused=["empty","missing","notimer"].contains(error)
            return
        }
        let rows=payload.dropFirst(3).split(separator:";")
        let next=rows.compactMap(GPUDevice.init)
        guard !next.isEmpty, rows.count==next.count,
              Set(next.map(\.id)).count==next.count, Set(next.map(\.index)).count==next.count
        else { error="invalid"; return }
        devices=next.sorted { $0.index < $1.index }
        error=""; paused=false; stamp=now
    }
}


private struct TunnelDisplay: Equatable {
    var gpuChannel = ""
    var gpuVersions: GPUVersions?
    var clearStamp = ""
    var suffixMarker = ""
    var commands:ProxyCommands? {
        if suffixMarker.isEmpty && synced { return ProxyCommands("fyl") }
        return ProxyCommands(suffixMarker)
    }
    let phase: TunnelPhase
    var detail = ""
    var probeSupported = false
    var healthy: Bool? = nil
    var adaptive = false
    var clashDown = false
    var readings: [ProbeReading] = []
    var sessionPort: Int?
    var sessionLocalPort: Int?
    var codexCode = ""
    var desktopChannel = false
    var checksProxyBeforeInstall = false
    var canUseInstaller:Bool {
        guard desktopChannel, checksProxyBeforeInstall, !suffixMarker.isEmpty, !codexCode.isEmpty, codexCode != "unconfigured",
              syncCode != "legacy" else { return false }
        return synced || syncCode == "ready"
    }
    var codexBusy: Bool {
        ["pending","checking","preparing","enabling","downloading","installing","verifying","closed","repairing","repaired","validating","inspecting","probing","backingup","staging","switching"].contains(codexCode)
    }
    var packageFailure:Bool {
        ["manifest","execmissing","component","permissions","resources","checksum","verifycli","broken","layout","external"].contains(codexCode)
    }
    var probeFailure:Bool { codexCode.hasPrefix("handshake") || codexCode.hasPrefix("probetimeout") }
    var mayRepair:Bool {
        canUseInstaller && ((packageFailure && !["layout","external"].contains(codexCode)) ||
            probeFailure || ["running","rolledback","backupfailed","processcheck"].contains(codexCode))
    }
    var codexOK:Bool { codexCode.hasPrefix("desktop ") }
    var needsLogin:Bool { codexCode.hasPrefix("signin ") }
    var authUnknown:Bool { codexCode.hasPrefix("autherror ") }
    var codexDescription: String {
        let version = codexCode.split(separator:" ").last.map(String.init) ?? ""
        if codexCode.hasPrefix("existing ") { return "已安装 Codex CLI \(version)，已跳过安装。" }
        if codexCode.hasPrefix("done ") { return "已安装 Codex CLI \(version)，安装代理已关闭。" }
        if codexOK { return "桌面端环境已就绪 · Codex \(version) 已登录" }
        if needsLogin { return "Codex \(version) 已安装，等待登录" }
        if authUnknown { return "未能确认登录状态，请在远端运行 codex login status 后重新验证。" }
        switch codexCode.split(separator:" ").first.map(String.init) ?? "" {
        case "manifest": return "安装包清单缺失、无效或版本不匹配。"
        case "layout": return "暂不支持此安装包布局，请核对安装来源。"
        case "execmissing": return "安装包缺少执行服务 codex-exec-server 或清单未声明该组件。"
        case "component": return "缺少代码执行组件 codex-code-mode-host。"
        case "resources": return "资源目录或 rg、bwrap 等必要文件不完整。"
        case "permissions": return "Codex 或配套组件没有执行权限。"
        case "checksum": return "资源文件与安装包内的校验清单不一致。"
        case "external": return "此安装由其他工具管理，或位置无法安全确认。请通过原渠道修复。"
        case "inspecting": return "正在检查安装包、文件权限和资源校验值…"
        case "probing": return "正在隔离启动服务，验证协议握手和只读请求…"
        case "handshake": return "服务启动或协议握手失败，未确认桌面端可用。"
        case "probetimeout": return "服务握手超时，请先重新验证。"
        case "backingup": return "正在备份并校验原安装…"
        case "backupfailed": return "备份未通过校验，已停止修复。"
        case "staging": return "正在独立目录中准备官方安装包…"
        case "switching": return "正在复核使用状态并切换安装包…"
        case "running": return "当前用户还有 Codex 运行，已暂停修复。请在会话结束后重试。"
        case "processcheck": return "无法确认 Codex 是否正在使用，已停止修复。"
        case "healthy": return "原安装已通过包检查和握手，未替换。请重新验证。"
        case "rolledback": return "切换后验证未通过，已恢复原安装。"
        case "changed": return "安装或配置已有变化，已停止修复，请重新检查。"
        case "repairing": return "发现已有安装，正在核验并修复登录 PATH…"
        case "repaired": return "PATH 已修复，正在验证…"
        case "validating": return "正在验证登录环境、桌面端命令、HTTPS 和登录状态…"
        case "shell": return "当前账号的登录 Shell 不是 Bash，无法验证桌面端启动环境。"
        case "envproxy": return "登录环境未使用当前代理端口，请重新配置第 2 步。"
        case "envpath": return "登录环境找不到匹配的 Codex，请使用「配置并验证」检查安装和 PATH。"
        case "server": return "Codex 的 app-server 命令不可用，请检查版本。"
        case "network": return "远端 HTTPS 验证未通过，请检查 Clash 和转发端口。"
        case "stale": return "上次验证已失效，请核对当前连接后重新验证。"
        case "checktimeout","checkerror": return "未能完成环境验证，请检查 SSH 登录与网络后重试。"
        case "": return phase == .connected ? "当前为旧版隧道。下次手动连接后可安装。" : "请先连接目标主机。"
        case "ready": return "就绪。已有版本会保留。"
        case "pending","checking": return "正在检查 Codex CLI…"
        case "preparing": return "正在核对已配置的代理和当前端口…"
        case "unconfigured": return "未找到匹配当前端口的代理配置，请先完成第 2 步。"
        case "enabling": return "正在启用并验证安装代理…"
        case "downloading": return "代理已验证，正在下载安装脚本…"
        case "installing": return "正在通过代理下载并安装 Codex CLI…"
        case "verifying": return "正在验证安装版本…"
        case "closed": return "安装代理已关闭，正在核对登录路径…"
        case "broken","verifycli": return "Codex 版本检查失败，请检查已有安装。"
        case "hidden": return "发现已有安装或残留文件，请检查登录 PATH，未覆盖。"
        case "login": return "请检查远端 Bash 登录配置。"
        case "conflict","unsafe","syntax","verify": return "远端配置存在冲突或权限异常，请先检查代理配置。"
        case "busy","occupied": return "其他任务或代理端口正在使用，请稍后重试。"
        case "python","tools": return "服务器需提供 Python 3、curl、tar 和 timeout。"
        case "proxy","mismatch","offline": return "代理未通过检查，已停止下载。请核对隧道与端口。"
        case "download": return "官方安装脚本下载失败，请检查代理后重试。"
        case "installer": return "官方安装器未成功完成，请检查网络和磁盘空间。"
        case "cleanup": return "临时代理未正常关闭，独立安装进程已退出。"
        case "timeout","interrupted": return "安装结果未确认，请重新检查版本。"
        default: return "操作未完成，请查看该主机的终端日志。"
        }
    }
    var environmentChannel = false
    var reviewSources:String? {
        guard syncCode.range(of:#"^review:[abelsh]{1,6}[1-4]{0,4}:[0-9a-f]{32}$"#,options:.regularExpression) != nil else { return nil }
        let flags = syncCode.split(separator:":")[1]
        return [("b","~/.bashrc"),("l","Bash 登录文件"),("a","~/.bash_aliases"),
                ("h","~/.config/proxy_fyl.sh"),("s","/etc/environment"),("e","SSH 会话环境")].compactMap { flag,label in
                    flags.contains(flag) ? label : nil
                }.joined(separator:"、")
    }
    func overridden(_ commands:ProxyCommands) -> [String] {
        guard reviewSources != nil else { return [] }
        let flags = syncCode.split(separator:":")[1]
        return [commands.on,commands.off,commands.test,commands.status].enumerated().compactMap { index,name in
            flags.contains(String(index+1)) ? name : nil
        }
    }
    var syncCode = ""
    var sessionID = ""
    var syncEndpoint = ""
    var syncing: Bool { syncCode == "pending" }
    var synced: Bool { ["installed","updated","same","legacy"].contains(syncCode) }
    var syncIcon: String {
        if synced { return "checkmark.icloud" }
        if syncing || syncCode == "ready" { return "arrow.triangle.2.circlepath" }
        return syncCode == "restored" ? "arrow.uturn.backward" : "exclamationmark.icloud"
    }
    var syncColor: Color {
        if synced { return .green }
        return syncing || syncCode == "ready" || syncCode == "restored" ? .secondary : .orange
    }
    var syncDescription: String {
        if let sources = reviewSources { return "在 \(sources) 检测到代理设置。请打开第 2 步确认，未写入配置。" }
        switch syncCode {
        case "changed": return "检测后环境发生变化，请重新检查。"
        case "reserved": return "已有同名内部变量或函数，已停止写入。"
        case "readonly": return "代理变量为只读，未写入。请先核对 Bash 启动文件。"
        case "helperconflict": return "已有其他 ~/.config/proxy_fyl.sh，已保留原文件。请先核对脚本。"
        case "loginconflict": return "登录文件中已有其他 Codex 代理设置，未覆盖。"
        case "unsafe": return "配置文件权限或链接异常，未写入。请核对所有者和权限。"
        case "installed","updated","same": return "已同步"
        case "legacy": return "已同步 · 下次连接启用管理"
        case "ready": return "等待同步"
        case "pending": return "同步处理中…"
        case "restored": return "已恢复备份"
        case "occupied": return "旧端口仍在监听，未覆盖"
        case "conflict": return "配置有变化，未覆盖"
        case "busy": return "其他设备正在同步"
        case "login": return "登录脚本需手动检查"
        case "offline": return "未确认端口正在监听"
        case "unnamed": return "请先在第 2 步确认命令名称"
        case "nameconflict": return "旧版隧道不支持覆盖同名命令，请在方便时断开并重新连接。"
        case "readonlycmd": return "同名函数被设为只读，请换一个后缀或先解除只读限制。"
        case "missing": return "缺少组件或备份"
        case "python": return "服务器缺少 Python 3"
        case "timeout": return "未收到同步结果"
        case "": return phase == .connected ? "下次连接启用管理" : "未连接"
        default: return "同步未完成，请检查配置"
        }
    }
    var icon: String {
        if clashDown { return "exclamationmark.octagon.fill" }
        if phase == .connected {
            if let healthy { return healthy ? "checkmark.circle.fill" : "exclamationmark.triangle.fill" }
            return "network"
        }
        return "arrow.triangle.2.circlepath"
    }

    var canProbe: Bool { phase == .connected && probeSupported && !clashDown && healthy != nil }
    var active: Bool { phase == .queued || phase == .connecting || phase.canRequestStop || phase == .disconnecting }

    var title: String {
        if clashDown { return "代理失效" }
        return switch phase {
        case .idle: "未连接"
        case .queued, .connecting: "正在连接"
        case .connected: probeSupported ? (healthy.map { $0 ? "代理正常" : "服务异常" } ?? "检测中") : "已连接"
        case .reconnecting: "正在重连"
        case .disconnecting: "正在断开"
        case .failed: "代理失效"
        case .stopped: "未连接"
        }
    }

    var color: Color {
        if clashDown { return .red }
        return switch phase {
        case .queued, .connecting, .reconnecting, .disconnecting: .orange
        case .connected: healthy.map { $0 ? Color.green : Color.yellow } ?? .blue
        case .failed: .red
        case .idle, .stopped: .secondary
        }
    }
}

private enum PortConflictWait {
    static let choices = [45, 60, 120]
    static let defaultSeconds = 60

    static func resolve(_ seconds: Int) -> Int {
        choices.contains(seconds) ? seconds : defaultSeconds
    }
}

private enum ProxyPort {
    static func label(_ value:Int?) -> String { value.map(String.init) ?? "—" }
    static func parse(_ input: String) -> Int? {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...5).contains(text.utf8.count), text.utf8.allSatisfy({ (48...57).contains($0) }),
              let port = Int(text), (1...65535).contains(port) else { return nil }
        return port
    }
}

private struct StateRecord {
    let remotePort: Int?
    let localPort: Int?
    let phase: TunnelPhase
    let pid: Int32
    let timestamp: Int64
    let reason: String
    let stopMarker: URL
    let logFile: URL
    var stopRequested: Bool { FileManager.default.fileExists(atPath: stopMarker.path) }
    var pendingExit: Bool {
        if phase == .queued { return Int64(Date().timeIntervalSince1970) - timestamp <= 30 }
        return phase.canRequestStop && wrapperAlive
    }
    var canDisconnect: Bool {
        phase.canRequestStop && (phase != .connecting || reason == "guard-v4") && !stopRequested && wrapperAlive
    }
    var hasRemoteGuard: Bool { reason == "remote-guard" || reason == "guard-v4" || phase == .reconnecting }

    var checkMarker: URL { stopMarker.deletingPathExtension().appendingPathExtension("check") }

    private var proxyHealth: TunnelDisplay {
        let file = stopMarker.deletingPathExtension().appendingPathExtension("health")
        let base = stopMarker.deletingPathExtension()
        let adaptive = FileManager.default.fileExists(atPath: base.appendingPathExtension("adaptive").path)
        if adaptive && FileManager.default.fileExists(atPath: base.appendingPathExtension("clash-down").path) {
            return TunnelDisplay(phase: .connected, detail: "SSH 已连接 · 等待 Clash 恢复", probeSupported: true,
                                 adaptive: true, clashDown: true)
        }
        let pending = TunnelDisplay(phase: .connected, detail: "正在检测 OpenAI 和 Hugging Face", probeSupported: true, adaptive: adaptive)
        guard !FileManager.default.fileExists(atPath: checkMarker.path),
              let date = try? file.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate,
              (0.0...(adaptive ? 330.0 : 150.0)).contains(Date().timeIntervalSince(date)),
              let text = try? String(contentsOf: file, encoding: .utf8) else { return pending }
        let fields = text.split(whereSeparator: \.isWhitespace)
        guard fields.count == 4 else { return pending }
        func endpoint(_ index: Int, _ site: String) -> ProbeReading {
            guard let code = Int(fields[index]), (100...599).contains(code),
                  let seconds = Double(fields[index + 1]), (0...100).contains(seconds) else {
                return ProbeReading(site: site, result: fields[index] == "NA" ? "缺少 curl" : "请求失败")
            }
            return ProbeReading(site: site, result: String(code),
                                latency: "\(Int((seconds * 1000).rounded())) ms",
                                reachable: (200...299).contains(code) || (index == 0 && code == 401))
        }
        let readings = [endpoint(0, "OpenAI"), endpoint(2, "Hugging Face")]
        return TunnelDisplay(phase: .connected, detail: readings.map(\.summary).joined(separator: "\n"),
                             probeSupported: true, healthy: readings.allSatisfy(\.reachable),
                             adaptive: adaptive, readings: readings)
    }

    private var waitingForRemoteCleanup: Bool {
        // The marker belongs to this wrapper. Keep the previous timeout for older guards.
        let lease = stopMarker.deletingPathExtension().appendingPathExtension("lease")
        guard let time = try? stopMarker.resourceValues(forKeys: [.contentModificationDateKey])
            .contentModificationDate else { return false }
        let grace: TimeInterval = FileManager.default.fileExists(atPath:lease.path) ? 35 : 75
        return Date().timeIntervalSince(time) < grace
    }

    private var waitingForRemotePort: TunnelDisplay {
        TunnelDisplay(phase: .disconnecting, detail: "正在等待服务器释放端口")
    }

    init?(file: URL) {
        guard let text = try? String(contentsOf: file, encoding: .utf8) else { return nil }
        let fields = text.trimmingCharacters(in: .newlines).components(separatedBy: "\t")
        guard (4...6).contains(fields.count),
              let phase = TunnelPhase(rawValue: fields[0]),
              let pid = Int32(fields[1]), let timestamp = Int64(fields[2]) else { return nil }
        // Older wrappers did not record both ports. Only use a verified snapshot
        // of that same session. A changed preference cannot describe a live tunnel.
        let snapshot = fields.count < 6
            ? (try? String(contentsOf:file.appendingPathExtension("mapping"),encoding:.utf8))?
                .split(whereSeparator:\.isWhitespace).map(String.init) ?? [] : []
        let port = fields.count >= 5 ? ProxyPort.parse(fields[4]) : snapshot.first.flatMap(ProxyPort.parse)
        let local = fields.count == 6 ? ProxyPort.parse(fields[5]) : snapshot.dropFirst().first.flatMap(ProxyPort.parse)
        guard (fields.count < 5 || port != nil), (fields.count < 6 || local != nil) else { return nil }
        self.localPort = local
        self.phase = phase
        self.pid = pid
        self.timestamp = timestamp
        self.remotePort = port
        self.reason = fields[3]
        self.stopMarker = file.appendingPathExtension("stop")
        self.logFile = file.appendingPathExtension("log")
    }

    var wrapperAlive: Bool {
        guard let info = processInfo(pid), info.pbi_uid == geteuid() else { return false }
        // Limit PID reuse: the running wrapper must predate its initial status by only a few seconds.
        let age = timestamp - Int64(info.pbi_start_tvsec)
        return (0...20).contains(age)
    }

    var display: TunnelDisplay {
        switch phase {
        case .queued:
            if Int64(Date().timeIntervalSince1970) - timestamp > 30 {
                return TunnelDisplay(phase: .failed, detail: "未收到 SSH 启动状态")
            }
            return TunnelDisplay(phase: .queued, detail: "正在启动后台 SSH")
        case .connecting, .connected:
            if hasRemoteGuard && stopRequested {
                return wrapperAlive || waitingForRemoteCleanup ? waitingForRemotePort : TunnelDisplay(phase: .stopped)
            }
            if !wrapperAlive { return TunnelDisplay(phase: .stopped) }
            if stopRequested {
                return TunnelDisplay(phase: sshChildren(of: pid).isEmpty ? .stopped : .disconnecting)
            }
            if phase == .connecting { return TunnelDisplay(phase: phase, detail: "等待 SSH 认证与转发确认") }
            if reason == "guard-v4" { return proxyHealth }
            return TunnelDisplay(phase: .connected, detail: "旧版隧道 · 用新版重连后可检测出口")
        case .reconnecting:
            if stopRequested {
                return wrapperAlive || waitingForRemoteCleanup ? waitingForRemotePort : TunnelDisplay(phase: .stopped)
            }
            guard wrapperAlive else { return TunnelDisplay(phase: .stopped) }
            let detail: String
            switch reason {
            case "clash", "v4-clash": detail = "等待 Mac 的 Clash 启动或恢复"
            case "v4-attempt": detail = "正在恢复 SSH 隧道"
            case "v4-offline": detail = "网络不可用，等待恢复"
            case "lease-port": detail = "远端端口被占用，正在等待释放"
            case "lease-port-long": detail = "远端端口仍被占用，等待释放\n可能有其他设备正在使用"
            case "port", "v4-port": detail = "等待服务器释放转发端口"
            default: detail = "SSH 暂不可用，正在自动重试"
            }
            return TunnelDisplay(phase: .reconnecting, detail: detail, clashDown: reason == "clash" || reason == "v4-clash")
        case .failed:
            if stopRequested { return TunnelDisplay(phase: .stopped) }
            let detail: String
            switch reason {
            case "clash": detail = "Mac 的 Clash 端口不可用"
            case "config": detail = "无法读取该主机的 SSH 配置"
            case "launch", "ghostty": detail = "无法启动隧道"
            case "retry-auth": detail = "SSH 认证失败，请检查密钥或密码"
            case "retry-hostkey": detail = "请核对主机指纹后手动连接"
            case "retry-port": detail = "远端转发持续失败，请检查端口和权限"
            case "lease-busy": detail = "远端端口仍被占用，已停止等待"
            case "retry-forward": detail = "SSH 未能建立远程转发，请检查转发权限"
            case "retry-python": detail = "远端监听需要 Python 3.6 或更高版本"
            case "retry-bind": detail = "没有权限监听该远端端口"
            case "retry-lease": detail = "远端代理监听异常，请查看终端日志"
            default: detail = reason.hasPrefix("ssh-") ? "SSH 退出，状态码 \(reason.dropFirst(4))。详情见终端。" : "详情见终端"
            }
            return TunnelDisplay(phase: .failed, detail: detail)
        case .stopped:
            if reason == "cleanup-pending" && waitingForRemoteCleanup { return waitingForRemotePort }
            return TunnelDisplay(phase: phase)
        case .idle, .disconnecting:
            return TunnelDisplay(phase: phase)
        }
    }
}

private struct TunnelStore {
    let root: URL
    var askpassLock: URL { root.appendingPathComponent("askpass.lock") }

    init(root: URL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/FylServerProxy/Tunnels", isDirectory: true)) {
        self.root = root
    }

    private func directory(for host: String) -> URL {
        let key = SHA256.hash(data: Data(host.lowercased().utf8))
            .map { String(format: "%02x", $0) }.joined()
        return root.appendingPathComponent(key, isDirectory: true)
    }

    private func statusFiles(in directory: URL) -> [URL] {
        let files = (try? FileManager.default.contentsOfDirectory(
            at: directory, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]
        )) ?? []
        return files.filter { $0.pathExtension == "status" }
    }

    private func latestRecord(for host: String) -> StateRecord? {
        guard let latest = statusFiles(in: directory(for: host))
            .max(by: { $0.lastPathComponent < $1.lastPathComponent }) else { return nil }
        return StateRecord(file: latest)
    }

    // One status file per user-initiated connection. Older builds left
    // health/guard markers only after the server acknowledged the forward.
    func lastUse(for host: String) -> Date? {
        for file in statusFiles(in: directory(for:host)).sorted(by: { $0.lastPathComponent > $1.lastPathComponent }) {
            let used = file.appendingPathExtension("used")
            if let date = try? used.resourceValues(forKeys:[.creationDateKey]).creationDate { return date }
            guard let record = StateRecord(file:file), record.timestamp > 0 else { continue }
            if record.phase == .connected || ["adaptive","health","remote-closing"].contains(where: {
                FileManager.default.fileExists(atPath:file.appendingPathExtension($0).path)
            }) {
                return Date(timeIntervalSince1970:TimeInterval(record.timestamp))
            }
        }
        return nil
    }

    private var allRecords: [StateRecord] {
        let keys: Set<URLResourceKey> = [.isDirectoryKey, .isSymbolicLinkKey]
        let items = (try? FileManager.default.contentsOfDirectory(
            at: root, includingPropertiesForKeys: Array(keys), options: [.skipsHiddenFiles]
        )) ?? []
        return items.flatMap { directory -> [URL] in
            guard let values = try? directory.resourceValues(forKeys: keys),
                  values.isDirectory == true, values.isSymbolicLink != true else { return [] }
            return statusFiles(in: directory)
        }.compactMap(StateRecord.init(file:))
    }

    private var disconnectableRecords: [StateRecord] { allRecords.filter(\.canDisconnect) }
    var exitRecords: [StateRecord] { allRecords.filter(\.pendingExit) }

    // Snapshot all sessions, including hidden hosts, queued starts and pending stops.
    func stopForExit() throws -> [URL] {
        let records = exitRecords
        var failure: Error?
        for record in records where !record.stopRequested {
            do {
                if record.canDisconnect { try disconnect(record) }
                else { try Data().write(to: record.stopMarker, options: .atomic) }
            } catch { failure = error }
        }
        if let failure { throw failure }
        return records.map { $0.stopMarker.deletingPathExtension() }
    }

    var hasDisconnectableTunnels: Bool { !disconnectableRecords.isEmpty }

    func display(for host: String) -> TunnelDisplay {
        guard let record = latestRecord(for: host) else { return TunnelDisplay(phase: .idle) }
        var state = record.display
        if state.active {
            state.sessionID = record.stopMarker.lastPathComponent
            state.sessionPort = record.remotePort
            state.sessionLocalPort = record.localPort
        }
        if state.phase == .connected {
            let base = record.stopMarker.deletingPathExtension()
            func field(_ suffix: String) -> String {
                (try? String(contentsOf:base.appendingPathExtension(suffix),encoding:.utf8))?
                    .trimmingCharacters(in:.whitespacesAndNewlines) ?? ""
            }
            state.syncEndpoint = field("endpoint")
            state.syncCode = field("cfg")
            state.gpuChannel = field("gpu-channel")
            if !state.gpuChannel.isEmpty {
                state.gpuVersions = GPUVersions(field("gpu-versions"), channel: state.gpuChannel)
            }
            state.clearStamp = field("clear")
            state.suffixMarker = field("suffix")
            state.codexCode = field("codex")
            state.environmentChannel = FileManager.default.fileExists(atPath:base.appendingPathExtension("env-check").path)
            state.desktopChannel = FileManager.default.fileExists(atPath:base.appendingPathExtension("package-check").path)
            if !state.desktopChannel && (state.codexOK || state.needsLogin || state.authUnknown) {
                state.codexCode = "stale"
            }
            if state.codexOK || state.needsLogin || state.authUnknown, let stamp = try? base.appendingPathExtension("codex")
                .resourceValues(forKeys:[.contentModificationDateKey]).contentModificationDate,
               Date().timeIntervalSince(stamp) > 300 { state.codexCode = "stale" }
            state.checksProxyBeforeInstall = FileManager.default.fileExists(atPath:base.appendingPathExtension("install-check").path)
            if state.codexBusy, let stamp = try? base.appendingPathExtension("codex")
                .resourceValues(forKeys:[.contentModificationDateKey]).contentModificationDate,
                Date().timeIntervalSince(stamp) > 660 { state.codexCode = "timeout" }
            if state.syncing, let stamp = try? base.appendingPathExtension("cfg")
                .resourceValues(forKeys:[.contentModificationDateKey]).contentModificationDate,
                Date().timeIntervalSince(stamp) > 30 { state.syncCode = "timeout" }
        }
        return state
    }

    func requestConfig(_ host: String, endpoint:String, port:Int, session:String, restore:Bool, codex:Bool = false, verify:Bool = false, repair:Bool = false, commands:ProxyCommands? = nil, approval:String? = nil, clearStamp:String? = nil) throws {
        guard let record = latestRecord(for:host), record.phase == .connected, record.canDisconnect,
              record.remotePort == port, record.stopMarker.lastPathComponent == session else { throw CocoaError(.fileReadUnknown) }
        let base = record.stopMarker.deletingPathExtension()
        let status = base.appendingPathExtension(codex || verify ? "codex" : "cfg")
        let bound = try String(contentsOf:base.appendingPathExtension("endpoint"),encoding:.utf8)
        let state = display(for:host)
        guard state.sessionID == session, state.syncCode != "legacy", !endpoint.isEmpty, bound == endpoint+"\n", !state.syncCode.isEmpty, !state.syncing,
              !state.codexBusy, !verify || (state.desktopChannel && !restore && !codex), !codex || (!restore && state.canUseInstaller),
              restore || (state.healthy == true && !state.clashDown) else { throw CocoaError(.fileReadUnknown) }
        guard restore || codex || verify || (!state.suffixMarker.isEmpty && (commands != nil || state.commands != nil)) else {
            throw CocoaError(.fileReadUnknown)
        }
        guard restore || codex || verify || state.environmentChannel else { throw CocoaError(.fileReadUnknown) }
        guard !repair || (codex && !verify && !restore && state.mayRepair && approval == nil) else {
            throw CocoaError(.fileReadUnknown)
        }
        var operation = verify ? "verify" : (codex ? (repair ? "repair" : "codex") : (restore ? "restore" : (commands.map { "sync:" + $0.token } ?? "sync")))
        if let clearStamp {
            guard restore, approval == nil, commands == nil, state.commands != nil,
                  clearStamp == state.clearStamp, clearStamp.utf8.count == 32,
                  clearStamp.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
            else { throw CocoaError(.fileReadUnknown) }
            operation = "clear:" + clearStamp
        }
        if let approval {
            guard approval == state.syncCode, state.reviewSources != nil, commands != nil, !restore, !codex, !verify,
                  let token = approval.split(separator:":").last else { throw CocoaError(.fileReadUnknown) }
            operation += ":" + token
        }
        try "pending\n".write(to:status,atomically:true,encoding:.utf8)
        do {
            try (operation+"\n").write(to:base.appendingPathExtension("sync-request"),
                                                         atomically:true,encoding:.utf8)
        } catch {
            try? "error\n".write(to:status,atomically:true,encoding:.utf8)
            throw error
        }
    }

    private func gpuFile(_ host:String,_ state:TunnelDisplay) -> URL? {
        guard let record=latestRecord(for:host), record.phase == .connected,
              record.stopMarker.lastPathComponent == state.sessionID, !record.stopRequested,
              !state.gpuChannel.isEmpty else { return nil }
        let base=record.stopMarker.deletingPathExtension()
        guard (try? String(contentsOf:base.appendingPathExtension("gpu-channel"),encoding:.utf8)) == state.gpuChannel+"\n"
        else { return nil }
        return base
    }
    func matchesGPUHost(_ host:String,_ state:TunnelDisplay,endpoint:String) -> Bool {
        guard !endpoint.isEmpty, let base=gpuFile(host,state) else { return false }
        return (try? String(contentsOf:base.appendingPathExtension("endpoint"),encoding:.utf8)) == endpoint+"\n"
    }
    func requestJobs(_ host:String,_ state:TunnelDisplay,token:String,options:String?=nil) throws {
        guard let base=gpuFile(host,state) else { throw CocoaError(.fileReadUnknown) }
        try (token+"\n").write(to:base.appendingPathExtension("jobs-want"),atomically:true,encoding:.utf8)
        let request=token+(options.map { ":"+$0 } ?? "")
        try (request+"\n").write(to:base.appendingPathExtension("jobs-request"),atomically:true,encoding:.utf8)
    }
    func cancelJobs(_ host:String,_ state:TunnelDisplay) {
        guard let base=gpuFile(host,state) else { return }
        for suffix in ["jobs-want","jobs-request","jobs"] {
            try? FileManager.default.removeItem(at:base.appendingPathExtension(suffix))
        }
    }
    func consumeJobs(_ host:String,_ state:TunnelDisplay) -> String? {
        guard let base=gpuFile(host,state) else { return nil }
        let url=base.appendingPathExtension("jobs")
        guard let file=try? FileHandle(forReadingFrom:url) else { return nil }
        defer { try? file.close() }
        try? FileManager.default.removeItem(at:url)
        guard let raw=try? file.read(upToCount:38501),raw.count<=38500 else { return nil }
        return String(data:raw,encoding:.utf8)?.trimmingCharacters(in:.newlines)
    }


    func requestGPU(_ host:String,_ state:TunnelDisplay,token:String) throws {
        guard let base=gpuFile(host,state) else { throw CocoaError(.fileReadUnknown) }
        try (token+"\n").write(to:base.appendingPathExtension("gpu-request"),atomically:true,encoding:.utf8)
    }
    func gpuResponse(_ host:String,_ state:TunnelDisplay) -> String? {
        guard let base=gpuFile(host,state),
              let file=try? FileHandle(forReadingFrom:base.appendingPathExtension("gpu")) else { return nil }
        defer { try? file.close() }
        guard let raw=try? file.read(upToCount:4097),raw.count<=4096 else { return nil }
        return String(data:raw,encoding:.utf8)?.trimmingCharacters(in:.newlines)
    }


    func check(_ host: String) throws {
        guard let record = latestRecord(for: host), record.phase == .connected,
              record.reason == "guard-v4", record.canDisconnect else { return }
        try Data().write(to: record.checkMarker, options: .atomic)
    }

    func output(for host: String) -> String {
        guard let file = latestRecord(for: host)?.logFile,
              let handle = try? FileHandle(forReadingFrom: file) else { return "" }
        defer { try? handle.close() }
        do {
            let end = try handle.seekToEnd()
            let limit: UInt64 = 16_384
            try handle.seek(toOffset: end > limit ? end - limit : 0)
            let data = try handle.read(upToCount: Int(limit)) ?? Data()
            let text = String(decoding: data, as: UTF8.self).replacingOccurrences(of: "\r\n", with: "\n")
            let clean = text.replacingOccurrences(
                of: #"(?sm)^if \(\( parent <= 1 \)\) \|\| ! kill -0 "\$parent" 2>/dev/null; then\n.*?FYL_PROXY_GUARD_READY.*?FYL_PROXY_GUARD_CLOSING.*?^fi'(?:\n|$)"#,
                with: "", options: .regularExpression
            )
            return clean.unicodeScalars.filter { $0.value >= 32 || $0.value == 9 || $0.value == 10 }
                .map(String.init).joined()
        } catch {
            return ""
        }
    }

    // The two port changes share the same stop boundary. Keep the distinct
    // mapping, guard and retry requirements with the caller.
    private func stopForPortChange(_ host:String, session:String, endpoint:String,
                                   accepts:(TunnelDisplay,StateRecord) -> Bool) throws {
        let state = display(for:host)
        guard state.sessionID == session, !state.syncing, !state.codexBusy,
              state.syncEndpoint.isEmpty || state.syncEndpoint == endpoint,
              let record = latestRecord(for:host), record.stopMarker.lastPathComponent == session,
              record.remotePort == state.sessionPort, record.localPort == state.sessionLocalPort,
              record.phase == state.phase, record.canDisconnect, accepts(state,record),
              !FileManager.default.fileExists(atPath:record.stopMarker.deletingPathExtension()
                .appendingPathExtension("sync-request").path)
        else { throw DisconnectError.unverified }
        try disconnect(record)
        guard record.stopRequested else { throw DisconnectError.unverified }
    }

    func stopForPortChange(_ host:String, session:String, endpoint:String, port:Int) throws {
        try stopForPortChange(host,session:session,endpoint:endpoint) { state,_ in
            state.phase == .connected && state.sessionPort != port
        }
    }

    func stoppedForPortChange(_ host:String, session:String) -> Bool {
        guard let record = latestRecord(for:host) else { return false }
        return record.stopMarker.lastPathComponent == session && record.stopRequested && record.display.phase == .stopped
    }

    func disconnect(_ host: String) throws -> String? {
        guard let record = latestRecord(for:host), !record.stopRequested else { return nil }
        try disconnect(record)
        return record.stopRequested ? record.stopMarker.lastPathComponent : nil
    }

    func disconnectAll() -> Int {
        var failed = 0
        for record in allRecords where record.canDisconnect || (record.phase == .queued && record.pendingExit) {
            do {
                try disconnect(record)
            } catch {
                failed += 1
            }
        }
        return failed
    }

    private func disconnect(_ record: StateRecord) throws {
        if record.phase == .queued && record.pendingExit && !record.stopRequested {
            try Data().write(to:record.stopMarker, options:.atomic)
            return
        }
        guard record.canDisconnect else { return }
        if record.hasRemoteGuard {
            try Data().write(to: record.stopMarker, options: .atomic)
            return
        }
        let children = sshChildren(of: record.pid)
        // Target only the system SSH process belonging to this tracked Bash wrapper.
        // Never signal a process group or an unrelated SSH connection.
        guard children.count == 1, let ssh = children.first, processPath(record.pid) == "/bin/bash" else {
            throw DisconnectError.unverified
        }
        let pid = pid_t(ssh.pbi_pid)
        try Data().write(to: record.stopMarker, options: .atomic)
        do {
            if let current = processInfo(pid) {
                guard record.wrapperAlive, current.pbi_ppid == UInt32(record.pid),
                      current.pbi_uid == geteuid(), current.pbi_start_tvsec == ssh.pbi_start_tvsec,
                      current.pbi_start_tvusec == ssh.pbi_start_tvusec,
                      processPath(pid) == "/usr/bin/ssh" else { throw DisconnectError.unverified }
                if Darwin.kill(pid, SIGTERM) != 0, errno != ESRCH { throw DisconnectError.signalFailed }
            }
        } catch {
            try? FileManager.default.removeItem(at: record.stopMarker)
            throw error
        }
    }

    func prepare(_ host: String, remotePort: Int, localPort:Int) throws -> URL {
        let dir = directory(for: host)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let attempt = "\(Int64(Date().timeIntervalSince1970 * 1_000))-\(UUID().uuidString).status"
        let url = dir.appendingPathComponent(attempt)
        try write(.queued, reason: "", to: url, remotePort: remotePort, localPort:localPort)
        return url
    }

    func failIfQueued(_ url: URL) {
        if let record = StateRecord(file: url), record.phase == .queued,
           let remote = record.remotePort, let local = record.localPort {
            try? write(.failed, reason: "launch", to: url, remotePort: remote, localPort:local)
        }
    }

    private func write(_ phase: TunnelPhase, reason: String, to url: URL, remotePort: Int, localPort:Int) throws {
        let time = Int64(Date().timeIntervalSince1970)
        try "\(phase.rawValue)\t0\t\(time)\t\(reason)\t\(remotePort)\t\(localPort)\n".write(to: url, atomically: true, encoding: .utf8)
    }
}

// The panel is the sole writer. EOF also covers SIGKILL and crashes. Register each
// unique session before launching its wrapper, never a host name or a port number.
private final class PanelLifetime {
    let child = Process()
    private let pipe = Pipe()

    init(store: TunnelStore, executable: URL) throws {
        child.executableURL = executable
        child.arguments = ["--lifetime", store.root.path, String(getpid())]
        child.standardInput = pipe
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        let fd = pipe.fileHandleForWriting.fileDescriptor
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETNOSIGPIPE, 1) == 0 else {
            throw CocoaError(.fileWriteUnknown)
        }
        try child.run()
        for record in store.exitRecords { try track(record.stopMarker.deletingPathExtension()) }
        // A replacement acknowledges takeover only after registering the inherited sessions.
        let files = (try? FileManager.default.contentsOfDirectory(atPath:store.root.path)) ?? []
        for file in files where file.hasPrefix(".update-") {
            guard let pid = Int32(file.dropFirst(8)), pid > 1, kill(pid,0) != 0, errno == ESRCH else { continue }
            try? FileManager.default.removeItem(at:store.root.appendingPathComponent(file))
        }
    }

    func track(_ status: URL) throws {
        guard child.isRunning else { throw CocoaError(.fileWriteUnknown) }
        try pipe.fileHandleForWriting.write(contentsOf: Data((status.path + "\n").utf8))
    }
}

private enum DisconnectError: LocalizedError {
    case unverified, signalFailed

    var errorDescription: String? {
        switch self {
        case .unverified: "找不到可安全断开的 SSH 进程。"
        case .signalFailed: "SSH 进程未接受断开请求。"
        }
    }
}

private final class BannerDelegate: NSObject, UNUserNotificationCenterDelegate {
    func userNotificationCenter(_ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler(notification.request.content.sound == nil ? [.banner, .list] : [.banner, .list, .sound])
    }
}

// Announce SSH transitions only. Polling, health changes and repeated retries are silent.
private struct ConnectionEvents {
    var seen: [String: TunnelPhase] = [:]
    var pendingStop = Set<String>()
    var interrupted = Set<String>()

    mutating func change(host: String, to phase: TunnelPhase) -> String? {
        defer { seen[host] = phase }
        guard let old = seen[host], old != phase else { return nil }
        if phase == .connected {
            pendingStop.remove(host)
            return interrupted.remove(host) != nil ? "SSH 已恢复连接" : "SSH 连接成功"
        }
        if old == .connected && phase == .reconnecting {
            interrupted.insert(host)
            return "SSH 已断开，正在自动重连"
        }
        if old == .connected && phase == .disconnecting { pendingStop.insert(host) }
        if phase == .stopped || phase == .failed || phase == .idle {
            interrupted.remove(host)
            if pendingStop.remove(host) != nil || old == .connected { return "SSH 已断开" }
        }
        return nil
    }
}

private extension TunnelDisplay {
    var priority: Int {
        if clashDown || phase == .failed { return 5 }
        if phase == .connected { return healthy.map { $0 ? 1 : 4 } ?? 2 }
        return active ? 3 : 0
    }
}

// Keep presentation preferences separate from SSH aliases and tunnel identifiers.
private struct HostDisplay: Codable, Equatable {
    var names: [String:String] = [:]
    var hidden: Set<String> = []
    var ports: [String:Int]? // Optional for existing hostDisplay.v1 preferences.
    private static let key = "hostDisplay.v1"

    static func load(_ defaults: UserDefaults) -> Self {
        guard let data = defaults.data(forKey:key) else { return Self() }
        return (try? JSONDecoder().decode(Self.self, from:data)) ?? Self()
    }
    func save(_ defaults: UserDefaults) {
        if let data = try? JSONEncoder().encode(self) { defaults.set(data, forKey:Self.key) }
    }
    func name(_ host: String) -> String { names[host.lowercased()] ?? host }
    func shows(_ host: String) -> Bool { !hidden.contains(host.lowercased()) }
    mutating func show(_ host: String, _ value: Bool) {
        if value { hidden.remove(host.lowercased()) } else { hidden.insert(host.lowercased()) }
    }
    mutating func normalize() {
        names = names.compactMapValues {
            let text = $0.components(separatedBy:.controlCharacters).joined(separator:" ")
                .trimmingCharacters(in:.whitespacesAndNewlines)
            return text.isEmpty ? nil : text
        }
    }
}

private struct HostEditRequest: Identifiable {
    let id = UUID()
    var host: String? = nil
    var editPort = false
}

// Use the installed app's CLI. Finder-launched apps do not inherit shell PATH.
@MainActor
private enum VSCodeRemote {
    static let title = "用 VS Code 打开"
    static var application:URL? {
        NSWorkspace.shared.urlForApplication(withBundleIdentifier:"com.microsoft.VSCode")
    }
    static var executable:URL? {
        application?.appendingPathComponent("Contents/Resources/app/bin/code")
    }
    static let icon:NSImage? = {
        guard let url = application else { return nil }
        let image = NSWorkspace.shared.icon(forFile:url.path)
        image.size = NSSize(width:24,height:24)
        return image
    }()
    static func validPath(_ path:String) -> Bool {
        path.hasPrefix("/") && path.utf8.count <= 4096 && !path.unicodeScalars.contains(where:CharacterSet.controlCharacters.contains)
    }
    static func arguments(for host:String,folder:String?=nil) -> [String]? {
        // Accept the same literal aliases as --inspect, never a shell command.
        guard host.range(of:#"\A[A-Za-z0-9_.:][A-Za-z0-9_.:%-]*\z"#,options:.regularExpression) != nil else { return nil }
        guard let folder else { return ["--new-window","--remote","ssh-remote+" + host] }
        guard validPath(folder) else { return nil }
        // Remote - SSH encodes case-sensitive names as a hex JSON authority.
        // Do not let URL normalization lowercase an SSH alias.
        var authority=host
        if host.lowercased() != host || host.contains(":") || host.contains("%") {
            guard let data=try? JSONEncoder().encode(["hostName":host]) else { return nil }
            authority=data.map { String(format:"%02x",$0) }.joined()
        }
        var uri=URLComponents()
        uri.scheme="vscode-remote"
        uri.host="ssh-remote+" + authority
        uri.path=folder
        guard let value=uri.string else { return nil }
        return ["--new-window","--folder-uri",value]
    }
}

private struct RemoteListing: Decodable {
    let path:String
    let folders:[String]
    let truncated:Bool
    let error:String
}

// Keep one read-only SSH channel for the lifetime of this picker. All paths
// travel as JSON on stdin, never as fragments of the remote shell command.
@MainActor
private final class RemoteFolders: ObservableObject, Identifiable {
    let id = UUID()
    let host:String
    let lock:URL
    @Published var path = "~"
    @Published private(set) var listing:RemoteListing?
    @Published var selected:String?
    @Published var showHidden = false {
        didSet { if !showHidden && selected?.hasPrefix(".") == true { selected = nil } }
    }
    @Published private(set) var busy = false
    @Published private(set) var problem:String?
    @Published private(set) var disconnected = false
    private var ssh:Process?
    private var input:FileHandle?
    private var timeout:Task<Void,Never>?
    private var reader:Task<Void,Never>?
    private var rejectedPath:String?
    private var hasStarted = false

    init(host:String,lock:URL) { self.host = host; self.lock = lock }

    static let command = #"""
    exec python3 -I -u -c '
    import os,sys,json
    for raw in sys.stdin.buffer:
        reply = dict(path="",folders=[],truncated=False,error="")
        try:
            path = json.loads(raw)
            if path == "~" or path.startswith("~/"):
                path = os.path.expanduser("~") + path[1:]
            if not path.startswith("/"):
                raise ValueError()
            path = os.path.normpath(path)
            names = []
            with os.scandir(path) as entries:
                for entry in entries:
                    try:
                        if not entry.is_dir() or any(ord(c)<32 for c in entry.name):
                            continue
                        entry.name.encode("utf-8")
                    except (OSError,UnicodeError):
                        continue
                    if len(names) >= 2000:
                        reply["truncated"] = True
                        break
                    names.append(entry.name)
            reply.update(path=path,folders=sorted(names,key=str.casefold))
        except PermissionError:
            reply["error"] = "permission"
        except (ValueError,OSError):
            reply["error"] = "missing"
        print("FYL_DIR " + json.dumps(reply,ensure_ascii=True))
    '
    """#

    var visible:[String] {
        guard let listing else { return [] }
        return showHidden ? listing.folders : listing.folders.filter { !$0.hasPrefix(".") }
    }
    var target:String? {
        guard !busy, path != rejectedPath else { return nil }
        var dest=path
        if let listing, listing.path==path, let selected {
            dest=(path == "/" ? "" : path) + "/" + selected
        }
        return VSCodeRemote.validPath(dest) ? dest : nil
    }
    var parent:String {
        guard let path=listing?.path else { return "/" }
        return (path as NSString).deletingLastPathComponent
    }
    func start() {
        guard !hasStarted else { return }
        hasStarted=true
        load("~")
    }
    func close() {
        timeout?.cancel()
        reader?.cancel()
        try? input?.close()
        input=nil
        if let ssh, ssh.isRunning { ssh.terminate() }
        ssh=nil
        busy=false
    }
    func enterManually() {
        close()
        path=""
        disconnected=true
        problem="填写绝对路径直接打开，或登录后浏览。"
    }
    private func failed(_ text:String) {
        close()
        disconnected=true
        problem=text
    }
    private func connect(interactive:Bool) -> Bool {
        let process = Process()
        let stdin=Pipe(), stdout=Pipe()
        var options=["-T","-S","none","-o","ClearAllForwardings=yes","-o","RemoteCommand=none",
                     "-o","PermitLocalCommand=no","-o","ForwardAgent=no","-o","ForwardX11=no",
                     "-o","ConnectTimeout=8","-o","NumberOfPasswordPrompts=1"]
        if interactive {
            guard let askpass=Bundle.main.url(forAuxiliaryExecutable:"ServerProxyAskpass") else {
                failed("缺少 SSH 认证组件，可直接填写远程绝对路径。")
                return false
            }
            var env=sshEnvironment(askpass:askpass,host:host,lock:lock)
            env.removeValue(forKey:"FYL_PROXY_TUNNEL_STOP")
            let cancel=lock.deletingLastPathComponent().appendingPathComponent("folder-\(UUID().uuidString).auth-cancel")
            env["FYL_PROXY_AUTH_CANCEL"]=cancel.path
            process.terminationHandler = { _ in try? FileManager.default.removeItem(at:cancel) }
            process.environment=env
            options += ["-o","BatchMode=no"]
        } else {
            options += ["-o","BatchMode=yes"]
        }
        process.executableURL=URL(fileURLWithPath:"/usr/bin/ssh")
        process.arguments=options + ["--",host,Self.command]
        process.standardOutput=stdout
        process.standardInput=stdin
        process.standardError=FileHandle.nullDevice
        do { try process.run() }
        catch { failed("无法启动 SSH，可以手动填写绝对路径。"); return false }
        ssh=process
        input=stdin.fileHandleForWriting
        _ = fcntl(stdin.fileHandleForWriting.fileDescriptor,F_SETNOSIGPIPE,1)
        let output=stdout.fileHandleForReading
        reader=Task { [weak self] in
            do {
                for try await line in output.bytes.lines {
                    guard let self, self.ssh === process, !Task.isCancelled else { return }
                    guard line.hasPrefix("FYL_DIR "), self.busy else { continue }
                    let value=try JSONDecoder().decode(RemoteListing.self,from:Data(line.dropFirst(8).utf8))
                    self.receive(value)
                }
            } catch {}
            guard let self, self.ssh === process, !Task.isCancelled else { return }
            self.failed(interactive ? "未能读取目录，请检查 SSH 登录及远端 Python 3，或填写绝对路径。" :
                "未能免密浏览。可以登录后浏览，或直接填写远程绝对路径。")
        }
        return true
    }
    private func receive(_ value:RemoteListing) {
        timeout?.cancel()
        busy=false
        if !value.error.isEmpty || !VSCodeRemote.validPath(value.path) {
            rejectedPath=path
            problem=value.error=="permission" ? "无权读取此文件夹。" : "找不到这个文件夹，请检查远程路径。"
            return
        }
        listing=value
        path=value.path
        selected=nil
    }
    func load(_ next:String, interactive:Bool=false) {
        guard !busy else { return }
        guard next=="~" || next.hasPrefix("~/") || VSCodeRemote.validPath(next) else {
            problem="请填写以 / 或 ~/ 开头的远程路径。"
            return
        }
        selected=nil
        problem=nil
        rejectedPath=nil
        busy=true
        disconnected=false
        path=next
        listing=nil
        guard ssh != nil || connect(interactive:interactive), let process=ssh, let input else { return }
        do {
            var bytes=try JSONEncoder().encode(next)
            bytes.append(10)
            try input.write(contentsOf:bytes)
        } catch { failed("SSH 已断开，请重新登录或填写绝对路径。"); return }
        timeout=Task { [weak self] in
            do { try await Task.sleep(nanoseconds:interactive ? 90_000_000_000 : 15_000_000_000) }
            catch { return }
            guard let self, self.ssh === process, self.busy else { return }
            self.failed("读取目录超时，可重试或手动填写绝对路径。")
        }
    }
}

// Both the app and the tunnel retry loop read the same atomic snapshot. The
// signed resources are defaults only. No environment or SSH config is rewritten.
private struct ClashSelection: Equatable {
    let port: Int
    let automatic: Bool
    var line: String { "\(port) \(automatic ? "auto" : "manual")\n" }
    init(port: Int, automatic: Bool) { self.port = port; self.automatic = automatic }
    init?(_ line: Substring) {
        let parts = line.split(separator:" ")
        guard parts.count == 2, let value = ProxyPort.parse(String(parts[0])),
              parts[1] == "auto" || parts[1] == "manual" else { return nil }
        self.init(port:value, automatic:parts[1] == "auto")
    }
}

private extension TunnelStore {
    var clashFile: URL { root.appendingPathComponent(".clash-route") }
    func clashProfile() throws -> [ClashSelection] {
        let url = clashFile
        guard FileManager.default.fileExists(atPath:url.path) else { return [] }
        let info = try url.resourceValues(forKeys:[.isRegularFileKey,.isSymbolicLinkKey,.fileSizeKey])
        guard info.isRegularFile == true, info.isSymbolicLink != true, (info.fileSize ?? 200) < 100 else {
            throw CocoaError(.fileReadCorruptFile)
        }
        let rows = try String(contentsOf:url,encoding:.utf8).split(separator:"\n")
        let profile = rows.compactMap(ClashSelection.init)
        guard (1...2).contains(profile.count), rows.count == profile.count else { throw CocoaError(.fileReadCorruptFile) }
        return profile
    }
    func saveClash(_ selection: ClashSelection, previous: ClashSelection, expected: [ClashSelection]) throws {
        guard (1...65535).contains(selection.port), (1...65535).contains(previous.port),
              try clashProfile() == expected else { throw CocoaError(.fileWriteUnknown) }
        try FileManager.default.createDirectory(at:root,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        try Data((selection.line + previous.line).utf8).write(to:clashFile,options:.atomic)
    }
    func ownsRoute(_ route:ClashRoute) -> Bool {
        guard let record = latestRecord(for:route.host) else { return false }
        return record.stopMarker.lastPathComponent == route.session && record.localPort == route.local &&
            record.remotePort == route.remote
    }
    func canRecoverClash(_ route:ClashRoute) -> Bool {
        let state = display(for:route.host)
        guard state.sessionID == route.session, state.sessionPort == route.remote,
              state.sessionLocalPort == route.local, state.clashDown, !state.syncing, !state.codexBusy,
              let record = latestRecord(for:route.host), record.stopMarker.lastPathComponent == route.session,
              record.canDisconnect, record.hasRemoteGuard else { return false }
        let base = record.stopMarker.deletingPathExtension()
        guard !FileManager.default.fileExists(atPath:base.appendingPathExtension("sync-request").path) else { return false }
        if state.phase == .connected { return state.syncEndpoint == route.endpoint }
        // A retry has no live configuration channel. Require proof that this
        // wrapper has previously forwarded the exact same SSH account.
        guard state.phase == .reconnecting, record.reason == "v4-clash",
              FileManager.default.fileExists(atPath:base.appendingPathExtension("used").path),
              let value = try? String(contentsOf:base.appendingPathExtension("endpoint"),encoding:.utf8)
        else { return false }
        return value.trimmingCharacters(in:.newlines) == route.endpoint
    }
    func stopClashRoute(_ route:ClashRoute, automatic:Bool) throws {
        if automatic && !canRecoverClash(route) { throw DisconnectError.unverified }
        try stopForPortChange(route.host,session:route.session,endpoint:route.endpoint) { state,record in
            (state.phase == .connected || state.phase == .reconnecting) && record.hasRemoteGuard &&
            record.remotePort == route.remote && record.localPort == route.local
        }
    }
    func waitingForClashRetry(_ host:String, state:TunnelDisplay, endpoint:String) -> Bool {
        guard let record = latestRecord(for:host), record.phase == .reconnecting,
              record.reason == "v4-clash", record.canDisconnect,
              record.stopMarker.lastPathComponent == state.sessionID,
              record.remotePort == state.sessionPort, record.localPort == state.sessionLocalPort else { return false }
        // A wrapper waiting before its first SSH attempt has no endpoint file yet.
        let base = record.stopMarker.deletingPathExtension()
        guard !FileManager.default.fileExists(atPath:base.appendingPathExtension("sync-request").path) else { return false }
        let address = base.appendingPathExtension("endpoint")
        if !FileManager.default.fileExists(atPath:address.path) { return true }
        return (try? String(contentsOf:address,encoding:.utf8))?.trimmingCharacters(in:.newlines) == endpoint
    }
    func mayRestore(_ route:ClashRoute) -> Bool {
        guard ownsRoute(route), let record = latestRecord(for:route.host) else { return false }
        return (record.display.phase == .stopped && record.stopRequested && record.reason != "auth-cancelled") ||
            (record.display.phase == .failed && !["retry-auth","retry-hostkey","config"].contains(record.reason))
    }
}
private struct ClashRoute: Equatable {
    let host, endpoint, session: String
    let remote, local: Int
}

private enum ClashSource {
    static let directory = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev")

    // Read only a top-level decimal scalar. Do not interpret profiles, nodes, or API credentials.
    static func detect(in directory: URL = directory) -> Int? {
        for (name, key) in [("clash-verge.yaml","mixed-port"), ("verge.yaml","verge_mixed_port"),
                            ("config.yaml","mixed-port")] {
            let url = directory.appendingPathComponent(name)
            guard let info = try? url.resourceValues(forKeys:[.isSymbolicLinkKey,.isRegularFileKey]),
                  info.isRegularFile == true, info.isSymbolicLink != true,
                  let file = try? FileHandle(forReadingFrom: url) else { continue }
            defer { try? file.close() }
            guard let data = try? file.read(upToCount: 65536) else { continue }
            for line in String(decoding:data,as:UTF8.self).split(whereSeparator: \.isNewline) {
                guard line.hasPrefix(key + ":") else { continue }
                var text = line.dropFirst(key.count + 1).prefix(while: { $0 != "#" })
                    .trimmingCharacters(in: .whitespaces)
                if let quote = text.first, text.count > 1, (quote == "\"" || quote == "'"), text.last == quote {
                    text = String(text.dropFirst().dropLast())
                }
                return ProxyPort.parse(text)
            }
        }
        return nil
    }

    // Routine checks are TCP-only. Validate candidates and failovers over HTTPS.
    struct Report {
        let passed: Bool
        let text: String
        var closed = false
    }

    static func site(port: Int, openAI: Bool) async -> String {
        let url = openAI ? "https://chatgpt.com/backend-api/codex/models" : "https://huggingface.co/"
        var args = ["-q","--proxy","http://127.0.0.1:\(port)","--noproxy","","--proto","=https",
                    "--silent","--connect-timeout","4","--max-time","8","--output","/dev/null",
                    "--write-out","%{http_connect} %{http_code}"]
        if !openAI { args.append("--head") }
        let result = await runLocal("/usr/bin/curl",args+[url],environment:["PATH":"/usr/bin:/bin","LC_ALL":"C"])
        let fields = result.output.split(separator:" ")
        guard result.code == 0, fields.count == 2, fields[0] == "200",
              let code = Int(fields[1]), (100...599).contains(code) else { return "失败" }
        return String(code)
    }

    static func report(ai: String, hf: String) -> Report {
        let pass = (ai == "401" || (200...299).contains(Int(ai) ?? 0)) && (200...299).contains(Int(hf) ?? 0)
        return Report(passed:pass,text:"OpenAI \(ai)  ·  Hugging Face \(hf)")
    }

    static func verify(_ port: Int) async -> Report {
        guard await LocalClashProbe.reachable(port:port) else {
            return Report(passed:false,text:"本机端口 \(port) 不可达，请先在代理软件中开启。",closed:true)
        }
        async let ai = site(port:port,openAI:true)
        async let hf = site(port:port,openAI:false)
        return await report(ai:ai,hf:hf)
    }
}

@MainActor
private final class ClashDraft: ObservableObject, Identifiable {
    let settings: Bool
    @Published var automatic: Bool { didSet { result = nil } }
    @Published var input: String { didSet { result = nil } }
    @Published var busy = false
    @Published var result: ClashSource.Report?
    @Published var confirm = false
    var approved: [ClashRoute] = []
    var approvedPort: Int?

    init(settings: Bool, automatic: Bool, port: Int?) {
        self.settings = settings
        self.automatic = automatic
        self.input = port.map(String.init) ?? ""
    }
    func port(_ model: ProxyModel) -> Int? {
        automatic ? (model.detectedClashPort ?? model.factoryClashPort) : ProxyPort.parse(input)
    }
    func use(_ port: Int) { automatic = false; input = String(port) }
    func fail(_ detail: String) { result = .init(passed:false,text:detail) }
}

@MainActor
private final class ProxyModel: ObservableObject {
    @Published var factoryClashPort: Int?
    @Published var detectedClashPort: Int?
    @Published var followClash = true
    @Published var clashEditor: ClashDraft?
    @Published var clashProgress: String?
    @Published var clashNotice: String?
    private var localProfile: [ClashSelection] = []
    private var lastDiscovery = Date.distantPast
    private var retryDiscovery = Date.distantPast
    private var verifyingDiscovery = false
    private var switchID: UUID?
    private var startedRoute: ClashRoute?
    // Never carry a previous host's launch into another stop or rollback.
    private var switchingHost: String? { didSet { startedRoute = nil } }
    private var userStoppedSessions = Set<String>()
    private var damagedProfile = false
    var switchingClash: Bool { switchID != nil }
    var previousClash: ClashSelection? { localProfile.dropFirst().first }
    func waitsForClash(_ host:String) -> Bool {
        guard let state=states[host], state.active, let local=state.sessionLocalPort else { return false }
        return clashPort != nil && local != clashPort
    }
    var pendingClashCount: Int { hosts.filter(waitsForClash).count }
    private func flashClash(_ value:String) {
        clashNotice = value
        Task {
            try? await Task.sleep(nanoseconds:12_000_000_000)
            if clashNotice == value { clashNotice = nil }
        }
    }
    var clashMode: String { followClash ? "自动跟随" : "手动指定" }
    var clashSummary: String {
        if let clashProgress { return clashProgress }
        if hosts.contains(where:{ waitsForClash($0) && states[$0]?.clashDown == true }) {
            if followClash {
                if hosts.contains(where:{ waitsForClash($0) && clashOutages[states[$0]?.sessionID ?? ""]?.needsLogin == true }) {
                    return "SSH 需要确认 · 点 Mac 卡片手动切换"
                }
                return clashNotice ?? "原端口不可达 · 正在等待自动恢复"
            }
            return "原端口不可达 · 点 Mac 卡片更换端口"
        }
        if pendingClashCount > 0 { return "\(pendingClashCount) 台仍用原端口 · 新连接使用 \(ProxyPort.label(clashPort))" }
        return clashNotice ?? "\(clashMode) · 127.0.0.1:\(ProxyPort.label(clashPort))"
    }
    func loadClash(_ factory:Int) {
        factoryClashPort = factory
        detectedClashPort = ClashSource.detect()
        do { localProfile = try store.clashProfile(); damagedProfile = false; clashNotice = nil }
        catch { damagedProfile = true; clashNotice = "无法读取本机端口配置，已暂停自动切换。请检查文件权限或格式。" }
        let port = localProfile.first?.port ?? factory
        if clashPort != port { clashReachable = nil; clashPort = port }
        followClash = localProfile.first?.automatic ?? true
    }
    func clashSheet(settings:Bool) -> Binding<ClashDraft?> {
        Binding(get:{ self.clashEditor?.settings == settings ? self.clashEditor : nil },
                set:{ if self.clashEditor?.settings == settings { self.clashEditor = $0 } })
    }
    func editClash(settings:Bool = false) {
        guard !switchingClash, clashEditor == nil else { return }
        detectedClashPort = ClashSource.detect()
        clashEditor = ClashDraft(settings:settings,automatic:followClash,port:clashPort)
    }
    // A remote-port move may already have launched a retrying wrapper. When
    // it is waiting specifically for Clash, publish a verified local target to
    // its retry file. Keep the move (including syncOnce) and its session intact.
    private func retryOwnsMove(_ host:String, _ state:TunnelDisplay) -> Bool {
        guard let move = portMoves[host] else { return false }
        return state.phase == .reconnecting && state.clashDown && move.newSession == state.sessionID &&
            move.port == state.sessionPort && move.port == configuredPort(host) &&
            move.endpoint == endpoints[host] && state.sessionLocalPort != nil
    }
    private var blockingPortMove:Bool {
        portMoves.contains { host,move in
            guard let state = states[host], retryOwnsMove(host,state) else { return true }
            return !store.waitingForClashRetry(host,state:state,endpoint:move.endpoint)
        }
    }
    func affectedByClash(_ port:Int?) -> [String] {
        guard let port else { return [] }
        return orderedHosts.filter { host in
            guard let s = states[host], s.active else { return false }
            return s.sessionLocalPort != port && !retryOwnsMove(host,s)
        }
    }
    func retryWillFollowClash(_ port:Int?) -> Bool {
        portMoves.keys.contains { host in
            guard let state = states[host] else { return false }
            return state.sessionLocalPort != port && retryOwnsMove(host,state)
        }
    }
    func hasClashChanges(_ draft:ClashDraft) -> Bool {
        guard let port = draft.port(self) else { return false }
        return draft.automatic != followClash || port != clashPort || !affectedByClash(port).isEmpty
    }
    private var clashBusy: Bool {
        quitting || switchingClash || reading || launching || setupRun != nil || blockingPortMove ||
        clearing != nil || keySetupHost != nil || keySetupTarget != nil || pendingIdentity != nil ||
        tmuxShown || addingSSH || hostEditor != nil || setupShown || clearShown ||
        hosts.contains { host in
            guard let s = states[host] else { return false }
            return s.syncing || s.codexBusy || desktopState(host).codexBusy ||
                s.phase == .queued || s.phase == .connecting || s.phase == .disconnecting
        }
    }
    private func clashPlan(_ port:Int) -> [ClashRoute]? {
        var routes:[ClashRoute] = []
        // Re-read sessions on save and after HTTPS verification. A host may
        // have connected, moved or stopped since the last UI refresh.
        for host in orderedHosts {
            let s = store.display(for:host)
            guard s.active == (states[host]?.active == true) else { return nil }
            guard s.active else { continue }
            guard let shown = states[host], s.phase == shown.phase, s.sessionID == shown.sessionID,
                  s.sessionPort == shown.sessionPort, s.sessionLocalPort == shown.sessionLocalPort,
                  !s.syncing, !s.codexBusy else { return nil }
            guard s.sessionLocalPort != port, !retryOwnsMove(host,s) else { continue }
            guard s.phase == .connected || (s.phase == .reconnecting && s.clashDown),
                  let local = s.sessionLocalPort, let remote = s.sessionPort, !s.sessionID.isEmpty,
                  let endpoint = endpoints[host], !endpoint.isEmpty,
                  (s.syncEndpoint.isEmpty || s.syncEndpoint == endpoint) else { return nil }
            routes.append(ClashRoute(host:host,endpoint:endpoint,session:s.sessionID,remote:remote,local:local))
        }
        return routes.sorted { $0.host < $1.host }
    }

    // Track the actual tunnel's local listener, not a failed web request or
    // the global "next connection" setting. A missed check must not drop SSH.
    private struct ClashOutage {
        let phase:TunnelPhase
        let since:TimeInterval
        var retryAfter:TimeInterval = 0
        var needsLogin = false
    }
    private var clashOutages:[String:ClashOutage] = [:]

    private func trackClashOutages(at now:TimeInterval) {
        guard followClash else { clashOutages.removeAll(); return }
        if clashOutages.isEmpty && !states.values.contains(where:{ $0.clashDown }) { return }
        var active:[String:ClashOutage] = [:]
        for s in states.values where s.clashDown && !s.sessionID.isEmpty &&
                (s.phase == .connected || s.phase == .reconnecting) {
            if let seen = clashOutages[s.sessionID], seen.phase == s.phase {
                active[s.sessionID] = seen
            } else {
                active[s.sessionID] = ClashOutage(phase:s.phase,since:now)
            }
        }
        clashOutages = active
    }

    private func recoveryPlan(to port:Int, at now:TimeInterval) -> [ClashRoute] {
        guard !clashOutages.isEmpty else { return [] }
        return orderedHosts.compactMap { host in
            guard !movingPort(host), let s = states[host], s.clashDown, let remote = s.sessionPort,
                  let local = s.sessionLocalPort, local != port,
                  let endpoint = endpoints[host], !endpoint.isEmpty,
                  let outage = clashOutages[s.sessionID], !outage.needsLogin, now >= outage.retryAfter,
                  // A retrying wrapper normally picks up .clash-route itself within
                  // 30 s. Give it priority and only rescue a stalled old wrapper.
                  now - outage.since >= (s.phase == .reconnecting ? 35 : 5) else { return nil }
            let route = ClashRoute(host:host,endpoint:endpoint,session:s.sessionID,remote:remote,local:local)
            return store.canRecoverClash(route) ? route : nil
        }
    }

    // Keep the original heartbeat (including password-only sessions) unless a
    // new, non-interactive SSH login to this same account is actually possible.
    private func quietLogin(_ route:ClashRoute) async -> CommandResult {
        var env = ProcessInfo.processInfo.environment
        env["SSH_ASKPASS_REQUIRE"] = "never"
        env["LC_ALL"] = "C"
        return await runLocal("/usr/bin/ssh",["-T","-S","none","-o","ControlMaster=no",
            "-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","UpdateHostKeys=no",
            "-o","ClearAllForwardings=yes","-o","ConnectTimeout=8","-o","ConnectionAttempts=1",
            "--",route.host,"true"],environment:env,timeout:14)
    }

    private func automaticTarget(_ port:Int) -> Bool {
        followClash && !damagedProfile && !clashBusy && clashEditor == nil &&
        clashPort == port && detectedClashPort == port && ClashSource.detect() == port &&
        (try? store.clashProfile()) == localProfile
    }

    // Only stale, failed listeners participate. A working connection is never
    // part of a rollback here, even if a different host cannot be recovered.
    private func recoverClash(_ routes:[ClashRoute], to port:Int) async {
        var validatedAt = ProcessInfo.processInfo.systemUptime
        for r in routes {
            guard automaticTarget(port) else { return }
            guard store.canRecoverClash(r), !(await LocalClashProbe.reachable(port:r.local)) else { continue }
            guard await sameSSH(r) else {
                clashOutages[r.session]?.retryAfter = ProcessInfo.processInfo.systemUptime + 90
                clashNotice = "\(name(r.host)) 的 SSH 地址已变化，请刷新主机列表。"
                continue
            }
            guard automaticTarget(port), store.canRecoverClash(r) else { continue }
            let login = await quietLogin(r)
            guard automaticTarget(port), store.canRecoverClash(r) else { continue }
            if login.code != 0 {
                let auth = ["Permission denied","Host key verification failed","Too many authentication failures",
                            "REMOTE HOST IDENTIFICATION HAS CHANGED"].contains { login.output.contains($0) }
                clashOutages[r.session]?.needsLogin = auth
                clashOutages[r.session]?.retryAfter = ProcessInfo.processInfo.systemUptime + 90
                clashNotice = auth ? "\(name(r.host)) 需确认 SSH · 请点「保存并重连」" :
                    "\(name(r.host)) 暂时不能重连 · 已保留原隧道，稍后重试"
                continue
            }
            // The preceding host may have waited for remote port release.
            if ProcessInfo.processInfo.systemUptime - validatedAt > 15 {
                let report = await ClashSource.verify(port)
                guard automaticTarget(port) else { return }
                guard report.passed else { rejectCandidate(port,report); return }
                validatedAt = ProcessInfo.processInfo.systemUptime
            }
            guard await sameSSH(r), automaticTarget(port), store.canRecoverClash(r) else { continue }
            guard await LocalClashProbe.reachable(port:port) else { return }
            guard !(await LocalClashProbe.reachable(port:r.local)),
                  automaticTarget(port), store.canRecoverClash(r) else { continue }
            let id = UUID()
            switchID = id
            switchingHost = r.host
            clashProgress = "自动重连 · \(name(r.host)) · \(r.remote) → \(port)"
            defer {
                if switchID == id { cancelClashSwitch(); refresh(forceClash:true) }
            }
            guard await retireRoute(r,id:id,automatic:true) else {
                guard switchID == id else { return }
                clashOutages[r.session]?.retryAfter = ProcessInfo.processInfo.systemUptime + 90
                flashClash("\(name(r.host)) 连接状态已变化，暂停自动切换")
                continue
            }
            guard stillSwitching(id,r) else { return }
            guard let current = launchRoute(r,local:port,id:id,automatic:true),
                  await waitForClash(current,id:id) else {
                guard switchID == id else { return }
                message = "\(name(r.host)) 自动重连未通过验证，请检查 SSH 和代理状态。"
                continue
            }
            flashClash("\(name(r.host)) 已自动重连 · \(r.remote) → \(port)")
        }
    }

    private func rejectCandidate(_ port:Int,_ report:ClashSource.Report) {
        // Recheck a closed TCP port on the normal discovery tick. Do not
        // repeatedly probe websites while a running proxy is failing HTTPS.
        retryDiscovery = report.closed ? .distantPast : Date().addingTimeInterval(90)
        clashNotice = "Clash \(port) 未通过验证，保留原连接 · \(report.text)"
    }

    private func discoverClash() {
        guard !damagedProfile, ticker != nil, !quitting else { return }
        let now = ProcessInfo.processInfo.systemUptime
        trackClashOutages(at:now)
        guard (followClash || clashEditor != nil), Date().timeIntervalSince(lastDiscovery) >= 8 else { return }
        lastDiscovery = Date()
        let candidate = ClashSource.detect()
        if candidate != detectedClashPort {
            detectedClashPort = candidate
            retryDiscovery = .distantPast
            if let draft = clashEditor, draft.automatic { draft.result = nil }
            if !switchingClash { clashNotice = nil }
            return
        }
        guard followClash, let port = candidate, let old = clashPort,
              !clashBusy, clashEditor == nil, !verifyingDiscovery, Date() >= retryDiscovery else { return }
        // Even after the new default was saved, a tunnel can still be using
        // the old port. Revisit it if that listener fails later on.
        let routes = recoveryPlan(to:port,at:now)
        guard port != old || !routes.isEmpty else { return }
        verifyingDiscovery = true
        Task {
            defer { verifyingDiscovery = false }
            var pending = routes
            if port == old {
                for local in Set(routes.map(\.local)) where await LocalClashProbe.reachable(port:local) {
                    pending.removeAll { $0.local == local }
                }
                guard !pending.isEmpty, automaticTarget(port) else { return }
            }
            let report = await ClashSource.verify(port)
            guard followClash, !clashBusy, clashEditor == nil, clashPort == old,
                  ClashSource.detect() == port, detectedClashPort == port else { return }
            guard report.passed else { rejectCandidate(port,report); return }
            do {
                try commitClash(.init(port:port,automatic:true))
                retryDiscovery = .distantPast
                if pending.isEmpty { flashClash("已跟随 Clash Verge 使用 \(port)") }
                else { await recoverClash(pending,to:port) }
            } catch {
                retryDiscovery = Date().addingTimeInterval(90)
                clashNotice = "本机配置已变化或不可写，已保留原端口。请刷新后重试。"
            }
        }
    }
    private func commitClash(_ next:ClashSelection) throws {
        guard let port = clashPort else { throw CocoaError(.fileReadUnknown) }
        let old = ClashSelection(port:port,automatic:followClash)
        if next != old {
            let prior = next.port == old.port ? previousClash ?? old : old
            try store.saveClash(next,previous:prior,expected:localProfile)
            localProfile = [next,prior]
        } else if try store.clashProfile() != localProfile { throw CocoaError(.fileReadCorruptFile) }
        followClash = next.automatic
        clashPort = next.port
        clashReachable = true
        lastClashCheck = Date()
        clashNotice = nil
        statusItem?.update()
    }
    func checkClash(_ draft:ClashDraft, save:Bool, confirmed:Bool = false) {
        guard clashEditor === draft, !draft.busy, !quitting else { return }
        if draft.automatic { detectedClashPort = ClashSource.detect() }
        guard let port = draft.port(self) else {
            draft.fail(draft.automatic ? "未识别到 Clash Verge 混合端口，请改用手动指定。" : "请输入 1–65535 的整数。")
            return
        }
        if save && clashBusy { draft.fail("有连接或配置任务进行中，请完成后再保存。"); return }
        let auto = draft.automatic
        let sourcePort = detectedClashPort
        guard let routes = save ? clashPlan(port) : [] else {
            draft.fail("无法确认当前隧道或 SSH 地址，请刷新主机列表后重试。"); return
        }
        if save && !confirmed && !routes.isEmpty {
            draft.approved = routes
            draft.approvedPort = port
            draft.confirm = true
            return
        }
        if confirmed && (draft.approved != routes || draft.approvedPort != port) {
            draft.fail("待切换主机或目标端口已变化，请重新确认。"); return
        }
        if save && routes.isEmpty && auto == followClash && port == clashPort {
            clashEditor = nil
            return
        }
        draft.result = nil
        draft.busy = true
        Task {
            defer { draft.busy = false }
            let report = await ClashSource.verify(port)
            guard clashEditor === draft, !quitting else { return }
            guard draft.port(self) == port, auto == draft.automatic, !auto || ClashSource.detect() == sourcePort else {
                draft.fail("检测期间端口已变化，请重试。"); return
            }
            draft.result = report
            guard save, report.passed, let old = clashPort else { return }
            guard !clashBusy, clashPlan(port) == routes else {
                draft.fail("主机或任务状态已变化，未切换。请重新确认。"); return
            }
            let previous = ClashSelection(port:old,automatic:followClash)
            do { try commitClash(.init(port:port,automatic:auto)) }
            catch { draft.fail("本机配置已变化或不可写，请刷新并检查权限。"); return }
            clashEditor = nil
            message = nil
            guard !routes.isEmpty else {
                flashClash("本机端口 \(port) 已通过验证并保存")
                return
            }
            await switchClash(routes,to:port,previous:previous)
        }
    }

    private func cancelClashSwitch() {
        switchingHost = nil
        switchID = nil
        userStoppedSessions.removeAll()
        clashProgress = nil
    }

    private func stillSwitching(_ id:UUID, _ route:ClashRoute) -> Bool {
        !quitting && switchID == id && endpoints[route.host] == route.endpoint && hosts.contains(route.host)
    }
    private func sameSSH(_ route:ClashRoute) async -> Bool {
        let result = await runLocal("/usr/bin/ssh",["-G","-N","-T","--",route.host])
        return result.code == 0 && SSHAddress(config:result.output)?.endpoint == route.endpoint
    }
    private func retireRoute(_ route:ClashRoute, id:UUID, restoring:Bool = false, automatic:Bool = false) async -> Bool {
        guard stillSwitching(id,route), store.ownsRoute(route) else { return false }
        if store.mayRestore(route) { return restoring }
        let s = store.display(for:route.host)
        if !restoring && s.phase == .disconnecting { return false }
        if s.phase != .disconnecting {
            do { try store.stopClashRoute(route,automatic:automatic) } catch { return false }
        }
        // Honor the existing remote guard's port-release acknowledgment and timeout.
        for _ in 0..<400 {
            guard stillSwitching(id,route), store.ownsRoute(route) else { return false }
            if store.stoppedForPortChange(route.host,session:route.session) { return true }
            try? await Task.sleep(nanoseconds:250_000_000)
        }
        return false
    }
    private func launchRoute(_ route:ClashRoute, local:Int, id:UUID, automatic:Bool = false) -> ClashRoute? {
        guard stillSwitching(id,route), store.mayRestore(route) else { return nil }
        startConnections(to:[route.host],switchingPorts:true,route:(route.remote,local),automatic:automatic)
        return startedRoute
    }
    private func waitForClash(_ route:ClashRoute, id:UUID) async -> Bool {
        for _ in 0..<480 {
            guard stillSwitching(id,route), store.ownsRoute(route) else { return false }
            let state = store.display(for:route.host)
            guard state.active, state.phase != .disconnecting, !state.clashDown else { return false }
            if state.phase == .connected {
                if !state.syncEndpoint.isEmpty && state.syncEndpoint != route.endpoint { return false }
                if let healthy = state.healthy {
                    return healthy && state.syncEndpoint == route.endpoint
                }
            }
            try? await Task.sleep(nanoseconds:250_000_000)
        }
        return false
    }

    // Stop only the exact session approved by the user. Never disconnect all,
    // reuse a changed SSH alias, or overwrite a manually stopped connection.
    private func switchClash(_ routes:[ClashRoute], to port:Int, previous:ClashSelection) async {
        let id = UUID()
        switchID = id
        var touched:[(original:ClashRoute,current:ClashRoute)] = []
        var failed:ClashRoute?
        defer {
            if switchID == id { cancelClashSwitch(); refresh(forceClash:true) }
        }
        for (index,r) in routes.enumerated() {
            guard stillSwitching(id,r) else { return }
            // Only a user stop of the exact session can opt out of this batch.
            // A changed alias or a real failure still takes the recovery path.
            if userStoppedSessions.contains(r.session), store.ownsRoute(r) { continue }
            switchingHost = r.host
            clashProgress = "\(index+1)/\(routes.count) · \(name(r.host)) · \(r.remote) → \(port)"
            guard await sameSSH(r), await LocalClashProbe.reachable(port:port),
                  stillSwitching(id,r), store.ownsRoute(r), !desktopState(r.host).codexBusy,
                  store.display(for:r.host).phase != .disconnecting, !store.mayRestore(r),
                  (try? store.clashProfile()) == localProfile else { failed = r; break }
            guard await retireRoute(r,id:id) else { failed = r; break }
            guard let current = launchRoute(r,local:port,id:id) else {
                touched.append((r,r)); failed = r; break
            }
            touched.append((r,current))
            guard await waitForClash(current,id:id) else { failed = r; break }
        }
        guard switchID == id else { return }
        guard let failure = failed else {
            let count = touched.filter { !userStoppedSessions.contains($0.current.session) }.count
            flashClash("已逐台验证 \(count) 台主机，本机端口已切换到 \(port)")
            return
        }
        // Back out in reverse order. A failed check on an old listener is
        // never a reason to tear down a working replacement.
        clashProgress = "正在检查原端口并恢复连接…"
        var usable:[Int:Bool] = [:]
        var restored = 0
        var profileOK = true
        let originalPorts = Set(touched.map { $0.original.local }).union([previous.port])
        for old in originalPorts {
            guard switchID == id else { return }
            usable[old] = await ClashSource.verify(old).passed
        }
        guard switchID == id else { return }
        if usable[previous.port] == true {
            do { try commitClash(previous); retryDiscovery = Date().addingTimeInterval(300) }
            catch { profileOK = false }
        } else { profileOK = false }
        var toRestore = 0
        for (r,current) in touched.reversed() {
            guard switchID == id else { return }
            if userStoppedSessions.contains(current.session) { continue }
            toRestore += 1
            switchingHost = r.host
            guard usable[r.local] == true, await sameSSH(r), stillSwitching(id,current),
                  store.ownsRoute(current), await retireRoute(current,id:id,restoring:true),
                  let replaced = launchRoute(current,local:r.local,id:id),
                  await waitForClash(replaced,id:id) else { continue }
            restored += 1
        }
        guard switchID == id else { return }
        let result = profileOK && restored == toRestore ? "已保留或恢复原设置，请核对连接。" :
            "已恢复 \(restored)/\(toRestore) 台。请检查原端口、SSH 认证和实际映射。"
        message = "\(name(failure.host)) 切换未完成，\(result)"
    }

    // Keep a conflict paused across sheet dismissal, automatic reconnects and relaunch.
    @Published private(set) var syncHolds:Set<String> = [] {
        didSet { defaults.set(Array(syncHolds),forKey:"pendingProxyConfirmations") }
    }
    func syncHeld(_ host:String) -> Bool {
        guard let endpoint = endpoints[host] else { return false }
        return syncHolds.contains(endpoint)
    }
    @Published var copiedLogin = ""
    @Published private var legacyChecks:[String:(session:String,endpoint:String,code:String,stamp:Date)] = [:]
    func desktopState(_ host:String) -> TunnelDisplay {
        var result = state(for:host)
        if !result.desktopChannel, let saved = legacyChecks[host], saved.session == result.sessionID,
           saved.endpoint == endpoints[host], Date().timeIntervalSince(saved.stamp)<300 {
            result.codexCode = saved.code
        }
        if (result.codexOK || result.needsLogin || result.authUnknown) && (syncHeld(host) || result.phase != .connected || result.healthy != true || result.clashDown ||
            result.syncing || currentPort(host) != configuredPort(host) ||
            ((result.desktopChannel || !result.syncEndpoint.isEmpty) && result.syncEndpoint != endpoints[host])) {
            result.codexCode = "stale"
        }
        return result
    }
    func canVerify(_ host:String) -> Bool {
        guard !switchingClash else { return false }
        let state = desktopState(host)
        guard !reading, !syncHeld(host), state.phase == .connected, !state.codexBusy, !state.syncing, setupRun?.host != host,
              !state.clashDown, state.healthy == true, let port = state.sessionPort,
              port == configuredPort(host), let endpoint = endpoints[host],
              state.syncEndpoint.isEmpty || state.syncEndpoint == endpoint else { return false }
        return !state.desktopChannel || canSync(host)
    }
    func verifyDesktop(_ host:String) {
        guard canVerify(host), let endpoint = endpoints[host], let port = currentPort(host) else { return }
        let state = state(for:host)
        copiedLogin = ""
        if state.desktopChannel {
            do {
                try store.requestConfig(host,endpoint:endpoint,port:port,session:state.sessionID,restore:false,verify:true)
                states[host]?.codexCode = "validating"
            } catch { states[host]?.codexCode = "checkerror" }
            return
        }
        // Legacy wrappers cannot dispatch validation. Use a separate, non-interactive
        // connection with no forwards, and never alter the wrapper or its status files.
        guard let script = Bundle.main.url(forResource:"proxy_sync_fyl",withExtension:"py") else { return }
        legacyChecks[host] = (state.sessionID,endpoint,"validating",Date())
        Task {
            let config = await runLocal("/usr/bin/ssh",["-G","-N","-T","--",host])
            var code = "checkerror"
            if config.code == 0, SSHAddress(config:config.output)?.endpoint == endpoint,
               self.state(for:host).sessionID == state.sessionID, self.endpoints[host] == endpoint {
                let response = await runLocal("/usr/bin/ssh",["-T","-S","none","-o","BatchMode=yes",
                    "-o","StrictHostKeyChecking=yes","-o","UpdateHostKeys=no","-o","ConnectTimeout=8",
                    "-o","ClearAllForwardings=yes","-o","ControlMaster=no","-o","StdinNull=no",
                    "--",host,"python3 -I - verify \(port)"],inputFile:script)
                if response.code == 0, let line = response.output.split(separator:"\n").last,
                   line.range(of:#"^FYL_CODEX [a-z]+( [0-9.]+)?$"#,options:.regularExpression) != nil {
                    code = String(line.dropFirst("FYL_CODEX ".count))
                }
            }
            guard self.state(for:host).sessionID == state.sessionID, self.endpoints[host] == endpoint,
                  self.currentPort(host) == port else { return }
            legacyChecks[host] = (state.sessionID,endpoint,code,Date())
        }
    }

    @Published var tmuxShown = false
    @Published private(set) var tmuxHost = ""
    @Published private(set) var tmuxEndpoint = ""
    func selectTmux(_ host:String) {
        tmuxHost = host
        tmuxEndpoint = endpoints[host] ?? ""
    }
    func showTmux(_ host:String? = nil) {
        guard !switchingClash else { message = "正在切换本机端口，请稍后再试。"; return }
        selectTmux(host ?? defaultConfigHost(in:visibleHosts) ?? "")
        tmuxShown = true
    }
    func loginCommand(_ host:String) -> String? {
        let state = desktopState(host)
        guard state.needsLogin, canVerify(host), let names = state.commands, let port = state.sessionPort,
              host.range(of:#"^[a-zA-Z0-9_.:][a-zA-Z0-9_.:%-]*$"#,options:.regularExpression) != nil else { return nil }
        // A fresh SSH PTY is the only place where login instructions and codes appear.
        func quote(_ s:String) -> String { "'" + s.replacingOccurrences(of:"'",with:"'\\''") + "'" }
        let script = """
        set -e; helper="$HOME/.config/proxy_fyl.sh"; \
        if [[ -e "$HOME/.config/fyl-proxy/state.json" ]]; then \
            helper=$(python3 -I -c 'import json,pathlib; h=pathlib.Path.home()/".config"; print(h/("fyl-proxy/commands.sh" if json.loads((h/"fyl-proxy/state.json").read_text()).get("separate") else "proxy_fyl.sh"))'); \
        fi; [[ -f "$helper" && ! -L "$helper" ]] || exit 1; source "$helper"; \
        type -P codex >/dev/null || exit 1; \
        if codex login status >/dev/null 2>&1; then echo "Codex 已登录"; exit 0; fi; \
        trap '\(names.off) >/dev/null' EXIT; \(names.on); \
        [[ "$HTTPS_PROXY" == "http://127.0.0.1:\(port)" ]] || exit 1; \
        codex login --device-auth
        """
        return "ssh -t -o ClearAllForwardings=yes -- " + quote(host) + " " + quote("/bin/bash -lc " + quote(script))
    }

    @Published var codexPanel = false
    @Published var codexHost = ""
    // A cleared configuration is a form suggestion only. Never let autoSync,
    // port changes or a disconnected host treat it as live server state.
    private struct SetupDraft: Codable {
        let endpoint, token: String
        let follow: Bool
    }
    private func draftKey(_ host:String) -> String { "fylClearedSetup." + host.lowercased() }
    private func clearedDraft(_ host:String) -> SetupDraft? {
        guard let endpoint = endpoints[host], !endpoint.isEmpty,
              let data = defaults.data(forKey:draftKey(host)),
              let draft = try? JSONDecoder().decode(SetupDraft.self,from:data),
              draft.endpoint == endpoint, ProxyCommands(draft.token) != nil else { return nil }
        return draft
    }
    var nextSetupAfterClear:String?
    struct ClearTarget: Equatable {
        let host, endpoint, session, stamp: String
        let port: Int
        let commands: ProxyCommands
        let follow: Bool
    }
    @Published var clearShown = false
    @Published private(set) var clearHost = ""
    @Published private(set) var clearTarget: ClearTarget?
    @Published private(set) var clearing: ClearTarget?
    @Published var clearResult = ""
    @Published private(set) var clearSucceeded = false

    func clearCandidate(_ host:String) -> ClearTarget? {
        let state = state(for:host)
        guard hosts.contains(host), let endpoint = endpoints[host],
              canSync(host,restore:true), !state.sessionID.isEmpty,
              !launching, setupRun?.endpoint != endpoint, !movingPort(host),
              let port = currentPort(host), let names = state.commands,
              state.clearStamp.utf8.count == 32, state.syncCode != "restored",
              !connectedHosts.contains(where:{ $0 != host && endpoints[$0] == endpoint })
        else { return nil }
        return ClearTarget(host:host,endpoint:endpoint,session:state.sessionID,stamp:state.clearStamp,
                           port:port,commands:names,follow:syncEnabled(host))
    }

    func selectClear(_ host:String) {
        guard clearing == nil else { return }
        clearHost = host
        clearTarget = clearCandidate(host)
        clearResult = ""
        clearSucceeded = false
    }
    func showClear(_ host:String? = nil) {
        if clearing == nil {
            let online = visibleHosts.filter { state(for:$0).phase == .connected }
            selectClear(host ?? defaultConfigHost(in:online) ?? defaultConfigHost(in:visibleHosts) ?? "")
        }
        clearShown = true
    }
    var clearHint:String {
        let state = state(for:clearHost)
        if state.phase != .connected { return "请先连接这台主机，再打开一键清除。" }
        if state.syncing || state.codexBusy || movingPort(clearHost) || setupRun?.host == clearHost {
            return "正在配置这台主机，请等任务结束后重新打开。"
        }
        if let endpoint = endpoints[clearHost], connectedHosts.contains(where:{ $0 != clearHost && endpoints[$0] == endpoint }) {
            return "同一登录地址还有其他已连接的别名。请先断开重复连接。"
        }
        if state.clearStamp.isEmpty { return "当前隧道无法核对备份。请在方便时重新连接，并检查远端 Python 3。" }
        if state.commands == nil || state.clearStamp == "?" { return "未找到可清除的托管配置。手动设置会保留。" }
        return "连接或代理配置已变化，请重新打开并核对主机。"
    }
    func confirmClear(_ target:ClearTarget) {
        guard !switchingClash else { message = "正在切换本机端口，请稍后再试。"; return }
        guard clearing == nil, clearShown, clearHost == target.host, clearTarget == target,
              clearCandidate(target.host) == target else { return }
        do {
            try store.requestConfig(target.host,endpoint:target.endpoint,port:target.port,session:target.session,
                                    restore:true,clearStamp:target.stamp)
            states[target.host]?.syncCode = "pending"
            clearing = target
        } catch {
            clearResult = "未能提交请求，请检查当前连接与权限后重试。"
        }
    }
    private func finishClearIfNeeded() {
        guard let target = clearing else { return }
        let state = state(for:target.host)
        if state.sessionID != target.session || state.syncEndpoint != target.endpoint || endpoints[target.host] != target.endpoint {
            clearResult = "连接已变化，清除结果尚未确认。请重新连接后检查。"
        } else if state.syncing {
            return
        } else if state.syncCode == "restored" {
            let draft = SetupDraft(endpoint:target.endpoint,token:target.commands.token,follow:target.follow)
            if let data = try? JSONEncoder().encode(draft) {
                defaults.set(data,forKey:draftKey(target.host))
            }
            clearSucceeded = true
            clearResult = "\(name(target.host)) 的远程代理配置已清除。请新开终端使用恢复后的环境。"
        } else if ["timeout","ready"].contains(state.syncCode) {
            clearResult = "未收到清除结果，请重新连接后检查。"
        } else {
            clearResult = "未能清除。"+state.syncDescription
        }
        clearing = nil
        clearTarget = nil
    }

    @Published var syncPrompt: String?
    @Published var syncTargets: [String:String] {
        didSet { defaults.set(syncTargets,forKey:"fylSyncEndpointsV1") }
    }
    // A setup belongs to one alias, resolved login endpoint, port and manual session.
    struct SetupRun {
        enum Step { case connecting, syncing, reviewing, installing }
        let host:String
        let endpoint:String
        let port:Int
        let install:Bool
        let follow:Bool
        let commands:ProxyCommands
        let previous:ProxyCommands?
        let started = Date()
        var session:String
        var step = Step.connecting
        var review:String?
    }
    @Published var setupShown = false {
        didSet {
            if !setupShown && setupRun?.step == .reviewing { setupRun = nil }
        }
    }
    func confirmCoexistence() {
        guard let run = setupRun, run.step == .reviewing, setupShown, let approval = run.review,
              run.host == setupHost, run.commands == proposedCommands, run.port == setupValue,
              run.endpoint == endpoints[run.host], run.session == state(for:run.host).sessionID,
              canSync(run.host,fromSetup:true) else { return }
        setupRun?.step = .syncing
        setupRun?.review = nil
        requestSync(run.host,fromSetup:true,approval:approval)
        if !state(for:run.host).syncing { finishSetup("环境已变化，未提交配置。请重新检查。") }
    }
    @Published var setupHost = ""
    @Published var setupPort = ""
    @Published var setupSuffix = ""
    @Published var bareCommands = false
    var proposedCommands:ProxyCommands? {
        if bareCommands { return ProxyCommands("-") }
        if setupSuffix == "-" { return nil }
        return ProxyCommands(setupSuffix)
    }
    func knownCommands(_ host:String) -> ProxyCommands? {
        let state = state(for:host)
        guard let endpoint = endpoints[host] else { return nil }
        if state.phase == .connected {
            return state.syncEndpoint == endpoint ? state.commands : nil
        }
        return ProxyCommands(defaults.string(forKey:"proxyCommands."+endpoint) ?? "")
    }
    func clearSetupResult() {
        setupResult = ""
        setupFailed = false
    }
    @Published private(set) var setupInstall = true
    var proxyAfterSSH = false
    var nextCodexHost:String?
    var nextProxyHost:String?
    var setupTitle:String { setupInstall ? "一键配置" : "配置代理" }
    var canContinueToCodex:Bool {
        !setupInstall && setupRun == nil && !setupFailed && !setupResult.isEmpty &&
            !setupPortChange && setupValue == configuredPort(setupHost) &&
            state(for:setupHost).synced && state(for:setupHost).canUseInstaller
    }
    @Published var setupFollow = true
    @Published var setupRun:SetupRun?
    @Published var setupResult = ""
    @Published var setupFailed = false
    var setupValue:Int? {
        setupPort.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty ? defaultPort : ProxyPort.parse(setupPort)
    }
    var setupPortChange:Bool {
        state(for:setupHost).active && currentPort(setupHost) != setupValue
    }
    func selectSetup(_ host:String) {
        guard setupRun == nil else { return }
        setupHost = host
        let live = knownCommands(host)
        let draft = live == nil ? clearedDraft(host) : nil
        let saved = live?.token ?? draft?.token
        bareCommands = saved == "-"
        setupSuffix = bareCommands ? "" : (saved ?? "")
        setupPort = presentation.ports?[host.lowercased()].map(String.init) ?? ""
        // Opening the sheet only stages a choice. It never enables auto-sync.
        setupFollow = draft?.follow ?? endpoints[host].map { defaults.string(forKey: optOutKey(host)) != $0 } ?? true
        setupResult = ""
        setupFailed = false
    }
    func showSetup(_ host:String? = nil, install:Bool = true) {
        if setupRun == nil {
            guard let target = host ?? defaultConfigHost(in: visibleHosts) else {
                proxyAfterSSH = !install
                addingSSH = true
                return
            }
            setupInstall = install
            selectSetup(target)
        }
        setupShown = true
    }
    func finishSetup(_ text:String, failed:Bool = true) {
        setupResult = text
        setupFailed = failed
        setupRun = nil
        if !setupShown { message = "\(name(setupHost)) · \(text)" }
    }
    func beginSetup() {
        guard !switchingClash else { message = "正在切换本机端口，请稍后再试。"; return }
        let host = setupHost
        guard setupRun == nil, !movingPort(host), !reading, !launching, visibleHosts.contains(host),
              let endpoint = endpoints[host], !endpoint.isEmpty, let port = setupValue,
              clashPort != nil else { return }
        guard setupPortChange || proposedCommands != nil else { return }
        let state = store.display(for:host)
        guard !state.syncing, !state.codexBusy, keySetupHost != host,
              state.active == self.state(for:host).active, state.sessionPort == currentPort(host) || !state.active
        else { finishSetup("主机状态已变化或有任务正在运行，请稍后重试。"); return }
        var settings = presentation
        var ports = settings.ports ?? [:]
        ports[host.lowercased()] = ProxyPort.parse(setupPort)
        settings.ports = ports
        if state.active && state.sessionPort != port {
            if let reason = portBlocker(host) { finishSetup(reason); return }
            // This button changes only the port. Never start a Codex install here.
            setupShown = false
            savePortChanges(settings, hosts:[host], syncOnce:setupFollow)
            return
        }
        applyDisplay(settings)
        if clearHost == host { clearResult = ""; clearSucceeded = false }
        setupResult = ""
        setupFailed = false
        guard let commands = proposedCommands else { return }
        // An explicit opt-out must survive cancellation or failed first-time setup.
        if !setupFollow { setSyncPreference(host, endpoint:endpoint, enabled:false) }
        setupRun = SetupRun(host:host,endpoint:endpoint,port:port,install:setupInstall,follow:setupFollow,commands:commands,previous:knownCommands(host),session:state.sessionID)
        if state.active {
            if state.phase == .connected && state.healthy == false { check(host) }
            else { refresh() }
        } else {
            connect(host:host)
            if setupRun != nil && !self.state(for:host).active { finishSetup(message ?? "无法启动 SSH 连接。") }
        }
    }
    func advanceSetup() {
        guard !reading, let run = setupRun else { return }
        let host = run.host
        let state = state(for:host)
        guard state.active, state.phase != .disconnecting, state.phase != .reconnecting,
              state.sessionPort == run.port, configuredPort(host) == run.port,
              run.session.isEmpty || run.session == state.sessionID else {
            let reason = state.phase == .stopped ? "SSH 已取消或断开。" : "连接或端口已变更。" + state.detail
            finishSetup(reason + "请重新配置。"); return
        }
        if run.session.isEmpty { setupRun?.session = state.sessionID }
        if run.step == .connecting && Date().timeIntervalSince(run.started) > 120 {
            finishSetup("等待认证或代理检测超时，未提交配置。请查看主机终端。"); return
        }
        guard state.phase == .connected else { return }
        guard state.environmentChannel, !state.suffixMarker.isEmpty, state.syncCode != "legacy", !state.syncCode.isEmpty, !run.install || (state.desktopChannel && state.checksProxyBeforeInstall && !state.codexCode.isEmpty) else {
            finishSetup("当前隧道版本较旧，已保留连接。请在方便时手动断开再配置。"); return
        }
        guard state.syncEndpoint == run.endpoint, endpoints[host] == run.endpoint else {
            finishSetup("SSH 登录地址发生变化，请刷新主机后重试。"); return
        }
        switch run.step {
        case .connecting:
            if state.clashDown || state.healthy == false {
                finishSetup("代理检测未通过，未写入配置。\n" + state.detail); return
            }
            if let existing = state.commands, existing != run.commands && existing != run.previous {
                syncHolds.insert(run.endpoint)
                finishSetup("已暂停自动同步。这台主机已有 \(existing.on)。如需改成 \(run.commands.on)，请核对后再次确认。")
                return
            }
            guard canSync(host,fromSetup:true) else { return }
            setupRun?.step = .syncing
            requestSync(host,fromSetup:true)
            if !self.state(for:host).syncing { finishSetup("无法提交远端配置请求。") }
        case .reviewing:
            if state.syncCode != run.review { finishSetup("检测结果已失效，请重新配置。") }
        case .syncing:
            if state.syncing { return }
            if state.reviewSources != nil {
                guard setupShown else { finishSetup(state.syncDescription); return }
                setupRun?.step = .reviewing
                setupRun?.review = state.syncCode
                return
            }
            guard state.synced else { finishSetup("代理配置未完成 · " + state.syncDescription); return }
            guard state.commands == run.commands else { finishSetup("命令名未确认，已停止后续操作。"); return }
            if syncHolds.contains(run.endpoint) { syncHolds.remove(run.endpoint) }
            defaults.removeObject(forKey:draftKey(host))
            let key = "proxyCommands."+run.endpoint
            if defaults.string(forKey:key) != run.commands.token { defaults.set(run.commands.token,forKey:key) }
            if run.follow { setSyncPreference(host, endpoint:run.endpoint, enabled:true) }
            guard run.install else {
                let summary = state.syncCode == "installed" ? "代理已配置" : "已核对并同步现有代理"
                finishSetup("\(summary) · \(mapping(host))。新终端可运行 \(run.commands.on)。",failed:false); return
            }
            if state.healthy == nil && !state.clashDown && Date().timeIntervalSince(run.started) < 180 { return }
            guard canSync(host,fromSetup:true) else { finishSetup("代理已配置，检测未通过，暂未安装 Codex。"); return }
            setupRun?.step = .installing
            requestCodex(host,fromSetup:true)
            if !self.state(for:host).codexBusy { finishSetup("代理已配置，无法提交 Codex 安装请求。") }
        case .installing:
            if state.codexBusy { return }
            if state.needsLogin || state.authUnknown {
                finishSetup(state.codexDescription + "。请在「③ 配置 Codex」中继续。")
                if setupShown { nextCodexHost = host; setupShown = false }
                return
            }
            let checked = desktopState(host)
            finishSetup("代理已配置 · \(mapping(host))\n" + checked.codexDescription,failed:!checked.codexOK)
        }
    }
    @Published var addingSSH = false
    @Published var hostEditor: HostEditRequest?
    @Published private(set) var presentation: HostDisplay
    @Published var endpoints: [String:String] = [:]
    @Published var lastUsed: [String:Date] = [:]
    private let defaults: UserDefaults
    private let store: TunnelStore

    init(defaults: UserDefaults = .standard, store: TunnelStore = TunnelStore()) {
        self.defaults = defaults
        self.store = store
        notices = defaults.object(forKey:"notifyConnections") as? Bool ?? true
        notificationSound = defaults.bool(forKey:"notificationSound")
        if let data=defaults.data(forKey:"gpuMonitor.v1"), let saved=try? JSONDecoder().decode(GPUOptions.self,from:data),
           [2,3,5,10,30].contains(saved.foreground), [0,30,60,120,300].contains(saved.background) {
            gpuOptions=saved
        }
        syncHolds = Set(defaults.stringArray(forKey:"pendingProxyConfirmations") ?? [])
        syncTargets = defaults.dictionary(forKey:"fylSyncEndpointsV1") as? [String:String] ?? [:]
        defaultOverride = ProxyPort.parse(String(defaults.integer(forKey:"defaultRemotePort")))
        presentation = HostDisplay.load(defaults)
    }

    var orderedHosts: [String] {
        hosts.sorted { (lastUsed[$0] ?? .distantPast) > (lastUsed[$1] ?? .distantPast) }
    }
    var visibleHosts: [String] { orderedHosts.filter { presentation.shows($0) } }
    var connectedHosts: [String] { orderedHosts.filter { states[$0]?.phase == .connected } }

    // The lists are already in last-success order. Pick only when opening a
    // sheet, so a background connection cannot change a form being edited.
    private func defaultConfigHost(in candidates: [String]) -> String? {
        candidates.first { lastUsed[$0] != nil }
            ?? candidates.first { state(for: $0).phase == .connected }
            ?? candidates.first(where: selected.contains)
            ?? candidates.first
    }

    @Published private(set) var defaultOverride: Int?
    @Published var portDraft = ""
    var defaultPort: Int? { defaultOverride ?? remotePort }
    var invalidDefault: Bool {
        !portDraft.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty && ProxyPort.parse(portDraft) == nil
    }
    func saveDefault() {
        guard !switchingClash else { message = "正在切换本机端口，请稍后再试。"; return }
        guard !invalidDefault else { return }
        defaultOverride = ProxyPort.parse(portDraft)
        defaults.set(defaultOverride,forKey:"defaultRemotePort")
        portDraft = defaultOverride.map(String.init) ?? ""
    }
    func configuredPort(_ host: String) -> Int? {
        guard let port = presentation.ports?[host.lowercased()], (1...65535).contains(port) else { return defaultPort }
        return port
    }
    func currentPort(_ host: String) -> Int? {
        guard let state = states[host], state.active else { return configuredPort(host) }
        return state.sessionPort
    }
    func mapping(_ host: String) -> String {
        let local = states[host]?.sessionLocalPort ?? clashPort
        return ProxyPort.label(currentPort(host)) + " → " + ProxyPort.label(local)
    }
    func proxyAddress(_ host: String) -> String {
        guard let port = currentPort(host) else { return "" }
        return "http://127.0.0.1:\(port)"
    }
    func name(_ host: String) -> String { presentation.name(host) }
    func identifiedName(_ host: String) -> String {
        name(host) == host ? host : "\(name(host))（\(host)）"
    }
    func hostInfo(_ host: String) -> String {
        [identifiedName(host), endpoints[host]].compactMap { $0 }.joined(separator:"\n")
    }
    private func optOutKey(_ host:String) -> String {
        "fylSyncOptOut." + host.lowercased()
    }
    private func setSyncPreference(_ host:String, endpoint:String, enabled:Bool) {
        let alias = host.lowercased()
        let target = enabled ? endpoint : nil
        if syncTargets[alias] != target { syncTargets[alias] = target }
        let key = optOutKey(host)
        if enabled { defaults.removeObject(forKey:key) }
        else { defaults.set(endpoint, forKey:key) }
    }
    func saveSyncEdits(_ targets:[String:String]) {
        for host in hosts {
            let alias = host.lowercased()
            guard targets[alias] != syncTargets[alias], let endpoint = endpoints[host] else { continue }
            setSyncPreference(host, endpoint:endpoint, enabled:targets[alias] == endpoint)
        }
    }
    func syncEnabled(_ host:String) -> Bool {
        guard let endpoint = endpoints[host] else { return false }
        return syncTargets[host.lowercased()] == endpoint
    }
    func canSync(_ host:String, restore:Bool = false, fromSetup:Bool = false) -> Bool {
        guard !switchingClash else { return false }
        let state = state(for:host)
        guard !quitting, !reading, clearing?.host != host, fromSetup || setupRun?.host != host, restore || fromSetup || !syncHeld(host), state.syncCode != "legacy",
              state.phase == .connected, !state.syncCode.isEmpty, !state.syncing, !state.codexBusy,
              state.syncEndpoint == endpoints[host], !state.syncEndpoint.isEmpty else { return false }
        return restore || (state.healthy == true && !state.clashDown && currentPort(host) == configuredPort(host))
    }
    func requestSync(_ host:String, restore:Bool = false, fromSetup:Bool = false, approval:String? = nil) {
        guard canSync(host,restore:restore,fromSetup:fromSetup), let endpoint = endpoints[host], let port = currentPort(host) else { return }
        do {
            if restore { syncTargets.removeValue(forKey:host.lowercased()) }
            try store.requestConfig(host,endpoint:endpoint,port:port,session:state(for:host).sessionID,restore:restore,
                                    commands:fromSetup ? setupRun?.commands : nil,approval:approval)
            states[host]?.syncCode = "pending"
        } catch {
            states[host]?.syncCode = "error"
            message = "无法提交 \(name(host)) 的配置请求，请检查隧道和本地权限。"
        }
    }
    func showCodex(_ host:String? = nil) {
        copiedLogin = ""
        codexHost = host ?? defaultConfigHost(in: visibleHosts.filter { states[$0]?.phase == .connected }) ?? ""
        codexPanel = true
    }
    struct RepairRequest: Identifiable {
        let id = UUID()
        let host:String
        let endpoint:String
        let session:String
        let port:Int
        let reason:String
    }
    @Published var pendingRepair:RepairRequest?
    func repairRequest(_ host:String) -> RepairRequest? {
        let state=state(for:host)
        guard host == codexHost, setupRun == nil, state.mayRepair, canSync(host),
              let endpoint=endpoints[host], let port=currentPort(host) else { return nil }
        return RepairRequest(host:host,endpoint:endpoint,session:state.sessionID,port:port,reason:state.codexCode)
    }
    func confirmRepair(_ choice:RepairRequest) {
        guard !switchingClash else { message = "正在切换本机端口，请稍后再试。"; return }
        guard let now = repairRequest(choice.host), now.endpoint == choice.endpoint, now.session == choice.session,
              now.reason == choice.reason, now.port == choice.port else {
            message = "主机或连接已变化，请重新确认修复。"
            return
        }
        do {
            try store.requestConfig(choice.host,endpoint:choice.endpoint,port:choice.port,session:choice.session,
                                    restore:false,codex:true,repair:true)
            states[choice.host]?.codexCode = "pending"
        } catch { message = "未提交修复，请重新验证主机状态。" }
    }
    func requestCodex(_ target:String? = nil, fromSetup:Bool = false) {
        let host = target ?? codexHost
        guard canSync(host,fromSetup:fromSetup), state(for:host).canUseInstaller,
              let endpoint = endpoints[host], let port = currentPort(host) else { return }
        do {
            try store.requestConfig(host,endpoint:endpoint,port:port,session:state(for:host).sessionID,restore:false,codex:true)
            states[host]?.codexCode = "pending"
        } catch {
            states[host]?.codexCode = "error"
            message = "无法提交 Codex 安装请求，请检查连接状态。"
        }
    }
    // A user-initiated port change belongs to one alias, account and session.
    // Never infer a restart from a saved preference on app startup.
    private struct PortMove {
        let oldSession:String
        let endpoint:String
        let port:Int
        let expectedCommands:ProxyCommands?
        let syncOnce:Bool
        let started = Date()
        var newSession:String?
    }
    @Published private var portMoves:[String:PortMove] = [:]
    func offerPortSync(_ host:String) -> Bool {
        guard let endpoint = endpoints[host], !syncHeld(host), state(for:host).commands != nil else { return false }
        return defaults.string(forKey:optOutKey(host)) != endpoint
    }
    func movingPort(_ host:String) -> Bool { portMoves[host] != nil }
    func waitingToReconnect(_ host:String) -> Bool {
        if switchingHost == host && (startedRoute == nil || states[host]?.phase == .queued) { return true }
        guard let move = portMoves[host] else { return false }
        return move.newSession == nil
    }
    var portMoveLabel:String? {
        guard let host = orderedHosts.first(where:movingPort), let move = portMoves[host] else { return nil }
        let phase = move.newSession == nil ? "等待旧隧道关闭" :
            (state(for:host).phase == .connected ? "正在验证端口与同步状态" : "正在重连")
        return "\(name(host)) · \(phase) · \(move.port)"
    }
    func portBlocker(_ host:String) -> String? {
        if switchingClash { return "本机端口切换中，请稍后再试。" }
        let state = state(for:host)
        if movingPort(host) { return "端口切换中，请稍候。" }
        if state.active && state.phase != .connected { return "连接状态正在变化，请稍后再改端口。" }
        guard state.phase == .connected else { return nil }
        if state.syncing || state.codexBusy || desktopState(host).codexBusy ||
           setupRun?.host == host || keySetupHost == host { return "正在配置或验证，请完成后再改端口。" }
        if reading || launching || clashPort == nil || clashReachable == false { return "请等待主机和 Clash 就绪后再试。" }
        guard let endpoint = endpoints[host], !endpoint.isEmpty, !state.sessionID.isEmpty,
              state.syncEndpoint.isEmpty || state.syncEndpoint == endpoint else { return "请核对 SSH 登录地址并刷新列表。" }
        return nil
    }

    func savePortChanges(_ draft:HostDisplay, hosts targets:[String], syncOnce:Bool = false) {
        guard !switchingClash else { message = "正在切换本机端口，请稍后再试。"; return }
        message = nil
        let changed = targets.filter { host in
            let port = draft.ports?[host.lowercased()] ?? defaultPort
            return port != nil && port != state(for:host).sessionPort && state(for:host).phase == .connected
        }
        applyDisplay(draft)
        for host in changed {
            if let reason = portBlocker(host) {
                message = "\(name(host)) · 已保存，未重连。" + reason
                continue
            }
            let old = state(for:host)
            guard let endpoint = endpoints[host], let port = configuredPort(host), old.sessionPort != port else { continue }
            do {
                try store.stopForPortChange(host, session:old.sessionID, endpoint:endpoint, port:port)
                portMoves[host] = PortMove(oldSession:old.sessionID, endpoint:endpoint, port:port,
                    expectedCommands:old.commands, syncOnce:syncOnce && old.commands != nil)
                states[host] = store.display(for:host)
            } catch {
                message = "\(name(host)) · 端口已保存，旧连接未能安全切换。请检查连接状态后重试。"
            }
        }
    }

    // Called by the existing one-second refresh. A stop marker alone does not
    // prove the old remote listener is gone. Respect the guard's cleanup delay.
    private func advancePortMoves() {
        guard !reading, !launching, !portMoves.isEmpty else { return }
        var restart:[String] = []
        for (host,move) in portMoves {
            let state = state(for:host)
            func end(_ reason:String? = nil) {
                portMoves.removeValue(forKey:host)
                if let reason { message = "\(name(host)) · " + reason }
            }
            guard hosts.contains(host), endpoints[host] == move.endpoint, configuredPort(host) == move.port else {
                end("主机或目标端口已变化，已取消切换。"); continue
            }
            guard Date().timeIntervalSince(move.started) < (move.newSession == nil ? 100 : 300) else {
                end("端口切换超时，请检查隧道和远端同步状态。"); continue
            }
            if let session = move.newSession {
                guard state.active, state.phase != .disconnecting else {
                    end("新端口未连接，请检查端口占用、权限或 SSH 认证。"); continue
                }
                guard state.sessionID == session, state.sessionPort == move.port else { end(); continue }
                guard state.phase == .connected else { continue }
                guard state.syncEndpoint == move.endpoint else { end("登录地址未确认，未同步。"); continue }
                if state.synced { end(); continue }
                if state.clashDown || state.healthy == false {
                    end("新端口检测未通过，暂未同步。请检查 Clash 和主机连接。"); continue
                }
                if state.syncing { continue }
                guard syncEnabled(host) || move.syncOnce else { end("已重连，自动同步未开启。"); continue }
                guard !syncHeld(host) else { end("同步已暂停，请在第 2 步确认命令。"); continue }
                guard state.syncCode == "ready" else { end(state.syncDescription); continue }
                guard let commands = state.commands else { end("请先在第 2 步配置代理。"); continue }
                if let old = move.expectedCommands, old != commands {
                    syncHolds.insert(move.endpoint)
                    end("命令名称已变化，请在第 2 步确认。")
                }
            } else {
                if state.phase == .disconnecting && state.sessionID == move.oldSession { continue }
                guard state.phase == .stopped, store.stoppedForPortChange(host, session:move.oldSession) else {
                    end("原连接已变化，已取消自动重连。"); continue
                }
                restart.append(host)
            }
        }
        if !restart.isEmpty {
            startConnections(to:restart, switchingPorts:true)
            for host in restart where portMoves[host]?.newSession == nil { portMoves.removeValue(forKey:host) }
        }
    }

    func autoSync() {
        guard !reading else { return }
        for host in connectedHosts where states[host]?.environmentChannel == true && setupRun?.host != host && (syncEnabled(host) || portMoves[host]?.syncOnce == true) && states[host]?.syncCode == "ready" && states[host]?.commands != nil && canSync(host) {
            guard let endpoint = endpoints[host], !syncHeld(host), setupRun?.endpoint != endpoint,
                  !(setupShown && endpoints[setupHost] == endpoint) else { continue }
            if let remembered = defaults.string(forKey:"proxyCommands."+endpoint),
               remembered != states[host]?.commands?.token {
                syncHolds.insert(endpoint)
                message = "\(name(host)) 的命令名称已变化，自动同步已暂停，请在第 2 步确认。"
                continue
            }
            requestSync(host)
        }
    }
    func applyDisplay(_ draft: HostDisplay) {
        var result = draft
        result.normalize()
        result.save(defaults)
        presentation = result
        selected.formIntersection(visibleHosts)
        if let outputHost, !result.shows(outputHost) { self.outputHost = nil }
        hostEditor = nil
        statusItem?.update()
    }
    @Published var hosts: [String] = []
    @Published var selected: Set<String> = []
    @Published var states: [String: TunnelDisplay] = [:]
    @Published var remotePort: Int?
    @Published var clashPort: Int?
    @Published var clashReachable: Bool?
    @Published var message: String?
    @Published var outputHost: String?
    @Published var outputText = ""
    @Published var reading = false
    @Published var launching = false
    @Published var canDisconnectAll = false
    @Published var keySetupHost: String?
    @Published var keySelection = 0
    @Published var keySetupTarget: KeyLoginTarget?
    @Published var keySetupSuccess: String?
    @Published var pendingIdentity:IdentityUpdate?

    private var events = ConnectionEvents()
    private var ticker: AnyCancellable?
    private let banners = BannerDelegate()
    @Published var permission: UNAuthorizationStatus = .notDetermined
    @Published var hoverGPUHost: String?
    @Published var quickGPUHost: String? {
        didSet { if hoverGPUHost != nil { hoverGPUHost = nil } }
    }
    func canViewGPU(_ host: String) -> Bool {
        gpuOptions.enabled && states[host]?.phase == .connected && presentation.shows(host) && hosts.contains(host)
    }
    func quickGPUHint(_ host: String) -> String {
        guard gpuOptions.enabled else { return "GPU 监控已关闭，可在设置中启用" }
        guard canViewGPU(host) else { return "连接后可查看 GPU" }
        return gpuData[host]?.summary(gpuOptions) ?? "查看 GPU"
    }
    func toggleQuickGPU(_ host: String) {
        guard canViewGPU(host), !gpuView else { return }
        quickGPUHost = quickGPUHost == host ? nil : host
        if gpuData[host]?.supportsJobs == true { refreshGPU() }
    }
    func showAllGPUs() {
        quickGPUHost = nil
        gpuView = true
    }
    func gpuLogin(_ host:String) -> String? {
        guard let endpoint=endpoints[host], let split=endpoint.lastIndex(of:"@") else { return nil }
        let login=String(endpoint[..<split])
        return !login.isEmpty && GPUJob.safe(login) ? login : nil
    }
    func gpuOwners(_ host:String) -> [String] {
        let selected=gpuOptions.owner(for:host)
        let login=gpuLogin(host)
        let rows=gpuData[host]?.jobs.report?.rows ?? []
        var names=Set(rows.compactMap(\.owner).filter { !$0.isEmpty && $0 != "其他用户" })
        if let selected { names.insert(selected) }
        if let login {
            names.remove(login)
            return [login]+names.sorted()
        }
        return names.sorted()
    }
    func openJob(_ job:GPUJob, on host:String) {
        guard let target=job.target, let endpoint=endpoints[host], TmuxInstall.validAlias(host),
              let session=states[host], canViewGPU(host) else {
            message="无法核对主机，请重新打开 GPU 页面。"; return
        }
        guard let app=NSWorkspace.shared.urlForApplication(withBundleIdentifier:"com.mitchellh.ghostty") else {
            message="未找到 Ghostty。可右键复制 tmux 命令，在目标主机终端运行。"; return
        }
        Task { @MainActor in
            let config=await runLocal("/usr/bin/ssh",["-G","-T","-o","PermitLocalCommand=no","--",host])
            guard canViewGPU(host), gpuOptions.showJobs, let snap=gpuData[host], snap.fresh,
                  snap.session==session.sessionID, snap.channel==session.gpuChannel,
                  (gpuOptions.owner(for:host) == nil || gpuOptions.owner(for:host) == job.owner),
                  snap.jobs.report?.rows.contains(where:{$0.pid==job.pid && $0.lifetime==job.lifetime && $0.gpu==job.gpu && $0.target==target})==true,
                  store.matchesGPUHost(host,session,endpoint:endpoint),
                  let args=target.arguments(host:host,endpoint:endpoint,config:config) else {
                message="主机或进程已变化，请刷新后重试。"; return
            }
            let launch=NSWorkspace.OpenConfiguration()
            launch.createsNewApplicationInstance=true
            launch.arguments=args
            do { _ = try await NSWorkspace.shared.openApplication(at:app,configuration:launch) }
            catch { message="无法打开 Ghostty，请右键复制 tmux 命令。" }
        }
    }


    func refreshQuickGPU(_ host: String) {
        guard quickGPUHost == host, canViewGPU(host), gpuData[host]?.pending == nil else { return }
        refreshGPU(force: true, only: host)
    }
    private func scheduleGPURefresh() {
        guard mainWindow != nil else { return }
        Task { @MainActor [weak self] in self?.refreshGPU() }
    }
    @Published var gpuView=false {
        didSet {
            if gpuView { quickGPUHost=nil; hoverGPUHost=nil }
            if oldValue != gpuView { scheduleGPURefresh() }
        }
    }
    @Published var gpuDetail:String? {
        didSet { if oldValue != gpuDetail { scheduleGPURefresh() } }
    }
    @Published var gpuData:[String:GPUSnapshot]=[:]
    @Published var gpuOptions=GPUOptions() {
        didSet {
            if let data=try? JSONEncoder().encode(gpuOptions) { defaults.set(data,forKey:"gpuMonitor.v1") }
            if (!gpuOptions.enabled || !gpuOptions.showJobs) && oldValue.enabled && oldValue.showJobs {
                for (host,snap) in gpuData where snap.jobs.pending != nil {
                    if let state=states[host] { store.cancelJobs(host,state) }
                }
                gpuData=gpuData.mapValues { value in
                    var next=value; next.jobs=GPUJobState(); return next
                }
            }
            if !gpuOptions.enabled { gpuData=[:]; gpuDetail=nil; quickGPUHost=nil }
        }
    }
    var gpuTray:Bool { gpuOptions.enabled && gpuOptions.tray }
    var gpuHosts:[String] { connectedHosts.filter { presentation.shows($0) } }
    func openGPU() {
        gpuView=true
        openPanel()
        refreshGPU()
    }
    func gpuSettings() { section=3; showSettings() }
    func refreshGPU(force:Bool=false, now:Date=Date(), only:String?=nil) {
        if let host = quickGPUHost, !canViewGPU(host) { quickGPUHost = nil }
        guard !quitting, !reading, gpuOptions.enabled else { return }
        let shown=mainWindow?.isVisible == true && mainWindow?.isMiniaturized != true && !NSApp.isHidden
        let card=gpuTray && statusItem?.cardVisible==true
        var defaultInterval=shown ? (gpuView ? (gpuDetail == nil ? gpuOptions.foreground : 2) : 30) : gpuOptions.background
        if card { defaultInterval=defaultInterval>0 ? min(defaultInterval,5) : 5 }
        var updated=[String:GPUSnapshot]()
        for host in gpuHosts {
            // The popover shares this timer, request token and per-host result with the board.
            let interval = shown && quickGPUHost == host ? min(defaultInterval, gpuOptions.foreground) : defaultInterval
            let manual = force && (only == nil || only == host)
            guard let state=states[host] else { continue }
            var snap=gpuData[host] ?? GPUSnapshot(session:state.sessionID,channel:state.gpuChannel)
            if snap.session != state.sessionID || snap.channel != state.gpuChannel {
                snap=GPUSnapshot(session:state.sessionID,channel:state.gpuChannel)
            }
            if state.gpuChannel.isEmpty {
                snap.error="legacy"
                updated[host]=snap
                continue
            }
            let quick=shown && quickGPUHost==host
            let expanded=shown && gpuView && gpuDetail?.hasPrefix(host+"/")==true
            let interest:GPUInterest = quick || expanded ? .details:(shown && gpuView ? .overview:.idle)
            snap.refresh(now:now,interval:interval,background:gpuOptions.background,interest:interest,
                         showJobs:gpuOptions.showJobs,manual:manual,
                         readGPU:{ store.gpuResponse(host,state) },
                         writeGPU:{ try store.requestGPU(host,state,token:$0) },
                         readJobs:{ store.consumeJobs(host,state) },
                         writeJobs:{ try store.requestJobs(host,state,token:$0,options:$1) },
                         cancel:{ store.cancelJobs(host,state) })
            updated[host]=snap
        }
        if updated != gpuData { gpuData=updated }
        if let detail=gpuDetail, !updated.contains(where:{ host,snap in snap.devices.contains { host+"/"+$0.id==detail } }) {
            gpuDetail=nil
        }
    }


    @Published var section = 0
    @Published var permissionBusy = false
    @Published var permissionNote = ""
    @Published var alertsQuiet = false
    @Published var systemSound: UNNotificationSetting = .notSupported
    @Published var notices: Bool {
        didSet {
            defaults.set(notices, forKey: "notifyConnections")
            permissionNote = ""
        }
    }
    @Published private(set) var notificationSound: Bool

    func setNotificationSound(_ enabled: Bool) {
        guard enabled != notificationSound else { return }
        notificationSound = enabled
        defaults.set(enabled, forKey: "notificationSound")
        permissionNote = ""
        // Only an explicit user action should trigger a preview, never launch or reload.
        if enabled && notices && permission == .authorized { testNotification(preview: true) }
    }
    @Published var loginStatus: SMAppService.Status = .notRegistered
    @Published var loginError: String?
    private(set) var mainWindow: NSWindow?

    @Published var systemLogin:Bool?
    private var loginLookup:Task<Void,Never>?

    func refreshLogin(opening:Bool=false) {
        let actual = SMAppService.mainApp.status
        if actual != loginStatus { loginError = nil; loginStatus = actual }
        loginLookup?.cancel()
        guard actual == .notFound else { systemLogin=nil; return }
        guard opening || settingsWindow?.isVisible == true else { return }
        loginLookup=Task { @MainActor [weak self] in
            let value=await Task.detached(priority:.utility) { LoginItem.registered(Bundle.main.bundleURL) }.value
            guard !Task.isCancelled, self?.loginStatus == .notFound else { return }
            self?.systemLogin=value
        }
    }

    func setLogin(_ enabled: Bool) {
        loginError = nil
        do { try LoginItem.set(enabled) }
        catch { loginError = error.localizedDescription }
        refreshLogin()
    }

    func checkAvailable() {
        requestChecks(hosts.filter { state(for:$0).canProbe })
    }

    func openPanel() {
        statusItem?.dismiss()
        if mainWindow == nil {
            let window = NSWindow(contentRect: NSRect(x:0, y:0, width:924, height:580),
                styleMask:[.titled,.closable,.resizable], backing:.buffered, defer:false)
            window.title = "服务器代理"
            window.isReleasedWhenClosed = false
            mainWindow = window
            let content = NSHostingView(rootView: ProxyPanel(model:self))
            window.contentView = content
            window.setContentSize(NSSize(width:924,height:580))
            window.center()
        }
        refresh(forceClash:true)
        mainWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps:true)
        if gpuView { refreshGPU() }
    }

    var statusItem: TrayController?
    private var settingsWindow: NSWindow?
    private var activation: AnyCancellable?

    private var lifetime: PanelLifetime?
    private var quitting = false

    private func ensureLifetime() throws {
        if lifetime?.child.isRunning == true { return }
        guard let executable = Bundle.main.url(forAuxiliaryExecutable:"ServerProxyWatch") else {
            throw CocoaError(.fileNoSuchFile)
        }
        lifetime = try PanelLifetime(store:store, executable:executable)
    }

    func beginQuit(_ app: NSApplication) -> NSApplication.TerminateReply {
        if switchingClash { cancelClashSwitch() }
        guard !quitting else { return .terminateLater }
        quitting = true
        portMoves.removeAll()
        setupRun = nil
        codeFolders?.close()
        let sessions: [URL]
        do { sessions = try store.stopForExit() }
        catch {
            quitting = false
            message = "未能向所有隧道发送断开请求，请检查权限后重试退出。"
            openPanel()
            return .terminateCancel
        }
        ticker?.cancel()
        guard !sessions.isEmpty else { return .terminateNow }
        let deadline = ProcessInfo.processInfo.systemUptime + 8
        let timer = Timer(timeInterval:0.15, repeats:true) { timer in
            if ProcessInfo.processInfo.systemUptime < deadline &&
                sessions.contains(where: { StateRecord(file:$0)?.pendingExit == true }) { return }
            timer.invalidate()
            MainActor.assumeIsolated { app.reply(toApplicationShouldTerminate:true) }
        }
        RunLoop.main.add(timer, forMode:.common)
        RunLoop.main.add(timer, forMode:.modalPanel)
        return .terminateLater
    }

    func startMonitoring() {
        guard ticker == nil else { refresh(forceClash: true); return }
        do { try ensureLifetime() } catch { message = "无法启动退出保护，请检查应用组件。" }
        UNUserNotificationCenter.current().delegate = banners
        statusItem = TrayController(model: self)
        refreshLogin()
        ticker = Timer.publish(every: 1, on: .main, in: .common).autoconnect()
            .sink { [weak self] _ in self?.refresh() }
        activation = NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)
            .sink { [weak self] _ in Task { @MainActor in self?.refreshLogin(); await self?.readPermission() } }
        loadHosts()
        Task { await readPermission() }
    }

    func showSettings() {
        if settingsWindow?.isVisible != true { portDraft = defaultOverride.map(String.init) ?? "" }
        statusItem?.dismiss()
        refreshLogin(opening:true)
        if settingsWindow == nil {
            let window = NSWindow(contentRect: NSRect(x:0,y:0,width:520,height:460),
                styleMask:[.titled,.closable], backing:.buffered, defer:false)
            window.title = "服务器代理设置"
            window.isReleasedWhenClosed = false
            window.contentViewController = NSHostingController(rootView: Preferences(model:self))
            window.center()
            settingsWindow = window
        }
        NSApp.activate(ignoringOtherApps: true)
        settingsWindow?.makeKeyAndOrderFront(nil)
        Task { await readPermission() }
    }

    var allowed: Bool { permission == .authorized || permission == .provisional }
    var permissionTitle: String {
        if permissionBusy { return "等待系统确认…" }
        if !notices { return "已在应用中关闭" }
        if allowed { return alertsQuiet ? "已允许，横幅未开启" : "已允许" }
        return permission == .denied ? "系统已关闭通知" : "等待授权"
    }

    var soundUnavailable: Bool {
        notices && notificationSound && permission == .authorized && systemSound != .enabled
    }
    var needsSoundPermission: Bool { soundUnavailable && systemSound == .notSupported }
    var soundTitle: String {
        if !notices || !notificationSound { return "已在应用中关闭" }
        if permission == .provisional { return "静默通知" }
        guard permission == .authorized else { return permission == .denied ? "系统通知已关闭" : "等待授权" }
        switch systemSound {
        case .enabled: return "已允许"
        case .disabled: return "系统未开启"
        default: return "未获声音授权"
        }
    }
    var notificationHint: String {
        if !permissionNote.isEmpty { return permissionNote }
        if !notices { return "开启连接通知后，可测试通知和声音。" }
        if permission == .denied { return "请在系统通知设置中允许「服务器代理」发送通知。" }
        if permission == .notDetermined { return "点「申请授权」以允许系统显示通知和播放声音。" }
        if needsSoundPermission { return "请点「申请声音权限」，再检查系统通知设置中的「播放通知的声音」。" }
        if soundUnavailable { return "请点「打开系统通知设置」，开启「服务器代理」的「播放通知的声音」。" }
        if permission == .provisional { return "系统当前以静默方式投递通知，请在系统通知设置中启用提醒。" }
        return notificationSound ? "点「发送测试通知」试听系统提示音。屏幕共享或专注模式可能会将通知静音。" : "打开「播放通知声音」时会发一条测试通知。"
    }

    func readPermission() async {
        let s = await UNUserNotificationCenter.current().notificationSettings()
        if permission != s.authorizationStatus || systemSound != s.soundSetting ||
            alertsQuiet != (s.alertSetting != .enabled) { permissionNote = "" }
        permission = s.authorizationStatus
        alertsQuiet = s.alertSetting != .enabled
        systemSound = s.soundSetting
    }

    func requestPermission() async {
        guard notices, !permissionBusy else { return }
        permissionBusy = true
        defer { permissionBusy = false }
        permissionNote = ""
        await readPermission()
        // A legacy installation may have banner authorization without sound.
        guard notices, permission == .notDetermined || needsSoundPermission else { return }
        do {
            _ = try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
            await readPermission()
            if notices && notificationSound && permission == .authorized && systemSound == .enabled {
                await sendTest(preview: true)
            }
        } catch {
            await readPermission()
            let e = error as NSError
            permissionNote = "系统未完成授权，可重试或打开通知设置。\(e.domain) \(e.code)"
        }
    }

    func openSystemNotifications() {
        let base = "x-apple.systempreferences:com.apple.preference.notifications"
        if let url = URL(string: base + "?id=" + (Bundle.main.bundleIdentifier ?? "")),
           !NSWorkspace.shared.open(url), let fallback = URL(string: base) { NSWorkspace.shared.open(fallback) }
    }

    enum NoticeKind { case connection, test, preview }

    func testNotification(preview: Bool = false) {
        Task { await sendTest(preview: preview) }
    }

    @discardableResult
    func sendTest(preview: Bool = false) async -> Bool {
        await submitNotice("服务器代理", preview ? "通知声音试听" : "这是一条测试通知",
                           kind: preview ? .preview : .test)
    }

    func notificationContent(_ host: String, _ event: String, kind: NoticeKind) -> UNNotificationContent? {
        guard notices && allowed else { return nil }
        let audible = notificationSound && permission == .authorized && systemSound == .enabled
        guard kind != .preview || audible else { return nil }
        let content = UNMutableNotificationContent()
        content.title = kind == .connection ? identifiedName(host) : host
        content.body = event
        content.threadIdentifier = host
        if audible { content.sound = .default }
        return content
    }

    private func notify(_ host: String, _ event: String) {
        guard notices else { return }
        Task { await submitNotice(host, event, kind: .connection) }
    }

    @discardableResult
    private func submitNotice(_ host: String, _ event: String, kind: NoticeKind) async -> Bool {
        await readPermission()
        guard let content = notificationContent(host, event, kind: kind) else { return false }
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        do {
            try await UNUserNotificationCenter.current().add(request)
            if kind != .connection && notices && !soundUnavailable && permission == .authorized &&
                (content.sound != nil) == notificationSound {
                permissionNote = content.sound == nil ? "已提交静音测试通知。" : "已提交带声音的测试通知。屏幕共享、专注模式和静音会影响播放。"
            }
            return true
        } catch {
            await readPermission()
            let e = error as NSError
            permissionNote = "通知未送达。\(e.domain) \(e.code)"
            return false
        }
    }

    var menuHosts: [String] {
        orderedHosts.filter { state(for: $0).priority > 0 && (presentation.shows($0) || state(for:$0).active) }
    }
    var primary: TunnelDisplay {
        menuHosts.map { state(for:$0) }.max { $0.priority < $1.priority } ?? TunnelDisplay(phase:.idle)
    }
    var menuLabel: String { primary.title }
    private var checkingClash = false
    private var lastClashCheck = Date.distantPast

    func state(for host: String) -> TunnelDisplay {
        var state = states[host] ?? TunnelDisplay(phase: .idle)
        if clashReachable == false && state.phase == .connected && (state.sessionLocalPort == nil || state.sessionLocalPort == clashPort) {
            state.clashDown = true
            state.detail = "SSH 已连接 · 等待 Clash 恢复"
        }
        return state
    }
    var targets: [String] {
        visibleHosts.filter { selected.contains($0) && canConnect($0) }
    }
    func canConnect(_ host: String) -> Bool { !switchingClash && !movingPort(host) && !state(for: host).active && host != keySetupHost }
    var hasPending: Bool { states.values.contains { $0.phase == .connecting || $0.phase == .queued } }
    var canLaunch: Bool { !targets.isEmpty && !launching }

    func loadHosts(setupHost:String? = nil, install:Bool = true) {
        guard !switchingClash else { message = "正在切换本机端口，请稍后再试。"; return }
        guard !reading else { return }
        guard let shell = Bundle.main.url(forResource: "proxy_tunnel_fyl", withExtension: "sh") else {
            message = "App 缺少隧道脚本。"
            return
        }
        reading = true
        message = nil
        Task {
            let result = await runLocal("/bin/bash", [shell.path, "--inspect"])
            defer { reading = false }
            let lines = result.output.split(whereSeparator: \.isNewline)
            let ports = lines.first?.split(separator: "\t").compactMap { Int($0) } ?? []
            guard result.code == 0, ports.count == 2 else {
                message = "读取 SSH 配置失败。请检查 ~/.ssh/config。"
                return
            }
            remotePort = ports[0]
            loadClash(ports[1])
            hosts = lines.dropFirst().map(String.init)
            selected.formIntersection(visibleHosts)
            lastUsed = hosts.reduce(into:[:]) { $0[$1] = store.lastUse(for:$1) }
            var resolved = [String:String]()
            refresh(forceClash: true)
            // Resolve the effective OpenSSH settings on reload only, never on a health tick.
            for host in hosts {
                let config = await runLocal("/usr/bin/ssh", ["-G","-N","-T","--",host])
                if config.code == 0, let address = SSHAddress(config:config.output) {
                    resolved[host] = address.endpoint
                }
            }
            endpoints = resolved
            if let target = setupHost, visibleHosts.contains(target) {
                // Let the new SSH sheet finish its dismissal before presenting setup.
                DispatchQueue.main.asyncAfter(deadline:.now()+0.35) { self.showSetup(target,install:install) }
            }
        }
    }

    func refresh(forceClash: Bool = false) {
        guard !quitting else { return }
        if let lifetime, !lifetime.child.isRunning { try? ensureLifetime() }
        defer { statusItem?.update() }
        let currentStates = Dictionary(uniqueKeysWithValues: hosts.map { ($0, store.display(for: $0)) })
        if currentStates != states {
            for (host, state) in currentStates {
                if state.phase == .connected, states[host]?.phase != .connected,
                   let date = store.lastUse(for:host), date != lastUsed[host] { lastUsed[host] = date }
                if let event = events.change(host: host, to: state.phase) { notify(host, event) }
            }
            for (host,state) in currentStates where state.syncCode == "restored" && states[host]?.syncCode != "restored" {
                guard !state.syncEndpoint.isEmpty, state.syncEndpoint == endpoints[host] else { continue }
                let endpoint = state.syncEndpoint
                syncTargets = syncTargets.filter { $0.value != endpoint }
                syncHolds.remove(endpoint)
                defaults.removeObject(forKey:"proxyCommands."+endpoint)
                legacyChecks.removeValue(forKey:host)
            }
            states = currentStates
        }
        refreshGPU()
        finishClearIfNeeded()
        advanceSetup()
        advancePortMoves()
        autoSync()
        discoverClash()
        let canStop = switchingClash || !portMoves.isEmpty || currentStates.values.contains { $0.phase.canRequestStop } || store.hasDisconnectableTunnels
        if canStop != canDisconnectAll { canDisconnectAll = canStop }
        if let outputHost {
            let currentOutput = store.output(for: outputHost)
            if currentOutput != outputText { outputText = currentOutput }
        }
        guard let port = clashPort, !checkingClash,
              forceClash || Date().timeIntervalSince(lastClashCheck) >= 2 else { return }
        lastClashCheck = Date()
        checkingClash = true
        Task {
            let reachable = await LocalClashProbe.reachable(port: port)
            if clashPort == port { clashReachable = reachable }
            checkingClash = false
            statusItem?.update()
        }
    }

    func connect() {
        startConnections(to: targets)
    }

    func connect(host: String) {
        guard hosts.contains(host), presentation.shows(host), canConnect(host) else { return }
        startConnections(to: [host])
    }

    private func startConnections(to requestedHosts: [String], switchingPorts:Bool = false, route:(remote:Int,local:Int)? = nil, automatic:Bool = false) {
        guard !switchingClash || route != nil else { return }
        guard !quitting, !launching, !requestedHosts.isEmpty else { return }
        guard let shell = Bundle.main.url(forResource: "proxy_tunnel_fyl", withExtension: "sh"),
              let askpass = Bundle.main.url(forAuxiliaryExecutable: "ServerProxyAskpass") else {
            message = "App 缺少 SSH 组件。"
            return
        }
        do { try ensureLifetime() } catch { message = "无法启动退出保护，已暂停新连接。"; return }
        if !switchingPorts { message = nil }
        launching = true
        defer { launching = false; if !switchingPorts { refresh() } }
        for host in requestedHosts where !store.display(for: host).active {
            do {
                guard let port = route?.remote ?? configuredPort(host), let local = route?.local ?? clashPort else {
                    message = "无法确认 \(host) 的端口，请检查配置。"
                    continue
                }
                let status = try store.prepare(host, remotePort: port, localPort:local)
                if route != nil, let endpoint = endpoints[host] {
                    startedRoute = ClashRoute(host:host,endpoint:endpoint,
                            session:status.appendingPathExtension("stop").lastPathComponent,remote:port,local:local)
                }
                do {
                    try lifetime?.track(status)
                    try startBackgroundTunnel(shell: shell, askpass: askpass, host: host, status: status,
                                              lock: store.askpassLock, remotePort: port, localPort:local, automatic:automatic)
                } catch {
                    store.failIfQueued(status)
                    throw error
                }
                if switchingPorts {
                    portMoves[host]?.newSession = status.appendingPathExtension("stop").lastPathComponent
                    states[host] = store.display(for:host)
                }
                selected.remove(host)
            } catch {
                message = "无法为 \(host) 启动后台 SSH。"
            }
        }
    }

    func check(_ host:String) { requestChecks([host]) }

    private func requestChecks(_ targets:[String]) {
        guard !targets.isEmpty else { return }
        for host in targets {
            do { try store.check(host) }
            catch { message = "无法请求检测，请检查本机状态目录的权限。" }
        }
        refresh()
    }

    @Published private(set) var openingCode = Set<String>()

    @Published var codeFolders:RemoteFolders?
    func openVSCode(_ host:String) {
        guard hosts.contains(host), !openingCode.contains(host),
              VSCodeRemote.arguments(for:host) != nil else { return }
        openPanel()
        guard codeFolders == nil, mainWindow?.attachedSheet == nil else {
            mainWindow?.attachedSheet?.makeKeyAndOrderFront(nil)
            return
        }
        codeFolders=RemoteFolders(host:host,lock:store.askpassLock)
    }

    func launchVSCode(_ host:String, folder:String?=nil) {
        guard hosts.contains(host), !openingCode.contains(host) else { return }
        func failure(_ text:String) {
            openPanel()
            message = text
        }
        guard let arguments = VSCodeRemote.arguments(for:host,folder:folder) else {
            failure("无法识别 SSH 别名或文件夹，请核对远程路径。")
            return
        }
        guard let cli = VSCodeRemote.executable, FileManager.default.isExecutableFile(atPath:cli.path) else {
            failure("未找到 VS Code，请安装 Visual Studio Code 和 Remote - SSH 扩展。")
            return
        }
        openingCode.insert(host)
        // A new local editor window must not reuse a remote integrated terminal's CLI socket.
        var env = ProcessInfo.processInfo.environment
        env.removeValue(forKey:"VSCODE_IPC_HOOK_CLI")
        let process = Process()
        process.executableURL = cli
        process.arguments = arguments
        process.environment = env
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        process.terminationHandler = { [weak self] finished in
            let ok = finished.terminationStatus == 0
            Task { @MainActor in
                guard let self else { return }
                self.openingCode.remove(host)
                if !ok {
                    self.openPanel()
                    self.message = "VS Code 未能打开 \(host)，请检查 VS Code 和 Remote - SSH 扩展。"
                }
            }
        }
        do { try process.run() }
        catch {
            openingCode.remove(host)
            failure("无法启动 VS Code，请检查应用是否安装完整。")
        }
    }

    func showOutput(_ host: String) {
        gpuView=false
        outputText = store.output(for: host)
        outputHost = host
    }

    func prepareKeySetup(_ host: String) {
        guard !switchingClash else { message = "正在切换本机端口，请稍后再试。"; return }
        guard keySetupHost == nil, keySetupTarget == nil, pendingIdentity == nil, hosts.contains(host) else { return }
        message = nil
        keySetupSuccess = nil
        keySetupHost = host
        Task {
            defer { keySetupHost = nil }
            let config = await runLocal("/usr/bin/ssh", ["-G", "-N", "-T", "--", host])
            guard config.code == 0 else {
                message = "无法读取 \(host) 的 SSH 配置。"
                return
            }
            let keys = await LocalSSHKey.available(config: config.output)
            guard !keys.isEmpty else {
                message = "未找到可用的 Ed25519 或 RSA 密钥对。请检查公钥（.pub）和同名私钥是否齐全。"
                return
            }
            guard let target = KeyLoginTarget(host: host, config: config.output, keys: keys) else {
                message = "请检查 \(host) 的登录账号、端口和允许的公钥算法。"
                return
            }
            keySelection = 0
            keySetupTarget = target
        }
    }

    private func syncVerifiedKey(_ target:KeyLoginTarget) async {
        do {
            let plan=try await IdentityUpdate.prepare(target,home:FileManager.default.homeDirectoryForCurrentUser)
            if plan.needsConfirmation {
                pendingIdentity=plan
                return
            }
            await finishIdentity(plan,confirmed:false)
        } catch {
            message="公钥已验证，未同步本机配置。"+error.localizedDescription
        }
    }

    private func finishIdentity(_ plan:IdentityUpdate,confirmed:Bool) async {
        do {
            try await plan.apply(home:FileManager.default.homeDirectoryForCurrentUser,confirmed:confirmed)
            let action=plan.unchanged ? "已有相同路径，无需改写。" : "已备份并同步密钥路径。"
            keySetupSuccess="\(plan.target.account) · \(action) 普通 SSH 已通过 \(plan.target.key.kind.title) 免密验证。"
        } catch {
            message="所选公钥已通过单独验证。"+error.localizedDescription
        }
    }

    func confirmIdentity(_ plan:IdentityUpdate) {
        guard keySetupHost == nil, hosts.contains(plan.target.host) else { return }
        keySetupHost=plan.target.host
        Task {
            defer { keySetupHost=nil }
            await finishIdentity(plan,confirmed:true)
        }
    }

    func configureKeyLogin(_ target: KeyLoginTarget) {
        guard keySetupHost == nil, keySetupTarget?.id == target.id else { return }
        keySetupTarget = nil
        message = nil
        keySetupHost = target.host
        Task {
            defer { keySetupHost = nil }
            guard await LocalSSHKey.read(target.key.publicKey) == target.key else {
                message = "本机密钥已变动，请重新选择。"
                return
            }
            let initial = await verifyKeyLogin(target)
            if initial.code == -1 {
                message = initial.output
                return
            }
            if initial.code == 0 {
                await syncVerifiedKey(target)
                return
            }
            guard let askpass = Bundle.main.url(forAuxiliaryExecutable: "ServerProxyAskpass") else {
                message = "App 缺少 SSH 认证组件。"
                return
            }
            do {
                try FileManager.default.createDirectory(at: store.root, withIntermediateDirectories: true,
                                                        attributes: [.posixPermissions: 0o700])
            } catch {
                message = "无法创建 SSH 认证目录。"
                return
            }
            let cancel = store.root.appendingPathComponent("key-\(UUID().uuidString).auth-cancel")
            defer { try? FileManager.default.removeItem(at: cancel) }
            var env = sshEnvironment(askpass: askpass, host: target.account, lock: store.askpassLock)
            env["FYL_PROXY_AUTH_CANCEL"] = cancel.path
            env.removeValue(forKey: "FYL_PROXY_TUNNEL_STOP")
            let copy = await copyPublicKey(target, environment: env)
            if FileManager.default.fileExists(atPath: cancel.path) { return }
            let verification = await verifyKeyLogin(target)
            if verification.code == 0 {
                await syncVerifiedKey(target)
            } else {
                let detail = (copy.code == 0 ? verification.output : copy.output)
                    .split(whereSeparator: \.isNewline).suffix(3).joined(separator: "\n")
                let summary = copy.code == 0 ? "公钥已提交，密钥登录验证失败。" : "公钥登记未完成。"
                message = "\(target.account) · \(summary)\n\(detail.prefix(420))"
            }
        }
    }

    func disconnect(_ host: String) {
        if switchingHost == host { cancelClashSwitch() }
        portMoves.removeValue(forKey:host)
        message = nil
        do {
            if let session = try store.disconnect(host), switchingClash {
                userStoppedSessions.insert(session)
            }
        } catch {
            message = "\(host)：\(error.localizedDescription)"
        }
        refresh()
    }

    func disconnectAll() {
        if switchingClash { cancelClashSwitch() }
        portMoves.removeAll()
        message = nil
        let failed = store.disconnectAll()
        if failed > 0 { message = "有 \(failed) 条隧道未能断开，请重试。" }
        refresh()
    }
}

private struct SSHInputError: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

private struct SSHEntry: Equatable, Sendable {
    var alias = ""
    var address = ""
    var user = ""
    var port = "22"
    var identity = ""

    private static func matches(_ text: String, _ pattern: String) -> Bool {
        text.range(of:pattern, options:.regularExpression) != nil
    }

    fileprivate static func words(_ line: String) throws -> [String] {
        var parts = [String](), word = ""
        var quote: Character?
        var escaped = false
        for c in line {
            if escaped { word.append(c); escaped = false; continue }
            if c == "\\" && quote != "'" { escaped = true; continue }
            if let q = quote {
                if c == q { quote = nil } else { word.append(c) }
            } else if c == "\"" || c == "'" { quote = c }
            else if c == "#" && word.isEmpty { break }
            else if c.isWhitespace {
                if !word.isEmpty { parts.append(word); word = "" }
            } else { word.append(c) }
        }
        if quote != nil || escaped { throw SSHInputError("请检查引号或反斜杠。") }
        if !word.isEmpty { parts.append(word) }
        return parts
    }

    private static func endpoint(_ raw:String, into item:inout SSHEntry) throws {
        var target = raw
        if target.lowercased().hasPrefix("ssh://") {
            target.removeFirst(6)
            if target.hasSuffix("/") { target.removeLast() }
        }
        if let at = target.lastIndex(of:"@") {
            let login = String(target[..<at])
            guard !login.isEmpty, !login.contains(":"), !login.contains("@") else {
                throw SSHInputError("请只填写用户名，不要粘贴密码。")
            }
            item.user = login
            target = String(target[target.index(after:at)...])
        }
        if target.hasPrefix("["), let end = target.firstIndex(of:"]") {
            let tail = target[target.index(after:end)...]
            if !tail.isEmpty {
                guard tail.first == ":" else { throw SSHInputError("IPv6 地址格式有误。") }
                item.port = String(tail.dropFirst())
            }
            target = String(target.dropFirst().prefix(while: { $0 != "]" }))
        } else if target.filter({ $0 == ":" }).count == 1, let sep = target.firstIndex(of:":") {
            item.port = String(target[target.index(after:sep)...])
            target = String(target[..<sep])
        }
        item.address = target
    }

    private static func command(_ tokens:[String]) throws -> SSHEntry {
        var item = SSHEntry(), index = 0, target:String?
        while index < tokens.count {
            let arg = tokens[index]
            index += 1
            if arg == "--" { continue }
            if arg.hasPrefix("-") {
                let flag = String(arg.prefix(2))
                guard ["-p","-l","-i"].contains(flag) else {
                    throw SSHInputError("命令只支持 -p、-l 和 -i，请移除额外选项。")
                }
                var value = String(arg.dropFirst(2))
                if value.isEmpty {
                    guard index < tokens.count else { throw SSHInputError("请补全选项的值。") }
                    value = tokens[index]
                    index += 1
                }
                switch flag {
                case "-p": item.port = value
                case "-l": item.user = value
                default: item.identity = value
                }
            } else {
                guard target == nil else { throw SSHInputError("每行一条 SSH 地址或命令，不支持远程命令。") }
                target = arg
            }
        }
        guard let target else { throw SSHInputError("请补全 SSH 地址。") }
        try endpoint(target,into:&item)
        item.alias = item.address
        return item
    }

    static func parse(_ text:String) throws -> [SSHEntry] {
        guard text.utf8.count <= 65536 else { throw SSHInputError("输入过长，请分批添加。") }
        var items = [SSHEntry](), block:SSHEntry?
        func flush() {
            guard var b = block else { return }
            if b.address.isEmpty { b.address = String(b.alias.split(separator:" ").first ?? "") }
            if b.alias.isEmpty { b.alias = b.address }
            items.append(b)
            block = nil
        }
        for part in text.split(whereSeparator:\.isNewline) {
            let line = String(part).trimmingCharacters(in:.whitespaces)
            if line.hasPrefix("#") { continue }
            let normalized = line.replacingOccurrences(
                of:#"^([A-Za-z\p{Han}]+)\s*(?:=|：|:(?!//))\s*"#, with:"$1 ", options:.regularExpression)
            // Preserve address:port, including unbracketed IPv6.
            let key = String(normalized.prefix(while:{ !$0.isWhitespace })).lowercased()
            let fields = ["host","alias","别名","主机别名","hostname","ip","地址","主机地址","服务器地址","ip地址","address","user","username","用户名","用户","port","端口","identityfile","私钥路径","密钥路径","密钥"]
            let words = try Self.words(fields.contains(key) ? normalized : line)
            guard let first = words.first else { continue }
            if fields.contains(key) && words.count > 1 {
                let values = words.dropFirst()
                if ["host","alias","别名","主机别名"].contains(key) {
                    if block?.alias.isEmpty == false { flush() }
                    if block == nil { block = SSHEntry() }
                    block?.alias = values.joined(separator:" ")
                } else {
                    guard values.count == 1 else { throw SSHInputError("每项只填写一个值，路径有空格请加引号。") }
                    var current = block ?? SSHEntry()
                    switch key {
                    case "hostname","ip","地址","主机地址","服务器地址","ip地址","address": try endpoint(words[1],into:&current)
                    case "user","username","用户名","用户": current.user = words[1]
                    case "port","端口": current.port = words[1]
                    default: current.identity = words[1]
                    }
                    block = current
                }
            } else {
                if block != nil && first.lowercased() != "ssh" && !first.contains("@") && !first.hasPrefix("ssh://") {
                    throw SSHInputError("配置块仅支持 Host、HostName、User、Port、IdentityFile。请移除其他指令。")
                }
                flush()
                let command = ["ssh","/usr/bin/ssh"].contains(first.lowercased())
                items.append(try Self.command(command ? Array(words.dropFirst()) : words))
            }
        }
        flush()
        guard !items.isEmpty, items.count <= 50 else { throw SSHInputError("每次可添加 1 至 50 组主机。") }
        return items
    }

    var names:[String] { alias.split(separator:" ").map(String.init) }

    static func config(_ items:[SSHEntry], existing:[String]) throws -> String {
        var used = Set(existing.map { $0.lowercased() }), result = ""
        guard !items.isEmpty && items.count <= 50 else { throw SSHInputError("请填写主机信息。") }
        for (i,b) in items.enumerated() {
            let prefix = items.count == 1 ? "" : "第 \(i+1) 组 · "
            guard !b.names.isEmpty else { throw SSHInputError(prefix + "请填写别名。") }
            for name in b.names {
                guard matches(name,#"\A[A-Za-z0-9_.:][A-Za-z0-9_.:-]{0,252}\z"#) else {
                    throw SSHInputError(prefix + "别名仅支持英文、数字、点、短横线、下划线和冒号。")
                }
                guard used.insert(name.lowercased()).inserted else { throw SSHInputError(prefix + "别名 \(name) 重复，请更换。") }
            }
            var ip = in6_addr()
            let validHost = b.address.contains(":") ? inet_pton(AF_INET6,b.address,&ip) == 1 :
                matches(b.address,#"\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}\z"#)
            var ipv4 = in_addr()
            let numeric = matches(b.address,#"\A[0-9.]+\z"#) && b.address.contains(".")
            guard validHost && (!numeric || inet_pton(AF_INET,b.address,&ipv4) == 1) else { throw SSHInputError(prefix + "请填写有效的 IP 或域名。") }
            guard b.user.isEmpty || matches(b.user,#"\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\z"#) else {
                throw SSHInputError(prefix + "用户名格式有误。")
            }
            guard matches(b.port,#"\A[0-9]{1,5}\z"#), let n = Int(b.port), (1...65535).contains(n) else {
                throw SSHInputError(prefix + "端口必须在 1–65535 之间。")
            }
            result += "Host \(b.names.joined(separator:" "))\n    HostName \(b.address)\n"
            if !b.user.isEmpty { result += "    User \(b.user)\n" }
            result += "    Port \(n)\n"
            if !b.identity.isEmpty {
                guard matches(b.identity,#"\A(?:~/|/)[\p{L}\p{M}0-9_./ @()+-]+\z"#) else {
                    throw SSHInputError(prefix + "密钥路径请使用 ~/ 或 / 开头的本机路径。")
                }
                result += "    IdentityFile \"\(b.identity)\"\n"
            }
            result += "\n"
        }
        return result
    }
}

private struct SSHConfigFile {
    let home:URL
    var ssh:URL { home.appendingPathComponent(".ssh") }
    var url:URL { ssh.appendingPathComponent("config") }
    var backups:URL { home.appendingPathComponent("Library/Application Support/FylServerProxy/SSHBackups") }
    private let fm = FileManager.default

    func read() throws -> Data? {
        let fd = open(url.path,O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else {
            if errno == ENOENT { return nil }
            throw SSHInputError("无法安全读取 ~/.ssh/config，请检查链接和权限。")
        }
        let handle = FileHandle(fileDescriptor:fd,closeOnDealloc:true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd,&info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == getuid(),
              info.st_nlink == 1, info.st_mode & 0o022 == 0 else {
            throw SSHInputError("SSH 配置归属、链接或权限异常，未写入。")
        }
        return try handle.readToEnd() ?? Data()
    }

    private func exclusiveWrite(_ data:Data, _ file:URL) throws {
        let fd = open(file.path,O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW,0o600)
        guard fd >= 0 else { throw SSHInputError("无法创建安全文件，请检查目录权限。") }
        let handle = FileHandle(fileDescriptor:fd,closeOnDealloc:true)
        do {
            try handle.write(contentsOf:data)
            try handle.synchronize()
            try handle.close()
        } catch {
            try? fm.removeItem(at:file)
            throw error
        }
    }

    func replace(_ updated:Data, expecting original:Data?, backup:Bool = true,
                 preflight:((URL) async throws -> Void)? = nil) async throws {
        guard try read() == original else { throw SSHInputError("SSH 配置已变化，未覆盖其他修改。") }
        let token = UUID().uuidString
        let temp = ssh.appendingPathComponent(".serverproxy-\(token)")
        try exclusiveWrite(updated,temp)
        defer { try? fm.removeItem(at:temp) }
        try await preflight?(temp)
        if backup, let original {
            try fm.createDirectory(at:backups,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
            let file = backups.appendingPathComponent("config-\(Int(Date().timeIntervalSince1970))-\(token).bak")
            try exclusiveWrite(original,file)
            guard try Data(contentsOf:file) == original else { throw SSHInputError("备份校验失败，未修改配置。") }
        }
        guard try read() == original, try Data(contentsOf:temp) == updated else {
            throw SSHInputError("SSH 配置已变化，未覆盖其他修改。")
        }
        guard rename(temp.path,url.path) == 0 else { throw SSHInputError("无法写入 ~/.ssh/config。") }
    }
}

private enum SSHConfigWriter {
    static func save(_ items:[SSHEntry], home:URL, script:URL) async throws {
        let file = SSHConfigFile(home:home)
        let url = file.url
        try FileManager.default.createDirectory(at:file.ssh,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        let original = try file.read()
        guard let text = String(data:original ?? Data(),encoding:.utf8) else {
            throw SSHInputError("原配置不是 UTF-8，未做修改。")
        }
        let list = await runLocal("/bin/bash",[script.path,"--list-hosts",url.path])
        guard list.code == 0 else { throw SSHInputError("无法读取已有 SSH 别名。") }
        let snippet = try SSHEntry.config(items,existing:list.output.split(whereSeparator:\.isNewline).map(String.init))
        // Keep initial global options and Includes ahead of the new, specific host blocks.
        let start = text.range(of:#"(?im)^[ \t]*(?:Host|Match)(?=[ \t=])"#,options:.regularExpression)?.lowerBound ?? text.endIndex
        var header = String(text[..<start])
        if !header.isEmpty && !header.hasSuffix("\n") { header += "\n" }
        let updated = header + snippet + String(text[start...])
        try await file.replace(Data(updated.utf8),expecting:original)
    }
}

private final class SSHForm: ObservableObject {
    @Published var raw = ""
    @Published var entries = [SSHEntry()]
    @Published var index = 0
    @Published var parseError:String?
    @Published var saveError:String?
    @Published var busy = false

}

private struct NewSSHSheet: View {
    @ObservedObject var model:ProxyModel
    @StateObject private var draft = SSHForm()
    @FocusState private var rawFocused: Bool
    private var validation:String? {
        if let error = draft.parseError { return error }
        if draft.entries == [SSHEntry()] { return nil }
        do { _ = try SSHEntry.config(draft.entries,existing:model.hosts); return nil }
        catch { return error.localizedDescription }
    }
    private func parse(_ value:String) {
        draft.saveError = nil
        draft.parseError = nil
        draft.index = 0
        if value.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty { draft.entries = [SSHEntry()]; return }
        do { draft.entries = try SSHEntry.parse(value) }
        catch { draft.entries = [SSHEntry()]; draft.parseError = error.localizedDescription }
    }
    private func field(_ title:String,_ hint:String,_ key:WritableKeyPath<SSHEntry,String>) -> some View {
        HStack {
            Text(title).frame(width:76,alignment:.trailing)
            TextField(hint,text:Binding(get:{ draft.entries[min(draft.index,draft.entries.count-1)][keyPath:key] },
                set:{ draft.entries[min(draft.index,draft.entries.count-1)][keyPath:key] = $0; draft.saveError = nil }))
                .accessibilityLabel(title).textFieldStyle(.roundedBorder)
        }
    }
    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            HStack {
                Label("新建 SSH",systemImage:"1.circle").font(.title2.weight(.semibold))
                Spacer()
                Button("粘贴") { draft.raw = NSPasteboard.general.string(forType:.string) ?? "" }
                Button("清空") { draft.raw = ""; parse("") }
            }
            Text("粘贴 SSH 命令、地址或配置块，或直接填写下方字段。请勿粘贴密码或私钥。")
                .font(.callout).foregroundStyle(.secondary)
            ZStack(alignment:.topLeading) {
                TextEditor(text:$draft.raw).font(.system(.body,design:.monospaced))
                    .focused($rawFocused)
                    .scrollContentBackground(.hidden).padding(6)
                    .onChange(of:draft.raw) { value in parse(value) }
                if draft.raw.isEmpty {
                    Text("ssh -p 2222 user@server.example\nssh://user@server.example:2222")
                        .font(.system(.body,design:.monospaced)).foregroundStyle(.tertiary)
                        .padding(11).allowsHitTesting(false)
                }
            }.frame(height:92).background(Color(nsColor:.textBackgroundColor),in:RoundedRectangle(cornerRadius:9))
                .overlay(RoundedRectangle(cornerRadius:9).strokeBorder(.secondary.opacity(0.24)))
            HStack {
                Text(draft.entries.count > 1 ? "核对主机 · 共 \(draft.entries.count) 组" : "主机信息").font(.headline)
                Spacer()
                if draft.entries.count > 1 {
                    Picker("当前主机",selection:$draft.index) {
                        ForEach(draft.entries.indices,id:\.self) { i in Text("\(i+1) · \(draft.entries[i].alias)").tag(i) }
                    }.labelsHidden().frame(width:240)
                }
            }
            VStack(spacing:9) {
                field("别名","如 lab-a，多个别名用空格分隔",\.alias)
                field("地址","IP 地址或域名",\.address)
                field("用户名","留空使用 SSH 默认用户",\.user)
                field("端口","22",\.port)
                field("密钥路径","可选，如 ~/.ssh/id_ed25519",\.identity)
            }.disabled(draft.parseError != nil)
            let error = draft.saveError ?? validation
            Text(error ?? "自动备份 ~/.ssh/config。选「保存并配置」可继续设置代理端口。")
                .foregroundStyle(error == nil ? Color.secondary : Color.orange)
                .font(.callout).lineLimit(2).frame(height:34,alignment:.leading).textSelection(.enabled)
            HStack {
                Spacer()
                if draft.entries.flatMap(\.names).count == 1 {
                    Button("保存并配置…") { save(configure:true) }
                        .disabled(validation != nil || model.reading || model.setupRun != nil)
                }
                Button("取消") { model.addingSSH = false }.keyboardShortcut(.cancelAction)
                Button(draft.busy ? "正在保存…" : (draft.entries.count > 1 ? "保存全部 \(draft.entries.count) 组" : "保存")) { save() }
                    .keyboardShortcut(.return,modifiers:.command).buttonStyle(.borderedProminent)
                    .disabled(validation != nil || draft.entries == [SSHEntry()] || model.reading)
            }
        }.padding(24).frame(width:540).disabled(draft.busy).interactiveDismissDisabled(draft.busy)
        .onAppear { rawFocused = true }
        .background(SheetCloseTarget { if !draft.busy { model.addingSSH = false } })
    }
    private func save(configure:Bool = false) {
        guard !draft.busy, let shell = Bundle.main.url(forResource:"proxy_tunnel_fyl",withExtension:"sh") else {
            draft.saveError = "找不到 SSH 配置读取组件。"; return
        }
        draft.busy = true
        let data = draft.entries
        Task {
            defer { draft.busy = false }
            do {
                try await SSHConfigWriter.save(data,home:FileManager.default.homeDirectoryForCurrentUser,script:shell)
                let install = !model.proxyAfterSSH
                model.addingSSH = false
                model.keySetupSuccess = "已添加 \(data.flatMap(\.names).count) 个 SSH 别名。"
                model.loadHosts(setupHost:configure ? data.flatMap(\.names).first : nil,install:install)
            } catch { draft.saveError = error.localizedDescription }
        }
    }
}

private final class HostEditDraft: ObservableObject {
    @Published var draft: HostDisplay
    @Published var query = ""
    @Published var portTexts: [String:String]
    @Published var syncTargets: [String:String]
    @Published var syncOnce:Bool
    init(_ original: HostDisplay, targets:[String:String] = [:], syncOnce:Bool = false) {
        self.syncOnce = syncOnce
        syncTargets = targets
        draft = original
        portTexts = (original.ports ?? [:]).mapValues(String.init)
    }
    func invalid(_ host: String) -> Bool {
        let text = portTexts[host.lowercased()] ?? ""
        return !text.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty && ProxyPort.parse(text) == nil
    }
    func result(for hosts: [String]) -> HostDisplay? {
        guard !hosts.contains(where: invalid) else { return nil }
        var result = draft
        result.ports = portTexts.compactMapValues(ProxyPort.parse)
        return result
    }
}

private struct PortSheet: View {
    @ObservedObject var model: ProxyModel
    let host:String
    @StateObject private var edit: HostEditDraft
    @FocusState private var focused:Bool

    init(model:ProxyModel,host:String) {
        self.model = model
        self.host = host
        _edit = StateObject(wrappedValue:HostEditDraft(model.presentation,syncOnce:model.offerPortSync(host)))
    }
    private var key:String { host.lowercased() }
    private func save() {
        guard !edit.invalid(host), !model.movingPort(host) else { return }
        let next = ProxyPort.parse(edit.portTexts[key] ?? "") ?? model.defaultPort
        let state = model.state(for:host)
        if state.active && next != state.sessionPort && model.portBlocker(host) != nil { return }
        var settings = model.presentation
        var ports = settings.ports ?? [:]
        ports[key] = ProxyPort.parse(edit.portTexts[key] ?? "")
        settings.ports = ports
        model.savePortChanges(settings, hosts:[host], syncOnce:edit.syncOnce)
    }
    var body: some View {
        let state = model.state(for:host)
        let next = ProxyPort.parse(edit.portTexts[key] ?? "") ?? model.defaultPort
        let switching = state.active && next != state.sessionPort
        let blocker = switching ? model.portBlocker(host) : nil
        VStack(alignment:.leading,spacing:16) {
            Label("代理端口",systemImage:"arrow.left.arrow.right").font(.title2.weight(.semibold))
            VStack(alignment:.leading,spacing:4) {
                Text(verbatim:model.identifiedName(host)).font(.headline)
                Text(verbatim:model.endpoints[host] ?? host).foregroundStyle(.secondary).textSelection(.enabled)
            }.lineLimit(1).truncationMode(.middle)
            HStack(spacing:14) {
                VStack(alignment:.leading,spacing:6) {
                    Text("远程代理端口").foregroundStyle(.secondary)
                    TextField(ProxyPort.label(model.defaultPort),text:Binding(
                        get:{ edit.portTexts[key] ?? "" },set:{ edit.portTexts[key] = $0 }))
                        .focused($focused).monospacedDigit().onSubmit { save() }
                        .accessibilityLabel("远程代理端口")
                }
                Image(systemName:"arrow.right").foregroundStyle(.secondary).padding(.top,20)
                VStack(alignment:.leading,spacing:6) {
                    Text("Mac · Clash").foregroundStyle(.secondary)
                    Text(ProxyPort.label(model.clashPort)).monospacedDigit().fontWeight(.medium).frame(height:22)
                }.frame(maxWidth:.infinity,alignment:.leading)
            }.padding(14).background(Color.accentColor.opacity(0.08),in:RoundedRectangle(cornerRadius:10))
            if edit.invalid(host) {
                Text("请输入 1–65535 的整数，或留空使用默认端口。").foregroundStyle(.red)
            } else if let blocker {
                Text(blocker).foregroundStyle(.orange)
            } else if switching {
                VStack(alignment:.leading,spacing:7) {
                    Text("保存后仅重连这台主机，代理会短暂中断。").fontWeight(.medium)
                    if model.syncHeld(host) || state.commands == nil {
                        Text("请在第 2 步确认代理命令后再同步。").foregroundStyle(.secondary)
                    } else if model.syncEnabled(host) {
                        Text("检测通过后自动同步远端端口。").foregroundStyle(.secondary)
                    } else {
                        Toggle("本次同时同步远端端口",isOn:$edit.syncOnce)
                    }
                }.font(.callout)
            } else {
                Text("留空使用默认端口 " + ProxyPort.label(model.defaultPort) + "。SSH 登录端口保持不变。").foregroundStyle(.secondary)
            }
            HStack {
                Button("使用默认") { edit.portTexts[key] = ""; focused = true }
                Spacer()
                Button("取消") { model.hostEditor = nil }.keyboardShortcut(.cancelAction)
                Button(switching ? "保存并重连" : "保存") { save() }.keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
                    .disabled(edit.invalid(host) || blocker != nil || model.movingPort(host))
            }
        }
        .padding(22).frame(width:420)
        .onAppear { focused = true }
        .background(SheetCloseTarget { model.hostEditor = nil })
    }
}

private struct HostEditor: View {
    @ObservedObject var model: ProxyModel
    @StateObject private var edit: HostEditDraft
    @FocusState private var focus: String?
    private let target: String?

    init(model: ProxyModel, target: String? = nil) {
        self.model = model
        self.target = target
        _edit = StateObject(wrappedValue:HostEditDraft(model.presentation,targets:model.syncTargets))
    }

    private var matches: [String] {
        let text = edit.query.trimmingCharacters(in:.whitespacesAndNewlines)
        return model.orderedHosts.filter { host in
            text.isEmpty || model.hostInfo(host).localizedCaseInsensitiveContains(text)
                || ProxyPort.label(model.configuredPort(host)).contains(text) || ProxyPort.label(model.currentPort(host)).contains(text)
        }
    }

    var body: some View {
        let invalid = model.hosts.first(where: edit.invalid)
        let filtered = matches
        let count = model.hosts.filter { edit.draft.shows($0) }.count
        VStack(alignment:.leading,spacing:14) {
            HStack(spacing:12) {
                Image(systemName:"slider.horizontal.3").font(.title2).foregroundStyle(.tint)
                    .frame(width:38,height:38).background(Color.accentColor.opacity(0.1),in:RoundedRectangle(cornerRadius:10))
                VStack(alignment:.leading,spacing:4) {
                    Text("编辑 SSH 主机").font(.title2.weight(.semibold))
                    Text("端口留空使用 \(ProxyPort.label(model.defaultPort))，修改在线主机的端口会自动重连该主机，代理会短暂中断。")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
            HStack(spacing:10) {
                HStack(spacing:6) {
                    Image(systemName:"magnifyingglass").foregroundStyle(.secondary)
                    TextField("搜索名称、别名、地址或端口",text:$edit.query).textFieldStyle(.plain)
                    if !edit.query.isEmpty {
                        Button { edit.query = "" } label: { Image(systemName:"xmark.circle.fill") }
                            .buttonStyle(.plain).foregroundStyle(.secondary).accessibilityLabel("清除搜索")
                    }
                }
                .padding(.horizontal,10).frame(height:28)
                .background(Color.primary.opacity(0.055),in:RoundedRectangle(cornerRadius:8))
                Button("全选") { for host in filtered { edit.draft.show(host,true) } }
                    .disabled(!filtered.contains { !edit.draft.shows($0) })
                Button("全不选") { for host in filtered { edit.draft.show(host,false) } }
                    .disabled(!filtered.contains { edit.draft.shows($0) })
            }
            VStack(spacing:0) {
                HStack(spacing:12) {
                    Text("显示").frame(width:32)
                    Text("SSH 别名与登录地址").frame(maxWidth:.infinity,alignment:.leading)
                    Text("显示名称").frame(width:170,alignment:.leading)
                    Text("代理端口").frame(width:88,alignment:.leading)
                    Text("自动同步").frame(width:72)
                    Label("最近使用",systemImage:"arrow.down").frame(width:90,alignment:.trailing)
                }.font(.caption.weight(.medium)).foregroundStyle(.secondary)
                    .padding(.horizontal,14).frame(height:32).background(Color.primary.opacity(0.035))
                Divider()
                ScrollViewReader { scroll in
                    ScrollView {
                        VStack(spacing:0) {
                            if filtered.isEmpty {
                                Text("没有匹配的主机").foregroundStyle(.secondary).padding(24)
                            }
                            ForEach(filtered,id:\.self) { host in
                                entry(host).id(host)
                                if host != filtered.last { Divider().padding(.horizontal,14) }
                            }
                        }.frame(maxWidth:.infinity)
                    }
                    .frame(height: min(330, max(168, CGFloat(model.hosts.count)*57)))
                    .onAppear {
                        if let target {
                            DispatchQueue.main.async {
                                scroll.scrollTo(target,anchor:.center)
                                focus = target
                            }
                        }
                    }
                }
            }
            .background(Color(nsColor:.textBackgroundColor),in:RoundedRectangle(cornerRadius:10))
            .clipShape(RoundedRectangle(cornerRadius:10))
            .overlay(RoundedRectangle(cornerRadius:10).strokeBorder(Color.primary.opacity(0.10)))
            HStack {
                Text("显示 \(count) / \(model.hosts.count) 台").monospacedDigit()
                if let invalid {
                    Text("\(invalid) 的代理端口应为 1–65535 的整数").foregroundStyle(.red)
                        .lineLimit(1).truncationMode(.middle)
                } else if model.hosts.contains(where:{ !edit.draft.shows($0) && model.state(for:$0).active }) {
                    Text("· 隐藏不会断开连接，可从菜单栏断开").font(.caption)
                }
                Spacer()
                Button("取消") { model.hostEditor = nil }.keyboardShortcut(.cancelAction)
                Button("完成") { save() }.keyboardShortcut(.defaultAction).disabled(invalid != nil)
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(22).frame(width:844).tint(Color.accentColor)
        .background(SheetCloseTarget { model.hostEditor = nil })
    }

    private func save() {
        if let result = edit.result(for:model.hosts) {
            model.saveSyncEdits(edit.syncTargets)
            let changed = model.hosts.filter {
                result.ports?[$0.lowercased()] != model.presentation.ports?[$0.lowercased()]
            }
            model.savePortChanges(result, hosts:changed)
        }
    }

    private func entry(_ host:String) -> some View {
        HStack(spacing:12) {
            Toggle(host,isOn:Binding(get:{ edit.draft.shows(host) },set:{ edit.draft.show(host,$0) }))
                .toggleStyle(.checkbox).labelsHidden().frame(width:32)
                .accessibilityLabel("显示 \(host)")
            VStack(alignment:.leading,spacing:3) {
                Text(verbatim:host).font(.body.weight(.medium))
                Text(verbatim:model.endpoints[host] ?? "未能读取地址").font(.callout)
                    .monospacedDigit().foregroundStyle(.secondary)
            }
            .textSelection(.enabled).lineLimit(1).truncationMode(.middle)
            .frame(maxWidth:.infinity,alignment:.leading).help(model.hostInfo(host))
            TextField("使用原别名",text:Binding(
                get:{ edit.draft.names[host.lowercased()] ?? "" },
                set:{ edit.draft.names[host.lowercased()] = $0 }))
                .textFieldStyle(.roundedBorder).focused($focus,equals:host)
                .onSubmit { save() }
                .frame(width:170).accessibilityLabel("\(host) 的显示名称")
            TextField(ProxyPort.label(model.defaultPort), text:Binding(
                get:{ edit.portTexts[host.lowercased()] ?? "" },
                set:{ edit.portTexts[host.lowercased()] = $0 }))
                .textFieldStyle(.roundedBorder).monospacedDigit().focused($focus,equals:"/port/" + host)
                .onSubmit { save() }
                .frame(width:88).accessibilityLabel("\(host) 的远程代理端口")
                .overlay(RoundedRectangle(cornerRadius:5).stroke(edit.invalid(host) ? Color.red : .clear))
                .help("服务器的代理监听端口，与 SSH 登录端口无关。清空恢复默认值。")
            Toggle("自动同步",isOn:Binding(get:{
                edit.syncTargets[host.lowercased()] != nil && edit.syncTargets[host.lowercased()] == model.endpoints[host]
            },set:{ enabled in
                edit.syncTargets[host.lowercased()] = enabled ? model.endpoints[host] : nil
            }))
            .labelsHidden().toggleStyle(.switch).controlSize(.small).frame(width:72)
            .disabled(model.endpoints[host] == nil || model.state(for:host).syncing)
            .accessibilityLabel("\(host) 自动同步代理端口")
            .help("首次请用「② 配置代理」确认命令名称。以后连接时自动同步端口。")
            Group {
                if let date = model.lastUsed[host] {
                    Text(date.formatted(.relative(presentation:.numeric))).help(date.formatted(date:.numeric,time:.standard))
                } else { Text("暂无记录") }
            }.font(.caption).foregroundStyle(.secondary).lineLimit(1)
                .frame(width:90,alignment:.trailing)
        }.padding(.horizontal,14).frame(height:56)
    }
}

private struct IdentityUpdate: Identifiable, Sendable {
    let id = UUID()
    let target:KeyLoginTarget
    let original:Data
    let updated:Data
    let previous:[String]
    let identities:[String]
    let path:String
    var needsConfirmation:Bool { !previous.isEmpty && updated != original }
    var unchanged:Bool { updated == original }

    static func paths(_ output:String) -> [String] {
        output.split(whereSeparator:\.isNewline).compactMap {
            $0.hasPrefix("identityfile ") ? String($0.dropFirst("identityfile ".count)) : nil
        }
    }
    static func matches(_ config:String, _ target:KeyLoginTarget) -> Bool {
        guard let address = SSHAddress(config:config) else { return false }
        return address.user == target.user && address.hostname == target.hostname && address.port == target.port
    }
    static func resolved(_ raw:String,home:URL) -> String {
        let full = raw.hasPrefix("~/") ? home.appendingPathComponent(String(raw.dropFirst(2))).path : raw
        return full.hasPrefix("/") ? URL(fileURLWithPath:full).standardizedFileURL.path : full
    }

    // Only edit a single exact Host. Shared aliases, patterns, Match and Include
    // files get an independent rule in the main config. Never edit their source.
    static func edit(_ text:String,host:String,path:String) throws -> String {
        guard host.range(of:#"\A[A-Za-z0-9_.:][A-Za-z0-9_.:-]{0,252}\z"#,options:.regularExpression) != nil,
              path.range(of:#"\A(?:~/|/)[\p{L}\p{M}0-9_./ @()+-]+\z"#,options:.regularExpression) != nil else {
            throw SSHInputError("别名或密钥路径包含无法安全写入的字符。")
        }
        let lineEnd = text.contains("\r\n") ? "\r\n" : "\n"
        guard !text.replacingOccurrences(of:lineEnd,with:"").contains(where:\.isNewline) else {
            throw SSHInputError("配置文件混用多种换行符，请先检查原文件。")
        }
        let directive = "IdentityFile \"\(path)\""
        var lines = text.components(separatedBy:lineEnd)
        var block:Int?
        var firstBoundary:Int?
        var earlierIdentity = false
        var applies = true
        for i in lines.indices {
            let raw = lines[i].trimmingCharacters(in:.whitespaces)
            let name = String(raw.prefix { !$0.isWhitespace && $0 != "=" }).lowercased()
            if name == "host" || name == "match" {
                if block != nil { break }
                if firstBoundary == nil { firstBoundary = i }
                let args = raw.dropFirst(name.count).drop { $0.isWhitespace || $0 == "=" }
                let words = (try? SSHEntry.words(String(args))) ?? []
                applies = name == "match" || words.isEmpty || words.contains {
                    $0.contains("*") || $0.contains("?") || $0 == host
                }
                if name == "host", !earlierIdentity, words.count == 1,
                   words[0] == host { block = i }
            } else if name == "identityfile", block != nil {
                // Keep indentation, trailing comments and any later fallback keys.
                guard let span = lines[i].range(of:#"(?i)^[ \t]*identityfile(?:[ \t]*=[ \t]*|[ \t]+)(?:"(?:\\.|[^"\\])*"|'[^']*'|(?:\\.|[^ \t])+)(?=[ \t]*(?:#|$))"#,options:.regularExpression) else {
                    throw SSHInputError("密钥指令格式复杂，已保留原配置。")
                }
                let indent=String(lines[i].prefix { $0.isWhitespace })
                lines[i].replaceSubrange(span,with:indent+directive)
                return lines.joined(separator:lineEnd)
            } else if applies && (name == "identityfile" || name == "include") {
                if block != nil { break }
                if firstBoundary == nil { firstBoundary = i }
                earlierIdentity = true
            }
        }
        if let block {
            lines.insert("    "+directive,at:block+1)
        } else {
            let at = firstBoundary ?? 0
            var rule = ["Host "+host,"    "+directive]
            let next = lines[at].trimmingCharacters(in:.whitespaces).lowercased()
            if !next.hasPrefix("host ") && !next.hasPrefix("match ") { rule.append("Host *") }
            lines.insert(contentsOf:rule+[""],at:at)
        }
        return lines.joined(separator:lineEnd)
    }

    init(target:KeyLoginTarget,home:URL,original:Data,config:String,defaults:[String]) throws {
        guard Self.matches(config,target), let text=String(data:original,encoding:.utf8),
              !defaults.isEmpty else { throw SSHInputError("主机或 SSH 配置发生变化，请重新选择密钥。") }
        self.target=target
        self.original=original
        identities=Self.paths(config)
        previous=identities == defaults ? [] : identities
        let full=target.key.privateKey.standardizedFileURL.path
        path=full.hasPrefix(home.path+"/") ? "~"+String(full.dropFirst(home.path.count)) : full
        if previous.contains(where:{ Self.resolved($0,home:home)==full }) {
            updated=original
        } else {
            updated=Data(try Self.edit(text,host:target.host,path:path).utf8)
        }
    }

    static func effective(_ host:String, file:URL? = nil) async throws -> String {
        let args = (file.map { ["-F",$0.path] } ?? []) + ["-G","-N","-T","--",host]
        let check=await runLocal("/usr/bin/ssh",args)
        guard check.code == 0 else { throw SSHInputError("SSH 无法解析配置，请检查配置文件。") }
        return check.output
    }

    static func prepare(_ target:KeyLoginTarget,home:URL) async throws -> Self {
        guard let data=try SSHConfigFile(home:home).read() else { throw SSHInputError("找不到 ~/.ssh/config。") }
        let config=try await effective(target.host)
        let defaults=try await effective("default.invalid",file:URL(fileURLWithPath:"/dev/null"))
        return try Self(target:target,home:home,original:data,config:config,defaults:paths(defaults))
    }

    // No -i, IdentitiesOnly, HostName, port or user override. Never reuse
    // a connection or create another forward during this second check.
    var ordinaryArguments:[String] {
        ["-v","-T","-S","none","-o","ControlMaster=no","-o","BatchMode=yes",
         "-o","FingerprintHash=sha256","-o","ClearAllForwardings=yes",
         "-o","PermitLocalCommand=no","-o","ConnectTimeout=15","-o","ServerAliveInterval=10",
         "-o","ServerAliveCountMax=2","-o","StrictHostKeyChecking=yes","-o","UpdateHostKeys=no",
         "--",target.host,"true"]
    }

    func apply(home:URL,confirmed:Bool,
               resolve:@escaping (String,URL?) async throws -> String = IdentityUpdate.effective,
               login:([String]) async -> CommandResult = { await runLocal("/usr/bin/ssh",$0) }) async throws {
        guard !needsConfirmation || confirmed else { throw SSHInputError("尚未确认密钥路径变更。") }
        let file=SSHConfigFile(home:home)
        let live=try await resolve(target.host,nil)
        guard Self.matches(live,target), Self.paths(live)==identities, try file.read()==original,
              await LocalSSHKey.read(target.key.publicKey)==target.key else {
            throw SSHInputError("主机、密钥或 SSH 配置已变化，请重新选择。")
        }
        if !unchanged {
            try await file.replace(updated,expecting:original) { candidate in
                let check=try await resolve(target.host,candidate)
                guard Self.matches(check,target), let first = Self.paths(check).first,
                      Self.resolved(first,home:home)==target.key.privateKey.standardizedFileURL.path else { throw SSHInputError("预检未通过，主机或私钥路径不匹配，未修改配置。") }
            }
        }
        do {
            let check=try await resolve(target.host,nil)
            guard Self.matches(check,target), Self.paths(check).contains(where:{
                Self.resolved($0,home:home)==target.key.privateKey.standardizedFileURL.path
            }) else { throw SSHInputError("实际生效的主机或密钥路径不匹配。") }
            let result = await login(ordinaryArguments)
            guard checkedLogin(result,key:target.key).code == 0 else {
                throw SSHInputError("普通 SSH 未能使用所选密钥登录。")
            }
            guard try file.read()==updated else { throw SSHInputError("验证时 SSH 配置已变化。") }
        } catch {
            if unchanged { throw error }
            do { try await file.replace(original,expecting:updated,backup:false) }
            catch { throw SSHInputError("未能自动恢复，已保留现场。请检查 \(file.backups.path) 中的配置备份。") }
            throw SSHInputError(error.localizedDescription+" 已恢复原 SSH 配置。")
        }
    }
}

private struct KeySetupSheet: View {
    @ObservedObject var model: ProxyModel
    let offered: KeyLoginTarget

    var body: some View {
        let target = offered.selecting(model.keySelection)
        return VStack(alignment: .leading, spacing: 12) {
            Text("配置密钥登录").font(.title2.weight(.semibold))
            Text("SSH 别名　\(target.host)")
            Text("登录账号　\(target.user)")
            Text("目标地址　\(target.hostname)　端口 \(target.port)")
            Divider()
            HStack {
                Text("本机密钥")
                Spacer()
                if offered.keys.count > 1 {
                    Picker("本机密钥",selection:$model.keySelection) {
                        ForEach(offered.keys.indices,id:\.self) { index in
                            let key = offered.keys[index]
                            Text("\(key.kind.title) · \(key.privateKey.lastPathComponent)").tag(index)
                        }
                    }.labelsHidden().frame(maxWidth:278)
                } else {
                    Text(target.key.kind.title).fontWeight(.medium)
                }
            }
            VStack(alignment:.leading,spacing:5) {
                Text(verbatim:target.key.pathLabel).lineLimit(1).truncationMode(.middle)
                    .help(target.key.publicKey.path)
                Text(verbatim:target.key.fingerprint).font(.system(size:11,design:.monospaced))
                    .foregroundStyle(.secondary).lineLimit(1).minimumScaleFactor(0.8)
            }
            .padding(10).frame(maxWidth:.infinity,alignment:.leading)
            .background(Color.primary.opacity(0.05),in:RoundedRectangle(cornerRadius:8))
            Text("只发送公钥，私钥留在本机。验证成功后自动备份 SSH 配置并同步私钥路径，已有不同路径时先询问。")
                .font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("取消") { model.keySetupTarget = nil }.keyboardShortcut(.cancelAction)
                Button("登记并验证") { model.configureKeyLogin(target) }.buttonStyle(.borderedProminent)
            }
            .padding(.top, 6)
        }
        .padding(24)
        .frame(width: 456, alignment: .leading)
        .textSelection(.enabled)
        .background(SheetCloseTarget { model.keySetupTarget = nil })
    }
}

private struct TmuxSheet: View {
    @ObservedObject var model:ProxyModel
    private final class Progress:ObservableObject {
        @Published var launching=false
        @Published var copied=false
        @Published var failure=""
    }
    @StateObject private var progress = Progress()
    private var host:String { model.tmuxHost }
    private var endpoint:String { model.tmuxEndpoint }
    private var command:String { TmuxInstall.command(root:endpoint.hasPrefix("root@")) }
    private var valid:Bool {
        !model.reading && TmuxInstall.validAlias(host) && !endpoint.isEmpty &&
            model.visibleHosts.contains(host) && model.endpoints[host] == endpoint
    }
    private func close() {
        if !progress.launching { model.tmuxShown = false }
    }
    private func launch() {
        guard valid, !progress.launching else { return }
        let alias=host, expected=endpoint
        progress.failure=""
        progress.launching=true
        Task { @MainActor in
            defer { progress.launching=false }
            let config=await runLocal("/usr/bin/ssh",["-G","-T","-o","PermitLocalCommand=no","--",alias])
            guard model.tmuxShown, alias==host, expected==endpoint, valid,
                  let script=TmuxInstall.launcher(host:alias,endpoint:expected,config:config) else {
                progress.failure="无法核对 SSH 登录地址，请刷新主机列表后重试。"
                return
            }
            guard let terminal=NSWorkspace.shared.urlForApplication(withBundleIdentifier:"com.apple.Terminal") else {
                progress.failure="找不到 macOS 终端，请复制命令到服务器执行。"
                return
            }
            do {
                let file=try TmuxInstall.writeLauncher(script)
                defer {
                    DispatchQueue.global().asyncAfter(deadline:.now()+120) {
                        try? FileManager.default.removeItem(at:file)
                    }
                }
                _ = try await NSWorkspace.shared.open([file],withApplicationAt:terminal,
                                                       configuration:NSWorkspace.OpenConfiguration())
                model.tmuxShown=false
            } catch { progress.failure="无法打开终端，请复制命令到服务器执行。" }
        }
    }
    var body:some View {
        VStack(alignment:.leading,spacing:16) {
            Label("安装 tmux",systemImage:"terminal").font(.title2.bold())
            VStack(alignment:.leading,spacing:5) {
                Picker("SSH 主机",selection:Binding(get:{host},set:{
                    model.selectTmux($0)
                    progress.copied=false
                    progress.failure=""
                })) {
                    if !model.visibleHosts.contains(host) { Text("未选择主机").tag(host) }
                    ForEach(model.visibleHosts,id:\.self) { alias in
                        Text(verbatim:model.identifiedName(alias)).tag(alias)
                    }
                }.disabled(progress.launching || model.visibleHosts.isEmpty)
                if !endpoint.isEmpty {
                    Text(verbatim:endpoint).font(.callout.monospaced()).foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            VStack(alignment:.leading,spacing:8) {
                HStack {
                    Text("Ubuntu / Debian").font(.headline)
                    Spacer()
                    Button {
                        let board=NSPasteboard.general
                        board.clearContents()
                        progress.copied=board.setString(command,forType:.string)
                        progress.failure=progress.copied ? "" : "复制失败，请选中下方命令手动复制。"
                    } label: {
                        Label(progress.copied ? "已复制" : "复制命令",systemImage:progress.copied ? "checkmark" : "doc.on.doc")
                    }.buttonStyle(.borderless)
                }
                Text(verbatim:command).font(.system(.callout,design:.monospaced))
                    .textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
            }.padding(13).background(Color.accentColor.opacity(0.08),in:RoundedRectangle(cornerRadius:10))
            Text("将在 Mac 终端单独登录所选服务器。已安装时只显示版本，未安装时更新软件包索引并安装 tmux。需要密码时请在终端输入。")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
            if !progress.failure.isEmpty || !valid {
                Label(progress.failure.isEmpty ? "请先添加或刷新 SSH 主机，也可复制命令到服务器执行。" : progress.failure,
                      systemImage:"info.circle").font(.callout).foregroundStyle(.orange)
            }
            HStack {
                Spacer()
                Button("取消") { close() }.keyboardShortcut(.cancelAction).disabled(progress.launching)
                Button(progress.launching ? "正在打开…" : "在终端安装") { launch() }
                    .buttonStyle(.borderedProminent).disabled(progress.launching || !valid)
            }
        }.padding(22).frame(width:478).fixedSize(horizontal:false,vertical:true)
        .background(SheetCloseTarget { close() })
    }
}

private struct ClearProxySheet: View {
    @ObservedObject var model:ProxyModel
    private var busy:Bool { model.clearing != nil }
    private var host:String { model.clearHost }
    var body:some View {
        VStack(alignment:.leading,spacing:16) {
            Label("一键清除代理配置",systemImage:"eraser").font(.title2.bold())
            VStack(alignment:.leading,spacing:5) {
                Picker("SSH 主机",selection:Binding(get:{host},set:{model.selectClear($0)})) {
                    if !model.visibleHosts.contains(host) { Text(verbatim:host).tag(host) }
                    ForEach(model.visibleHosts,id:\.self) { name in
                        Text(verbatim:model.identifiedName(name)).tag(name)
                    }
                }.disabled(busy)
                Text(verbatim:model.clearTarget?.endpoint ?? model.endpoints[host] ?? host)
                    .font(.callout.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
            }
            Divider()
            if busy {
                HStack { ProgressView().controlSize(.small); Text("正在校验备份并恢复远端环境…") }
            } else if !model.clearResult.isEmpty {
                Label(model.clearResult,systemImage:model.clearSucceeded ? "checkmark.circle" : "exclamationmark.circle")
                    .foregroundStyle(model.clearSucceeded ? Color.green : Color.orange).textSelection(.enabled)
            } else if let target = model.clearTarget, model.clearCandidate(host) == target {
                VStack(alignment:.leading,spacing:9) {
                    Text("恢复首次配置前的代理环境").font(.headline)
                    Text("清除本应用添加的代理命令和端口配置，关闭该登录地址的自动同步。原有的同名命令会恢复。")
                    Text(verbatim:"\(target.commands.on)   ·   \(target.commands.off)")
                        .font(.callout.monospaced()).textSelection(.enabled)
                    Text("保留 SSH、密钥、Codex、登录信息和备份。当前隧道与已打开的终端保持不变。")
                        .foregroundStyle(.secondary)
                }
            } else {
                Label(model.clearHint,systemImage:"info.circle").foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button(busy ? "后台运行" : (model.clearResult.isEmpty ? "取消" : "完成")) {
                    model.clearShown = false
                }.keyboardShortcut(.cancelAction)
                if model.clearSucceeded && !model.clearResult.isEmpty {
                    Button("重新配置…") {
                        model.nextSetupAfterClear = host
                        model.clearShown = false
                    }.disabled(model.setupRun != nil || !model.visibleHosts.contains(host))
                }
                if let target = model.clearTarget, !busy, model.clearResult.isEmpty {
                    Button("确认清除",role:.destructive) { model.confirmClear(target) }
                        .disabled(model.clearCandidate(host) != target)
                }
            }
        }.padding(22).frame(width:465).fixedSize(horizontal:false,vertical:true)
        .background(SheetCloseTarget { model.clearShown = false })
    }
}

private struct SetupSheet: View {
    @ObservedObject var model:ProxyModel
    private var busy:Bool { model.setupRun != nil }
    private var reviewing:Bool { model.setupRun?.step == .reviewing }
    private var host:String { model.setupHost }
    private var state:TunnelDisplay { model.state(for:host) }
    private var commandFields:some View {
        VStack(alignment:.leading,spacing:8) {
            HStack(spacing:12) {
                Text("代理命令后缀")
                TextField("例如 alex",text:Binding(get:{model.setupSuffix},set:{
                    model.setupSuffix = $0
                    model.clearSetupResult()
                })).frame(width:145).disabled(model.bareCommands)
                Toggle("不加后缀",isOn:Binding(get:{model.bareCommands},set:{
                    model.bareCommands = $0
                    model.clearSetupResult()
                }))
            }
            Group {
                if let names = model.proposedCommands {
                    VStack(alignment:.leading,spacing:3) {
                        if names.tail.count > 15 {
                            Text(verbatim:names.on)
                            Text(verbatim:names.off)
                            Text(verbatim:names.test)
                            Text(verbatim:names.status)
                        } else {
                            Text(verbatim:names.on + "   ·   " + names.off)
                            Text(verbatim:names.test + "   ·   " + names.status)
                        }
                    }.font(.system(.callout,design:.monospaced)).textSelection(.enabled)
                } else {
                    Text("输入后可预览开启、关闭、检测和查询状态的命令。").font(.callout)
                }
            }.frame(minHeight:35,alignment:.leading).foregroundStyle(.secondary)
        }
    }
    private var needsReconnect:Bool {
        state.phase == .connected && (!state.environmentChannel || state.suffixMarker.isEmpty || state.syncCode.isEmpty || state.syncCode == "legacy" ||
            (model.setupInstall && (!state.desktopChannel || !state.checksProxyBeforeInstall || state.codexCode.isEmpty)))
    }
    private var replacements:[String] {
        guard let run=model.setupRun, run.step == .reviewing else { return [] }
        return state.overridden(run.commands)
    }
    private var hint:String {
        if let run = model.setupRun {
            switch run.step {
            case .connecting: return state.phase == .connected ? "正在验证 OpenAI 和 Hugging Face 的 HTTPS 访问…" : "正在连接 SSH，请按提示完成认证…"
            case .syncing: return "正在检查已有代理和文件权限，检查通过后备份并配置…"
            case .reviewing:
                if !replacements.isEmpty {
                    return "以下同名命令将被覆盖（\(state.reviewSources ?? "启动配置")）\n\(replacements.joined(separator:"、"))\n新开的 Bash 终端将使用新命令。保留原定义，可恢复。"
                }
                return "在 \(state.reviewSources ?? "启动配置") 检测到已有代理。保留原设置，远程 Codex 使用本隧道。终端开启代理会临时切换，关闭时恢复原值。"
            case .installing: return "代理已配置 · " + state.codexDescription
            }
        }
        if !model.setupResult.isEmpty { return model.setupResult }
        if model.endpoints[host] == nil { return "未读取到 SSH 登录地址，请刷新主机列表。" }
        if model.setupValue == nil { return "请输入 1 到 65535 之间的端口号。" }
        if model.setupPortChange {
            if let reason = model.portBlocker(host) { return reason }
            let sync = (model.setupFollow || model.syncEnabled(host)) && state.commands != nil && !model.syncHeld(host)
            return "本次只切换端口，代理会短暂中断。" + (sync ? "重连并检测通过后同步远端端口。" : "如需同步，请在重连后配置代理。")
        }
        if model.clashReachable == false { return "未检测到本机 Clash，请检查代理服务。" }
        if state.syncing || state.codexBusy { return "该主机正在执行其他任务，请稍候。" }
        if state.phase == .disconnecting || state.phase == .reconnecting { return "连接正在变化，请稍候。" }
        if needsReconnect { return "当前隧道版本较旧，请在方便时手动断开后再配置。" }
        guard let names = model.proposedCommands else {
            return "请填写命令后缀，或选择「不加后缀」。支持 1–24 个英文字母、数字或下划线。"
        }
        if model.syncHeld(host) {
            return "已暂停自动同步。确认使用 \(names.on) 后再提交，配置成功后解除暂停。"
        }
        if let old = model.knownCommands(host), old != names {
            return "新终端将改用 \(names.on)，原来的 \(old.on) 不再加载。已有终端保留原命令。"
        }
        return model.setupInstall ? "安装前运行 \(names.on)，结束后运行 \(names.off)。已有 Codex 会保留。" :
            "只配置代理和端口。新终端默认关闭代理，按需运行上面的命令。"
    }
    var body:some View {
        VStack(alignment:.leading,spacing:16) {
            Label(model.setupTitle,systemImage:model.setupInstall ? "wand.and.stars" : "2.circle")
                .font(.title2.weight(.semibold))
            VStack(alignment:.leading,spacing:5) {
                Picker("SSH 主机",selection:Binding(get:{host},set:{model.selectSetup($0)})) {
                    if !model.visibleHosts.contains(host) { Text(host).tag(host) }
                    ForEach(model.visibleHosts,id:\.self) { target in
                        Text(verbatim:model.identifiedName(target)).tag(target)
                    }
                }
                Text(verbatim:model.endpoints[host] ?? host).font(.callout.monospaced()).foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
            }.disabled(busy)
            VStack(alignment:.leading,spacing:8) {
                HStack(spacing:12) {
                    Text("远端代理端口")
                    TextField(ProxyPort.label(model.defaultPort),text:Binding(get:{model.setupPort},set:{
                        model.setupPort = $0
                        model.setupResult = ""
                        model.setupFailed = false
                    }))
                        .frame(width:85).monospacedDigit()
                    Image(systemName:"arrow.right").foregroundStyle(.secondary)
                    Text("本机 Clash  \(ProxyPort.label(model.clashPort))").monospacedDigit()
                }
                Text("留空使用默认端口，仅对该主机生效。不会修改 SSH 登录端口。")
                    .font(.callout).foregroundStyle(.secondary)
            }.disabled(busy)
            commandFields.disabled(busy || model.setupPortChange)
            Divider()
            VStack(alignment:.leading,spacing:9) {
                if model.setupInstall {
                    HStack(spacing:10) {
                        Label("配置代理",systemImage:"2.circle.fill")
                            .foregroundStyle(model.setupRun?.step == .installing ? Color.green : Color.accentColor)
                        Image(systemName:"arrow.right").foregroundStyle(.secondary)
                        Label("配置 Codex",systemImage:"3.circle.fill")
                            .foregroundStyle(busy && model.setupRun?.step != .installing ? Color.secondary : Color.accentColor)
                    }.font(.headline)
                }
                Toggle("以后连接此主机时自动同步代理端口",isOn:Binding(get:{model.setupFollow},set:{
                    model.setupFollow = $0
                    model.setupResult = ""
                    model.setupFailed = false
                }))
            }.disabled(busy || model.setupPortChange)
            HStack(spacing:10) {
                if reviewing { Image(systemName:"exclamationmark.triangle.fill").foregroundStyle(.orange) }
                else if busy { ProgressView().controlSize(.small) }
                else {
                    Image(systemName:model.setupFailed ? "exclamationmark.triangle" :
                            (model.setupResult.isEmpty ? "info.circle" : "checkmark.circle.fill"))
                        .foregroundStyle(model.setupFailed ? Color.orange :
                            (model.setupResult.isEmpty ? Color.accentColor : Color.green))
                }
                Text(hint).fixedSize(horizontal:false,vertical:true).textSelection(.enabled)
            }.padding(12).frame(maxWidth:.infinity,minHeight:62,alignment:.leading)
                .background(Color.accentColor.opacity(0.07),in:RoundedRectangle(cornerRadius:10))
            HStack {
                Text(reviewing ? "尚未写入远端配置" : (busy ? "关闭后遇到冲突会停止" : "先检查环境，再备份并配置")).font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button(reviewing ? "取消配置" : "关闭") { model.setupShown = false }.keyboardShortcut(.cancelAction)
                if reviewing {
                    Button(replacements.isEmpty ? "保留并共存" : "备份并覆盖") { model.confirmCoexistence() }
                        .buttonStyle(.borderedProminent)
                        .disabled(!model.canSync(host,fromSetup:true))
                } else if model.canContinueToCodex {
                    Button("下一步 · ③ 配置 Codex…") {
                        model.nextCodexHost = host
                        model.setupShown = false
                    }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                } else {
                    Button(busy ? "配置中…" : (model.setupPortChange ? "保存并重连" : model.setupTitle)) { model.beginSetup() }
                        .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                        .disabled(busy || model.setupValue == nil || model.endpoints[host] == nil ||
                            model.reading || model.launching || state.syncing || state.codexBusy ||
                            state.phase == .disconnecting || state.phase == .reconnecting ||
                            model.movingPort(host) || (model.setupPortChange && model.portBlocker(host) != nil) ||
                            (!model.setupPortChange && (model.proposedCommands == nil || needsReconnect || model.clashReachable == false)))
                }
            }
        }.padding(24).frame(width:472)
        .background(SheetCloseTarget { model.setupShown = false })
    }
}

private struct CodexInstallSheet: View {
    @ObservedObject var model:ProxyModel
    private var host:String { model.codexHost }
    private var state:TunnelDisplay { model.desktopState(host) }
    private var verified:Bool { state.codexOK || state.needsLogin || state.authUnknown }
    private var suggestProxy:Bool {
        !state.codexBusy && !state.syncing && !verified && model.setupRun == nil &&
          (host.isEmpty || model.syncHeld(host) || state.codexCode.hasPrefix("envproxy") ||
            state.codexCode == "unconfigured" || state.syncCode == "restored" ||
            (state.desktopChannel && !state.synced && state.commands == nil))
    }
    private var note:String {
        if host.isEmpty { return "请先选择主机并配置代理。" }
        if state.phase != .connected { return "主机已断开，请重新连接。" }
        if state.codexBusy { return state.codexDescription }
        if state.syncing || model.setupRun?.host == host { return "正在配置代理，请等待第 2 步完成。" }
        if model.currentPort(host) != model.configuredPort(host) { return "新端口尚未生效，请在「代理端口」中保存并重连。" }
        if model.syncHeld(host) { return "自动同步已暂停，请回到第 2 步确认命令名称。" }
        if !state.syncEndpoint.isEmpty && state.syncEndpoint != model.endpoints[host] { return "登录地址发生变化，请刷新后再连接。" }
        if state.clashDown || state.healthy != true { return "等待 SSH 转发及两项 HTTPS 检测通过。" }
        if state.codexCode == "ready" {
            if !state.desktopChannel { return "旧版隧道可以单独验证环境。手动重连后可配置。" }
            if state.commands == nil || state.syncCode == "restored" { return "请先完成第 2 步，配置这台主机的代理。" }
            if !state.canUseInstaller { return state.syncDescription }
            return "可以先验证现有环境，或按需安装并修复 PATH。"
        }
        return state.codexDescription
    }
    private func row(_ title:String,_ status:String,_ ok:Bool,_ warning:Bool = false) -> some View {
        HStack {
            Image(systemName:ok ? "checkmark.circle.fill" : (warning ? "exclamationmark.circle" : "circle"))
                .foregroundStyle(ok ? Color.green : (warning ? Color.orange : Color.secondary))
            Text(title)
            Spacer()
            Text(status).font(.callout).foregroundStyle(.secondary)
        }
    }
    private var checklist:some View {
        let version = state.codexCode.split(separator:" ").last.map(String.init) ?? ""
        let hasVersion = version.first?.isNumber == true
        let binary = hasVersion && (verified || state.probeFailure || state.codexCode.hasPrefix("network "))
        let rpc = verified || state.codexCode.hasPrefix("network ")
        return VStack(spacing:9) {
            row("安装包与执行权限",state.packageFailure ? "需检查" : (binary ? "v" + version : "待验证"),binary,state.packageFailure)
            row("服务启动与协议握手",state.probeFailure ? "未通过" : (rpc ? "已通过" : "待验证"),rpc,state.probeFailure)
            row("桌面端代理与 HTTPS",verified ? model.mapping(host) : "待验证",verified)
            row("Codex 登录",state.codexOK ? "已登录" : (state.needsLogin ? "等待登录" : "待验证"),
                state.codexOK,state.needsLogin || state.authUnknown)
        }.padding(12).background(.quaternary.opacity(0.4),in:RoundedRectangle(cornerRadius:10))
    }
    @ViewBuilder private var guidance:some View {
        if state.needsLogin || state.authUnknown {
            VStack(alignment:.leading,spacing:8) {
                if let command = model.loginCommand(host) {
                    Text("在 Mac 终端粘贴并执行登录命令，按终端提示在浏览器授权。完成后返回这里点「重新验证」。")
                    HStack {
                        Button(model.copiedLogin == host ? "已复制登录命令" : "复制登录命令") {
                            NSPasteboard.general.clearContents()
                            if NSPasteboard.general.setString(command,forType:.string) { model.copiedLogin = host }
                        }
                        Link("设备码登录帮助",destination:URL(string:"https://learn.chatgpt.com/docs/auth")!)
                    }
                    Text("仅在新 SSH 会话中临时开启代理。请勿分享设备码。").font(.caption).foregroundStyle(.secondary)
                } else {
                    Text("先在远端运行 codex login status。确认未登录后，开启终端代理并运行 codex login --device-auth。完成后关闭临时代理并重新验证。")
                }
            }
        } else if state.mayRepair {
            Text("修复前会备份原安装，并在独立目录验证新包。运行中的 Codex 不会被关闭。").foregroundStyle(.secondary)
        } else if state.codexOK {
            Text("在桌面端「设置 → 连接」中选择这台 SSH 主机，打开项目。验证未发送模型请求。").foregroundStyle(.secondary)
        } else if !state.desktopChannel && !host.isEmpty {
            Text("只读验证会另开一个免密 SSH 会话。当前隧道保持运行，手动重连后可安装或修复。").foregroundStyle(.secondary)
        } else {
            Text("配置会保留现有版本，按需修复 PATH。缺少 Codex 时先验证代理再安装，结束后关闭临时代理。").foregroundStyle(.secondary)
        }
    }
    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            Label("配置 Codex",systemImage:"3.circle").font(.title2.weight(.semibold))
            Picker("已连接主机",selection:$model.codexHost) {
                if !model.connectedHosts.contains(host) {
                    Text(host.isEmpty ? (model.connectedHosts.isEmpty ? "暂无连接" : "请选择已连接主机") : "\(host) 已断开").tag(host)
                }
                ForEach(model.connectedHosts,id:\.self) { h in
                    Text(verbatim:model.identifiedName(h) + "  ·  " + model.mapping(h)).tag(h)
                }
            }.disabled(state.codexBusy || model.connectedHosts.isEmpty)
            if let address = model.endpoints[host] {
                Text(verbatim:address).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
            }
            checklist
            HStack(spacing:10) {
                if state.codexBusy { ProgressView().controlSize(.small) }
                else {
                    Image(systemName:state.codexOK ? "checkmark.circle.fill" : "info.circle")
                        .foregroundStyle(state.codexOK ? Color.green : Color.accentColor)
                }
                Text(note).fixedSize(horizontal:false,vertical:true).textSelection(.enabled)
            }.padding(12).frame(maxWidth:.infinity,alignment:.leading)
                .background(Color.accentColor.opacity(0.08),in:RoundedRectangle(cornerRadius:10))
            guidance.font(.callout).fixedSize(horizontal:false,vertical:true)
            HStack {
                if suggestProxy {
                    Button("② 配置代理…") {
                        model.nextProxyHost = host
                        model.codexPanel = false
                    }.disabled(model.reading)
                }
                Spacer()
                Button("关闭") { model.codexPanel = false }.keyboardShortcut(.cancelAction)
                if state.mayRepair {
                    Button("重新验证") { model.verifyDesktop(host) }.disabled(!model.canVerify(host))
                    Button("备份并修复…") { model.pendingRepair=model.repairRequest(host) }
                        .buttonStyle(.borderedProminent).disabled(model.repairRequest(host) == nil)
                } else if verified || !state.desktopChannel || state.codexCode=="stale" {
                    Button(verified ? "重新验证" : "只读验证") { model.verifyDesktop(host) }
                        .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                        .disabled(!model.canVerify(host))
                } else {
                    Button("只读验证") { model.verifyDesktop(host) }.disabled(!model.canVerify(host))
                    Button("配置并验证") { model.requestCodex() }
                        .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                        .disabled(!state.canUseInstaller || !model.canSync(host))
                }
            }
        }.padding(22).frame(width:478).fixedSize(horizontal:false,vertical:true)
        .alert(item:$model.pendingRepair) { choice in
            Alert(title:Text("备份并修复 Codex？"),
                  message:Text("\(choice.host) · \(choice.endpoint)\n会先将原安装备份至 ~/.config/fyl-proxy/，再通过本隧道安装官方版本。版本可能变化，切换后验证失败会回滚。若 Codex 正在运行，修复会停止。"),
                  primaryButton:.default(Text("备份并修复")) { model.confirmRepair(choice) },
                  secondaryButton:.cancel(Text("取消")))
        }
        .background(SheetCloseTarget { model.codexPanel = false })
    }
}

private struct CodeFolderSheet: View {
    @ObservedObject var model:ProxyModel
    @ObservedObject var folders:RemoteFolders

    private func finish(_ open:Bool=false, path:String?=nil) {
        folders.close()
        model.codeFolders=nil
        if open { model.launchVSCode(folders.host,folder:path) }
    }
    private func navigate(_ path:String) {
        folders.load(path,interactive:folders.disconnected)
    }
    private var pathBar: some View {
        HStack(spacing:10) {
            Button { navigate(folders.parent) } label: { Image(systemName:"arrow.up") }
                .disabled(folders.listing == nil || folders.listing?.path == "/").help("上一级")
            Button { navigate("~") } label: { Image(systemName:"house") }.help("远程主目录")
            TextField("输入远程绝对路径",text:Binding(get:{folders.path},set:{
                folders.selected=nil
                folders.path=$0
            }))
            .font(.system(.body,design:.monospaced))
            .textFieldStyle(.plain)
            .onSubmit { navigate(folders.path) }
            .accessibilityLabel("远程文件夹路径")
            Button { navigate(folders.path) } label: { Image(systemName:"arrow.right.circle.fill") }
                .foregroundStyle(Color.accentColor).help("前往此路径")
        }
        .buttonStyle(.borderless)
        .disabled(folders.busy)
        .padding(.horizontal,11).frame(height:34)
        .background(Color(nsColor:.textBackgroundColor),in:RoundedRectangle(cornerRadius:8))
        .overlay(RoundedRectangle(cornerRadius:8).strokeBorder(Color.primary.opacity(0.1)))
    }
    @ViewBuilder private var directories: some View {
        if folders.busy {
            VStack(spacing:10) {
                ProgressView().controlSize(.small)
                Text("正在读取远程文件夹…").foregroundStyle(.secondary)
                Button("手动输入路径") { folders.enterManually() }.buttonStyle(.link)
            }
        } else if let problem=folders.problem, folders.disconnected || folders.target == nil {
            VStack(spacing:12) {
                Image(systemName:"folder.badge.questionmark").font(.system(size:26)).foregroundStyle(.secondary)
                Text(problem).foregroundStyle(.secondary).multilineTextAlignment(.center)
                Button(folders.disconnected ? "登录并浏览" : "返回主目录") {
                    navigate(folders.disconnected && VSCodeRemote.validPath(folders.path) ? folders.path : "~")
                }
            }.padding()
        } else if folders.listing?.path != folders.path {
            Text("按回车浏览，或直接在 VS Code 中打开这个路径。").foregroundStyle(.secondary)
        } else if folders.visible.isEmpty {
            Label("没有可见的子文件夹",systemImage:"folder").foregroundStyle(.secondary)
        } else {
            List(folders.visible,id:\.self,selection:$folders.selected) { name in
                let path = (folders.path=="/" ? "" : folders.path) + "/" + name
                HStack(spacing:9) {
                    Image(systemName:"folder.fill").font(.system(size:16)).foregroundStyle(Color(nsColor:.systemTeal))
                    Text(verbatim:name).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    Button { navigate(path) } label: {
                        Image(systemName:"chevron.right").font(.system(size:11,weight:.semibold))
                            .frame(width:26,height:24).contentShape(Rectangle())
                    }.buttonStyle(.borderless).help("进入 \(name)")
                }
                .frame(height:27).contentShape(Rectangle())
                .simultaneousGesture(TapGesture(count:2).onEnded { navigate(path) })
                .tag(name)
            }
            .listStyle(.inset)
            .scrollContentBackground(.hidden)
            .id(folders.listing?.path)
        }
    }
    var body:some View {
        VStack(alignment:.leading,spacing:13) {
            HStack(spacing:11) {
                if let icon=VSCodeRemote.icon {
                    Image(nsImage:icon).resizable().frame(width:39,height:39)
                }
                VStack(alignment:.leading,spacing:3) {
                    Text("用 VS Code 打开").font(.title2.bold())
                    Text(verbatim:model.identifiedName(folders.host)).lineLimit(1).truncationMode(.middle)
                        .foregroundStyle(.secondary).help(model.hostInfo(folders.host))
                }
                Spacer()
                Toggle("显示隐藏项",isOn:$folders.showHidden).toggleStyle(.checkbox).controlSize(.small)
            }
            pathBar
            directories.frame(maxWidth:.infinity).frame(height:236)
                .background(Color(nsColor:.textBackgroundColor),in:RoundedRectangle(cornerRadius:10))
                .clipShape(RoundedRectangle(cornerRadius:10))
                .overlay(RoundedRectangle(cornerRadius:10).strokeBorder(Color.primary.opacity(0.09)))
            Group {
                if folders.listing?.truncated == true {
                    Text("最多显示 2000 个文件夹，其他目录可直接输入路径。")
                } else if let selected=folders.selected {
                    Label(selected,systemImage:"folder.fill")
                } else {
                    Text("单击选中，双击进入。未选中时打开当前文件夹。")
                }
            }.font(.callout).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
            Divider()
            HStack {
                Button("仅连接主机") { finish(true) }.buttonStyle(.link).help("打开空白的远程窗口")
                Spacer()
                Button("取消") { finish() }.keyboardShortcut(.cancelAction)
                Button("打开文件夹") {
                    if let target=folders.target { finish(true,path:target) }
                }.buttonStyle(.borderedProminent).disabled(folders.target==nil)
            }
        }
        .padding(22).frame(width:536)
        .background(Color(nsColor:.windowBackgroundColor))
        .background(SheetCloseTarget { finish() })
        .onAppear { folders.start() }
        .onDisappear { folders.close() }
    }
}

private struct CodeMenuItem: View {
    @ObservedObject var model: ProxyModel
    let host: String
    var body: some View {
        Button { model.openVSCode(host) } label: {
            Label(VSCodeRemote.title,systemImage:"chevron.left.forwardslash.chevron.right")
        }.disabled(model.openingCode.contains(host))
    }
}

// A PCIe card silhouette with an I/O bracket, two fans and edge contacts.
// Even-odd fill cuts the fan vanes out of the body at any display scale.
private struct GraphicsCardMark: Shape {
    func path(in rect: CGRect) -> Path {
        var p = Path()
        p.move(to: CGPoint(x: 0, y: 2))
        p.addLine(to: CGPoint(x: 3, y: 2))
        p.addLine(to: CGPoint(x: 3, y: 4))
        p.addLine(to: CGPoint(x: 21, y: 4))
        p.addQuadCurve(to: CGPoint(x: 24, y: 7), control: CGPoint(x: 24, y: 4))
        p.addLine(to: CGPoint(x: 24, y: 14))
        p.addQuadCurve(to: CGPoint(x: 21, y: 17), control: CGPoint(x: 24, y: 17))
        p.addLine(to: CGPoint(x: 3, y: 17))
        p.addLine(to: CGPoint(x: 3, y: 20))
        p.addLine(to: CGPoint(x: 1, y: 20))
        p.addLine(to: CGPoint(x: 1, y: 4))
        p.addLine(to: CGPoint(x: 0, y: 4))
        p.closeSubpath()
        for x: CGFloat in [8, 18] {
            // Four swept vanes remain distinct in the 18 pt row icon.
            for i in 0..<4 {
                var blade = Path()
                blade.move(to: CGPoint(x: 0.9, y: -0.7))
                blade.addQuadCurve(to: CGPoint(x: 4.2, y: 0), control: CGPoint(x: 3.0, y: -2.0))
                blade.addQuadCurve(to: CGPoint(x: 2.8, y: 3.1), control: CGPoint(x: 4.2, y: 1.9))
                blade.addQuadCurve(to: CGPoint(x: 1.0, y: 0.2), control: CGPoint(x: 2.5, y: 1.2))
                blade.closeSubpath()
                let transform = CGAffineTransform(translationX: x, y: 10.5).rotated(by: CGFloat(i) * .pi / 2)
                p.addPath(blade, transform: transform)
            }
        }
        p.addRect(CGRect(x: 5, y: 18.5, width: 8, height: 2))
        p.addRect(CGRect(x: 15, y: 18.5, width: 3.5, height: 2))
        return p.applying(CGAffineTransform(a: rect.width/24, b: 0, c: 0, d: rect.height/22,
                                            tx: rect.minX, ty: rect.minY))
    }
}

private struct GPUIcon: View {
    let size: CGFloat
    var body: some View {
        GraphicsCardMark().fill(style: FillStyle(eoFill: true))
            .frame(width: size, height: size * 22 / 24)
            .accessibilityHidden(true)
    }
}

// Same optical height, center line and corner radius for every action on a host.
private struct HostActionStyle: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    @Environment(\.colorScheme) private var scheme
    let width: CGFloat
    var tile = false
    var selected = false

    func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 6, style: .continuous)
        configuration.label
            .font(.system(size: 12, weight: .medium))
            .lineLimit(1)
            .frame(width: width, height: 22)
            .background {
                if tile {
                    shape.fill(Color.white).shadow(color: .black.opacity(0.14), radius: 0.8, y: 0.6)
                } else {
                    shape.fill(Color.primary.opacity(scheme == .dark ? 0.12 : 0.07))
                }
            }
            .overlay(shape.fill(Color.primary.opacity(configuration.isPressed ? 0.12 : 0)))
            .overlay(shape.strokeBorder(selected ? Color.accentColor : Color.black.opacity(tile ? 0.12 : 0),
                                        lineWidth: selected ? 1.5 : 0.5))
            .contentShape(shape)
            .opacity(enabled ? 1 : 0.38)
    }
}

private struct CodeButton: View {
    @ObservedObject var model: ProxyModel
    let host:String
    var body: some View {
        let busy = model.openingCode.contains(host)
        Button { model.openVSCode(host) } label: {
            ZStack {
                if busy {
                    ProgressView().controlSize(.small)
                } else if let icon = VSCodeRemote.icon {
                    Image(nsImage:icon).resizable().interpolation(.high)
                        // Trim the transparent margin included by macOS app icons.
                        .frame(width:27,height:27).frame(width:22,height:22)
                        .clipShape(RoundedRectangle(cornerRadius:6,style:.continuous))
                } else {
                    Image(systemName:"chevron.left.forwardslash.chevron.right")
                        .font(.system(size:13,weight:.semibold)).foregroundStyle(Color.accentColor)
                }
            }
        }
        .buttonStyle(HostActionStyle(width: 22, tile: true)).disabled(busy)
        .help("选择 \(model.identifiedName(host)) 的远程文件夹并用 VS Code 打开")
        .accessibilityLabel("用 VS Code 打开 \(model.identifiedName(host))")
    }
}

private struct GPUHoverSummary: View {
    @ObservedObject var model: ProxyModel
    let host: String

    var body: some View {
        HStack(spacing: 7) {
            GPUIcon(size: 16).foregroundStyle(Color(red: 0.0, green: 0.56, blue: 0.44))
            Text(verbatim: model.quickGPUHint(host)).font(.system(size: 12, weight: .medium)).monospacedDigit()
                .foregroundStyle(.primary).lineLimit(1)
        }
        .fixedSize().padding(.horizontal, 11).padding(.vertical, 8)
        .allowsHitTesting(false)
    }
}

// Only the hover delay is timed here. AppKit animates both edges of the popover.
// A background view's visibleRect can extend across the entire SwiftUI scroll view.
private struct GPUHoverAnchor: NSViewRepresentable {
    let model: ProxyModel
    let host: String
    let hovering: Bool
    let blocked: Bool
    static let side: CGFloat = 22

    final class Target: NSView {
        weak var model: ProxyModel?
        var host = ""
        private var delay: Task<Void, Never>?
        private var summary: NSPopover?
        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            let center = NotificationCenter.default
            center.removeObserver(self)
            guard let window else { stop(); return }
            if trackingAreas.isEmpty {
                let rect = NSRect(x: 0, y: 0, width: GPUHoverAnchor.side, height: GPUHoverAnchor.side)
                addTrackingArea(NSTrackingArea(rect: rect, options: [.mouseEnteredAndExited, .activeAlways], owner: self))
            }
            for name in [NSWindow.didResignKeyNotification, NSWindow.willCloseNotification,
                         NSWindow.didMiniaturizeNotification, NSWindow.willBeginSheetNotification] {
                center.addObserver(self, selector: #selector(stop), name: name, object: window)
            }
        }

        override func mouseEntered(with event: NSEvent) {
            guard let model, model.quickGPUHost == nil, !model.gpuView,
                  model.hoverGPUHost != host, delay == nil else { return }
            delay = Task { @MainActor [weak self] in
                do { try await Task.sleep(for: .milliseconds(300)) } catch { return }
                guard let self else { return }
                self.delay = nil
                guard let window = self.window, window.isVisible, window.attachedSheet == nil,
                      !self.isHiddenOrHasHiddenAncestor, self.visibleRect.intersects(self.bounds),
                      model.quickGPUHost == nil, !model.gpuView else { return }
                model.hoverGPUHost = self.host
                self.showSummary(model)
            }
        }

        private func showSummary(_ model: ProxyModel) {
            guard summary == nil else { return }
            let content = NSHostingController(rootView: GPUHoverSummary(model: model, host: host))
            content.sizingOptions = [.preferredContentSize]
            let popover = NSPopover()
            popover.behavior = .applicationDefined
            popover.contentViewController = content
            popover.contentSize = content.view.fittingSize
            summary = popover
            popover.show(relativeTo: bounds, of: self, preferredEdge: .maxY)
            content.view.window?.ignoresMouseEvents = true
        }

        func hideSummary() {
            let popover = summary
            summary = nil
            popover?.close()
        }

        override func mouseExited(with event: NSEvent) { stop() }
        func cancelPendingHover() {
            delay?.cancel()
            delay = nil
        }
        @objc func stop() {
            cancelPendingHover()
            hideSummary()
            if model?.hoverGPUHost == host { model?.hoverGPUHost = nil }
        }
    }

    func makeNSView(context: Context) -> Target { Target() }
    func updateNSView(_ view: Target, context: Context) {
        view.model = model
        view.host = host
        if blocked { view.cancelPendingHover() }
        if blocked || !hovering { view.hideSummary() }
    }
    static func dismantleNSView(_ view: Target, coordinator: ()) { view.stop() }
}

private struct HostGPUButton: View {
    @ObservedObject var model: ProxyModel
    let host: String

    private var presented: Binding<Bool> {
        Binding(get: { model.quickGPUHost == host }, set: { show in
            if !show && model.quickGPUHost == host { model.quickGPUHost = nil }
        })
    }

    var body: some View {
        let enabled = model.canViewGPU(host)
        let selected = model.quickGPUHost == host
        Button { model.toggleQuickGPU(host) } label: {
            GPUIcon(size: 18)
                .foregroundStyle(enabled ? Color(red:0.0, green:0.52, blue:0.42) : Color.gray)
        }
        .buttonStyle(HostActionStyle(width: GPUHoverAnchor.side, tile: true, selected: selected))
        .disabled(!enabled)
        .accessibilityLabel("查看 \(model.identifiedName(host)) 的 GPU")
        .accessibilityHint(Text(model.quickGPUHint(host)))
        .background {
            GPUHoverAnchor(model: model, host: host, hovering: model.hoverGPUHost == host,
                           blocked: model.quickGPUHost != nil || model.gpuView)
        }
        .popover(isPresented: presented, arrowEdge: .trailing) {
            HostGPUCard(model: model, host: host)
                .controlSize(.regular)
                .onExitCommand { model.quickGPUHost = nil }
        }
    }
}

private struct GPUProcessLine: View {
    @ObservedObject var model:ProxyModel
    let host:String
    let job:GPUJob
    var compact=false
    private func copy(_ text:String) {
        let board=NSPasteboard.general
        board.clearContents()
        board.setString(text,forType:.string)
    }
    @ViewBuilder private var session:some View {
        if let target=job.target {
            Button { model.openJob(job,on:host) } label: {
                HStack(spacing:4) {
                    Image(systemName:"terminal").imageScale(.small)
                    Text(verbatim:target.label).truncationMode(.middle)
                }.foregroundStyle(Color.accentColor).padding(.horizontal,6).padding(.vertical,3)
                    .background(Color.accentColor.opacity(0.10),in:RoundedRectangle(cornerRadius:5))
            }.buttonStyle(.plain).help("用 Ghostty 打开 tmux · "+target.label)
                .accessibilityLabel("打开 tmux "+target.label).frame(maxWidth:compact ? 118:184,alignment:.leading)
        } else if !compact && (job.lifetime==nil || job.reviewed != nil || job.owner != model.gpuLogin(host)) {
            Text("未关联 tmux").foregroundStyle(.secondary)
        }
    }
    @ViewBuilder private var actions:some View {
        if let target=job.target {
            Button("用 Ghostty 打开 tmux") { model.openJob(job,on:host) }
            Button("复制 tmux 连接命令") { copy(target.command) }
            Divider()
        }
        if let owner=job.owner, !owner.isEmpty, owner != "其他用户" {
            if model.gpuOptions.owner(for:host) == owner {
                Button("显示全部用户") { model.gpuOptions.selectOwner(nil,for:host) }
            } else {
                Button("只看 "+owner) { model.gpuOptions.selectOwner(owner,for:host) }
            }
            Divider()
        }
        Button("复制 PID") { copy(String(job.pid)) }
        Button("复制进程或脚本名") { copy(job.title) }
    }
    var body:some View {
        HStack(spacing:compact ? 6:12) {
            if !compact {
                Text(verbatim:job.kind).font(.caption.weight(.semibold))
                    .foregroundStyle(job.kind=="G" ? Color.purple:Color.secondary)
                    .frame(width:32,height:24).background(Color.primary.opacity(0.055),in:RoundedRectangle(cornerRadius:6))
                    .help(job.typeName)
            }
            VStack(alignment:.leading,spacing:3) {
                Text(verbatim:job.title).font(compact ? .caption:.callout.weight(.medium))
                    .truncationMode(.middle).help(job.title+" · "+job.binary+" · "+job.typeName)
                if !compact {
                    Text(verbatim:"PID \(job.pid)  ·  "+(job.owner ?? "用户未知")+"  ·  "+job.binary)
                        .font(.caption).foregroundStyle(.secondary).truncationMode(.middle).textSelection(.enabled)
                }
            }.frame(minWidth:compact ? 54:145,maxWidth:.infinity,alignment:.leading)
            if compact { session }
            else { session.frame(width:184,alignment:.leading) }
            if !compact {
                Group {
                    if job.began != nil {
                        TimelineView(.periodic(from:.now,by:1)) { clock in
                            Text(job.duration(at:clock.date))
                        }
                    } else { Text(job.duration(at:.now)) }
                }.foregroundStyle(.secondary).frame(width:112,alignment:.trailing).help("进程运行时长")
            }
            Text(job.usage(model.gpuOptions)).fontWeight(compact ? .regular:.semibold)
                .frame(width:compact ? 70:88,alignment:.trailing).fixedSize()
            if !compact {
                Menu { actions } label: { Image(systemName:"ellipsis.circle") }
                    .menuStyle(.borderlessButton).menuIndicator(.hidden).frame(width:22)
                    .accessibilityLabel("进程 \(job.pid) 操作")
            }
        }.lineLimit(1).monospacedDigit().font(compact ? .caption:.callout)
            .frame(height:compact ? 24:46).contentShape(Rectangle()).contextMenu { actions }
    }
}

private struct GPUOwnerMenu: View {
    @ObservedObject var model:ProxyModel
    let host:String
    var compact=false
    var body:some View {
        let owner=model.gpuOptions.owner(for:host)
        let title:String=owner ?? "全部用户"
        let icon:String=owner==nil ? "person.2":"person.fill"
        let tint:Color=owner==nil ? Color.primary.opacity(0.055):Color.accentColor.opacity(0.11)
        let selection=Binding<String>(
            get:{ model.gpuOptions.owner(for:host) ?? "" },
            set:{ model.gpuOptions.selectOwner($0,for:host) }
        )
        Menu {
            Picker("进程用户",selection:selection) {
                Text("全部用户").tag("")
                ForEach(model.gpuOwners(host),id:\.self) { name in
                    Text(verbatim:name+(name == model.gpuLogin(host) ? "（当前登录）":"")).tag(name)
                }
            }.pickerStyle(.inline).labelsHidden()
        } label: {
            Label(title,systemImage:icon)
        }
        .menuStyle(.borderlessButton).menuIndicator(.visible)
        .controlSize(.small).font(.caption.weight(.medium))
        .frame(width:compact ? 88:98,height:23)
        .padding(.horizontal,6)
        .background(tint,in:Capsule())
        .accessibilityLabel("筛选 GPU 进程用户，"+title)
        .help("进程用户："+title+"。只筛选这台服务器的进程，显存和利用率仍为整卡数据。")
    }
}

private struct GPUProcessList: View {
    @ObservedObject var model:ProxyModel
    let host:String
    let gpu:GPUDevice
    let jobs:GPUJobState
    var compact=false
    var body:some View {
        let owner=model.gpuOptions.owner(for:host)
        let rows=jobs.rows(gpu,owner:owner)
        let note=jobs.note(gpu,owner:owner,compact:compact)
        VStack(alignment:.leading,spacing:0) {
            if !compact {
                HStack(spacing:12) {
                    Text("运行进程").fontWeight(.semibold)
                    Spacer()
                    Text("tmux 会话 · 窗口.分屏").frame(width:184,alignment:.leading)
                    Text("运行时长").frame(width:112,alignment:.trailing)
                    Text("显存").frame(width:88,alignment:.trailing)
                }.padding(.trailing,34).frame(height:27).font(.caption).foregroundStyle(.secondary)
            }
            ForEach(Array(rows.prefix(compact ? 2:rows.count).enumerated()),id:\.offset) { index,job in
                if !compact && index>0 { Divider() }
                GPUProcessLine(model:model,host:host,job:job,compact:compact)
            }
            if compact && rows.count>2 {
                Button("另有 \(rows.count-2) 个进程 ›") {
                    model.gpuDetail=host+"/"+gpu.id
                    model.showAllGPUs()
                }.buttonStyle(.link).font(.caption).frame(height:20)
            }
            if !note.isEmpty {
                Text(note).font(.caption).foregroundStyle(.secondary).frame(maxWidth:.infinity,alignment:.leading).frame(height:compact ? 20:24)
            }
        }
    }
}


private struct HostGPUCard: View {
    @ObservedObject var model: ProxyModel
    let host: String
    private var options: GPUOptions { model.gpuOptions }

    private func version(_ title: String, _ text: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(verbatim: text).font(.callout.weight(.medium)).monospacedDigit()
                .lineLimit(1).minimumScaleFactor(0.85).textSelection(.enabled)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }

    private var jobs:GPUJobState? {
        guard let snap=model.gpuData[host], snap.fresh, snap.supportsJobs, options.showJobs else { return nil }
        return snap.jobs
    }
    private func height(_ gpu:GPUDevice) -> CGFloat {
        guard let jobs else { return 52 }
        let owner=options.owner(for:host)
        let count=jobs.rows(gpu,owner:owner).count
        let lines=min(2,count)*24 + (count>2 ? 20:0) + (jobs.note(gpu,owner:owner,compact:true).isEmpty ? 0:20)
        return CGFloat(62+lines)
    }
    private func row(_ gpu: GPUDevice) -> some View {
        VStack(spacing: 5) {
            HStack(spacing: 7) {
                Text("GPU \(gpu.index)").font(.callout.weight(.semibold))
                Text(verbatim: (gpu.mig ? "MIG · " : "") + gpu.name)
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1).help(gpu.name)
                Spacer(minLength: 0)
                if !gpu.mig, let free = gpu.free {
                    Text("可用 " + options.memory(free) + " " + options.unit)
                        .font(.callout.weight(.medium)).fixedSize()
                }
            }
            HStack(spacing: 12) {
                GPUMemoryBar(gpu: gpu)
                Text(options.memory(gpu.used) + " / " + options.memory(gpu.total) + " " + options.unit)
                    .font(.caption).foregroundStyle(.secondary).fixedSize()
                    .frame(width: options.mib ? 124 : 104, alignment: .trailing)
            }
            if let jobs {
                GPUProcessList(model:model,host:host,gpu:gpu,jobs:jobs,compact:true)
            }
        }
        .monospacedDigit().frame(height:height(gpu))
        .overlay(alignment:.bottom) {
            if jobs != nil && gpu.id != model.gpuData[host]?.devices.last?.id { Divider() }
        }
    }

    var body: some View {
        let snapshot = model.gpuData[host]
        let cards = snapshot?.devices ?? []
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 9) {
                GPUIcon(size: 22)
                    .foregroundStyle(Color.accentColor).frame(width: 34, height: 34)
                    .background(Color.accentColor.opacity(0.1), in: RoundedRectangle(cornerRadius: 9))
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: model.identifiedName(host)).font(.headline)
                        .lineLimit(1).truncationMode(.middle).help(model.hostInfo(host))
                    if let stamp = snapshot?.stamp {
                        Text("\(cards.count) 张 GPU  ·  更新于 " + stamp.formatted(date: .omitted, time: .standard))
                            .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                    }
                }
                Spacer(minLength: 2)
                if jobs != nil { GPUOwnerMenu(model:model,host:host,compact:true) }
                Button { model.refreshQuickGPU(host) } label: {
                    Image(systemName: "arrow.clockwise").frame(width: 24, height: 26)
                }
                .buttonStyle(.borderless)
                .help("刷新这台主机的 GPU（⌘R）").accessibilityLabel("刷新这台主机的 GPU")
            }
            if let info = model.state(for: host).gpuVersions {
                HStack(spacing: 12) {
                    version("NVIDIA 驱动", info.driver)
                    Divider()
                    version("驱动支持 CUDA", info.cuda)
                    Divider()
                    version("CUDA Toolkit", info.toolkit)
                }
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 12).padding(.vertical, 9)
                .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 9))
            }
            if let reason=snapshot?.reason, !reason.isEmpty {
                Label(reason + (cards.isEmpty ? "" : " · 以下为上次数据"),
                      systemImage: cards.isEmpty ? "info.circle" : "clock")
                    .font(.callout).foregroundStyle(cards.isEmpty ? Color.secondary : .orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if !cards.isEmpty {
                let contentHeight=cards.reduce(CGFloat.zero) { $0 + height($1) }
                let cap:CGFloat = jobs == nil ? 208:345
                ScrollView {
                    VStack(spacing: 0) {
                        ForEach(cards) { gpu in row(gpu) }
                    }.padding(.trailing, contentHeight > cap ? 13 : 0)
                }
                .frame(height: min(contentHeight,cap))
                .opacity(snapshot?.fresh == true ? 1 : 0.55)
            }
            Divider()
            HStack {
                if let best = snapshot?.best {
                    Text("单卡最多可用").foregroundStyle(.secondary)
                    Text(options.memory(best) + " " + options.unit).fontWeight(.semibold).monospacedDigit()
                }
                Spacer(minLength: 4)
                Button { model.showAllGPUs() } label: {
                    HStack(spacing: 3) {
                        Text("查看全部 GPU")
                        Image(systemName: "chevron.right").font(.caption.weight(.semibold))
                    }
                }.buttonStyle(.link)
            }.font(.callout)
        }
        .padding(17).frame(width: 382)
    }
}

private struct GPUMemoryBar: View {
    let gpu: GPUDevice
    var body: some View {
        GeometryReader { g in
            ZStack(alignment: .leading) {
                Capsule().fill(Color.secondary.opacity(0.14))
                Capsule().fill(gpu.tint).frame(width: g.size.width * CGFloat(gpu.fraction ?? 0))
            }
        }.frame(height: 5)
    }
}

private struct GPUCardRow: View {
    @ObservedObject var model:ProxyModel
    let host:String
    let gpu:GPUDevice
    private var options:GPUOptions { model.gpuOptions }
    private var key:String { host+"/"+gpu.id }
    private var expanded:Bool { model.gpuDetail==key }
    private var jobs:GPUJobState? {
        guard options.showJobs, let snap=model.gpuData[host], snap.fresh, snap.supportsJobs else { return nil }
        return snap.jobs
    }
    // Use the property wrapper when building with Command Line Tools without SwiftUIMacros.
    private typealias HoverState = SwiftUI.State<Bool>
    @HoverState private var hoveringCount=false
    private var countHint:String? {
        hoveringCount ? jobs?.countHelp(gpu,owner:options.owner(for:host)) : nil
    }
    @ViewBuilder private var jobCount: some View {
        if let jobs {
            // Reserve the badge without a spinner, placeholder count or layout shift.
            Color.clear.frame(width:gpu.mig ? 48:72,height:16).overlay(alignment:.leading) {
                if let count=jobs.count(gpu,owner:options.owner(for:host)) {
                    let badge=Text(count).font(.caption2).monospacedDigit()
                        .foregroundStyle(.secondary).fixedSize().padding(.horizontal,5).padding(.vertical,1)
                        .background(Color.primary.opacity(0.055),in:Capsule())
                    if let hint=jobs.countHelp(gpu,owner:options.owner(for:host)) {
                        badge.contentShape(Rectangle()).help(hint)
                            .onHover { hoveringCount=$0 }
                            .onDisappear { hoveringCount=false }
                    } else { badge }
                }
            }
        }
    }
    private func value(_ n:Double?,_ suffix:String) -> String {
        n.map { String(format:"%.0f",$0)+suffix } ?? "—"
    }
    private func copy(_ text:String) {
        let board=NSPasteboard.general
        board.clearContents()
        board.setString(text,forType:.string)
    }
    @ViewBuilder private var commands:some View {
        if !gpu.mig {
            Button("复制 "+gpu.command) { copy(gpu.command) }
            Button("复制 GPU UUID") { copy(gpu.id) }
        }
        Button("复制 "+gpu.watch) { copy(gpu.watch) }
        Button("复制 nvidia-smi") { copy("nvidia-smi") }
    }
    private var meter:some View {
        VStack(alignment:.leading,spacing:5) {
            HStack(spacing:4) {
                Text(options.memory(gpu.used)+" / "+options.memory(gpu.total)+" "+options.unit)
                Spacer()
                Text(value(gpu.fraction.map{$0*100},"%")).foregroundStyle(.secondary)
            }
            GPUMemoryBar(gpu: gpu)
        }
    }
    var body:some View {
        VStack(alignment:.leading,spacing:0) {
            HStack(spacing:14) {
                Button {
                    model.gpuDetail=expanded ? nil : key
                } label: {
                    HStack(spacing:14) {
                        HStack(spacing:7) {
                            Image(systemName:expanded ? "chevron.down":"chevron.right")
                                .font(.caption).foregroundStyle(.secondary).frame(width:9)
                            VStack(alignment:.leading,spacing:3) {
                                HStack(spacing:5) {
                                    Text("GPU \(gpu.index)" + (gpu.mig ? " · MIG" : "")).fontWeight(.semibold)
                                    jobCount
                                }
                                Text(verbatim:gpu.name).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            }
                        }.frame(width:148,alignment:.leading).help(countHint ?? gpu.name)
                        meter
                        Text(options.memory(gpu.free)+" "+options.unit).fontWeight(.medium).frame(width:95,alignment:.trailing)
                        Text(value(gpu.load,"%")).frame(width:66,alignment:.trailing)
                        if options.temperature { Text(value(gpu.temp,"°C")).frame(width:48,alignment:.trailing) }
                        if options.power { Text(value(gpu.watts," W")).frame(width:64,alignment:.trailing) }
                    }.contentShape(Rectangle())
                }.buttonStyle(.plain).help(countHint ?? "展开设备详情，右键复制 GPU 指令")
                Menu { commands } label: { Image(systemName:"ellipsis.circle") }
                    .menuStyle(.borderlessButton).menuIndicator(.hidden).frame(width:22)
                    .accessibilityLabel("GPU \(gpu.index) 指令")
            }.frame(height:52).font(.callout).monospacedDigit()
            if expanded {
                VStack(alignment:.leading,spacing:6) {
                    if let jobs {
                        GPUProcessList(model:model,host:host,gpu:gpu,jobs:jobs)
                            .foregroundStyle(Color.primary)
                        Divider()
                    } else if options.showJobs && model.gpuData[host]?.supportsJobs == false {
                        Text("当前隧道不支持进程信息，下次重新连接后可用。").font(.caption)
                    }
                    HStack {
                        Text(verbatim:gpu.name).fontWeight(.medium)
                        Spacer()
                        if options.power { Text("功耗上限 "+value(gpu.limit," W")) }
                    }
                    Text(verbatim:gpu.id).font(.system(.caption,design:.monospaced)).textSelection(.enabled)
                    if gpu.mig { Text("已启用 MIG，整卡显存不代表单个实例可用显存。") }
                    else { Text("编号为当前 SSH 环境中的设备序号，可能与训练进程内的编号不同。") }
                }.font(.callout).foregroundStyle(.secondary).padding(12)
                    .background(Color.primary.opacity(0.035),in:RoundedRectangle(cornerRadius:8)).padding(.bottom,10)
            }
        }.contentShape(Rectangle()).contextMenu { commands }
    }
}

private struct GPUBoard:View {
    @ObservedObject var model:ProxyModel
    private var options:GPUOptions { model.gpuOptions }
    private var current:[GPUDevice] { model.gpuHosts.compactMap{ model.gpuData[$0] }.filter(\.fresh).flatMap(\.devices) }
    private var columns:some View {
        HStack(spacing:14) {
            Text("设备").frame(width:148,alignment:.leading)
            Text("已用 / 总显存").frame(maxWidth:.infinity,alignment:.leading)
            Text("剩余显存").frame(width:95,alignment:.trailing)
            Text("GPU 利用率").frame(width:66,alignment:.trailing)
            if options.temperature { Text("温度").frame(width:48,alignment:.trailing) }
            if options.power { Text("功耗").frame(width:64,alignment:.trailing) }
            Color.clear.frame(width:22,height:1)
        }.font(.caption).foregroundStyle(.secondary).padding(.top,10)
    }
    private func version(_ label: String, _ value: String, help: String) -> some View {
        HStack(spacing: 6) {
            Text(label).foregroundStyle(.secondary)
            Text(verbatim: value).fontWeight(.medium).monospacedDigit().textSelection(.enabled)
        }
        .font(.callout).fixedSize().help(help)
    }
    @ViewBuilder private func versions(_ host: String) -> some View {
        let state = model.state(for: host)
        if let info = state.gpuVersions {
            HStack(spacing: 16) {
                version("NVIDIA 驱动", info.driver, help: "服务器上的 NVIDIA 驱动版本")
                Divider().frame(height: 12)
                version("驱动支持 CUDA", info.cuda, help: "nvidia-smi 报告的驱动支持的最高 CUDA 版本")
                Divider().frame(height: 12)
                version("CUDA Toolkit", info.toolkit, help: "当前 SSH 环境中 nvcc 的版本。未找到时请检查 PATH。")
            }
            .padding(.top, 1).padding(.bottom, 12)
        } else if !state.gpuChannel.isEmpty && !state.gpuChannel.hasPrefix("v2-") {
            Text("下次连接后可查看驱动和 CUDA 版本").font(.caption)
                .foregroundStyle(.secondary).padding(.bottom, 10)
        }
    }
    private func group(_ host:String) -> some View {
        let snap=model.gpuData[host]
        let cards=snap?.devices ?? []
        return VStack(alignment:.leading,spacing:0) {
            HStack(spacing:9) {
                Image(systemName:"server.rack").foregroundStyle(Color.accentColor)
                Text(verbatim:model.identifiedName(host)).font(.headline).lineLimit(1).truncationMode(.middle)
                    .help(model.hostInfo(host))
                if !cards.isEmpty { Text("\(cards.count) 张").foregroundStyle(.secondary) }
                if options.showJobs, snap?.supportsJobs == true {
                    GPUOwnerMenu(model:model,host:host).fixedSize()
                }
                Spacer(minLength:0)
                if let stamp=snap?.stamp {
                    Text("更新于 "+stamp.formatted(date:.omitted,time:.standard)).font(.caption)
                        .monospacedDigit().foregroundStyle(.secondary)
                }
            }.padding(.vertical,11)
            versions(host)
            Divider()
            if let reason=snap?.reason, !reason.isEmpty {
                Label(reason + (cards.isEmpty ? "" : " · 以下为上次数据"),
                      systemImage:cards.isEmpty ? "info.circle" : "clock")
                    .font(.callout).foregroundStyle(cards.isEmpty ? Color.secondary : Color.orange).padding(.vertical,12)
            }
            if !cards.isEmpty {
                columns
                ForEach(cards) { card in
                    GPUCardRow(model:model,host:host,gpu:card).opacity(snap?.fresh==true ? 1:0.55)
                }
            }
        }.padding(.horizontal,15).padding(.bottom,3)
            .background(Color(nsColor:.controlBackgroundColor),in:RoundedRectangle(cornerRadius:12))
            .overlay(RoundedRectangle(cornerRadius:12).strokeBorder(Color.primary.opacity(0.09)))
    }
    var body:some View {
        VStack(alignment:.leading,spacing:12) {
            HStack(spacing:12) {
                Text("GPU 监控").font(.headline)
                if options.enabled {
                    Text("\(model.gpuHosts.count) 台在线" + (current.isEmpty ? "" : " · \(current.count) 张已读取"))
                        .foregroundStyle(.secondary)
                    if let best=current.filter({!$0.mig}).compactMap(\.free).max() {
                        Divider().frame(height:14)
                        Text("单卡最多可用 " + options.memory(best) + " " + options.unit).monospacedDigit()
                    }
                }
                Spacer()
                Button { model.gpuSettings() } label: { Label("监控设置",systemImage:"slider.horizontal.3") }
                Button { model.refreshGPU(force:true) } label: { Label("刷新",systemImage:"arrow.clockwise") }
                    .disabled(!options.enabled || model.gpuHosts.isEmpty).help("刷新显存及驱动和 CUDA 版本（⌘R）")
            }
            if !options.enabled || model.gpuHosts.isEmpty {
                VStack(spacing:12) {
                    GPUIcon(size: 40).foregroundStyle(.secondary)
                    Text(options.enabled ? "请先连接一台服务器" : "GPU 监控已关闭").font(.headline)
                    Button(options.enabled ? "前往代理" : "启用 GPU 监控") {
                        if options.enabled { model.gpuView=false } else { model.gpuOptions.enabled=true }
                    }
                }.frame(maxWidth:.infinity,maxHeight:.infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing:12) {
                        ForEach(model.gpuHosts,id:\.self) { host in group(host) }
                    }.padding(.trailing,3)
                }
                HStack {
                    Text(options.showJobs ? "展开显卡查看进程，点击蓝色 tmux 标签用 Ghostty 打开。" : "点击设备查看详情，右键复制命令。")
                    Spacer()
                    Text("设备每 \(model.gpuDetail == nil ? options.foreground : 2) 秒刷新")
                }.font(.caption).foregroundStyle(.secondary)
            }
        }.frame(maxWidth:.infinity,maxHeight:.infinity)
    }
}

private struct GPUPreferences:View {
    @ObservedObject var model:ProxyModel
    var body:some View {
        Section {
            Toggle("启用 GPU 监控",isOn:$model.gpuOptions.enabled)
            Toggle("在菜单栏卡片显示摘要",isOn:$model.gpuOptions.tray)
            Toggle("显示 GPU 进程与 tmux",isOn:$model.gpuOptions.showJobs)
        } header: { Text("NVIDIA GPU") } footer: { Text("进程摘要按后台频率更新。展开显卡或打开快捷弹窗时，才查询本账号的脚本名和 tmux，不传输完整命令行。") }
        Section("刷新频率") {
            Picker("GPU 页面",selection:$model.gpuOptions.foreground) {
                ForEach([2,3,5,10,30],id:\.self) { Text("\($0) 秒").tag($0) }
            }
            Picker("后台",selection:$model.gpuOptions.background) {
                Text("暂停").tag(0)
                ForEach([30,60,120,300],id:\.self) { Text("\($0) 秒").tag($0) }
            }
        }
        Section("设备信息") {
            Picker("显存单位",selection:$model.gpuOptions.mib) { Text("GiB").tag(false); Text("MiB").tag(true) }
            Toggle("显示温度",isOn:$model.gpuOptions.temperature)
            Toggle("显示功耗",isOn:$model.gpuOptions.power)
        }
        Button("恢复 GPU 默认值") { model.gpuOptions=GPUOptions() }
    }
}


// Request the current display's peak only while a transition is in progress.
private enum PanelFrameRate {
    static func range(_ fps: Int) -> CAFrameRateRange {
        guard fps > 0 else { return .default }
        let peak = Float(fps)
        return CAFrameRateRange(minimum: peak, maximum: peak, preferred: peak)
    }

    @MainActor static func peak(for window: NSWindow?) -> Int {
        (window?.screen ?? NSScreen.main)?.maximumFramesPerSecond ?? 0
    }
}

// Drive only the selector. Publishing these frames on ProxyModel would redraw the host list.
@MainActor
private final class SwitchMotion: NSObject, ObservableObject {
    @Published private(set) var position: CGFloat
    private var start: CGFloat = 0
    private var end: CGFloat = 0
    private var began: CFTimeInterval?
    private var interval: CFTimeInterval = 0
    private let duration: CFTimeInterval = 0.16
    private var stopFrames: (() -> Void)?
    private var deadline: DispatchWorkItem?

    init(gpu: Bool) { position = gpu ? 1 : 0 }

    func move(to gpu: Bool, window: NSWindow?, reduceMotion: Bool) {
        cancel()
        start = position
        end = gpu ? 1 : 0
        let peak = PanelFrameRate.peak(for: window)
        guard start != end, !reduceMotion, let window, window.isVisible,
              !window.isMiniaturized, peak > 0 else { position = end; return }
        began = nil
        interval = 1 / Double(peak)
        if #available(macOS 14.0, *) {
            let link = window.displayLink(target: self, selector: #selector(frame(_:)))
            link.preferredFrameRateRange = PanelFrameRate.range(peak)
            stopFrames = { link.invalidate() }
            link.add(to: .main, forMode: .common)
        } else {
            // macOS 13 predates NSWindow.displayLink.
            let timer = Timer(timeInterval: interval, target: self,
                              selector: #selector(legacyFrame(_:)), userInfo: nil, repeats: true)
            stopFrames = { timer.invalidate() }
            RunLoop.main.add(timer, forMode: .common)
        }
        // A display link can stop firing when a window is hidden mid-transition.
        let finish = DispatchWorkItem { [weak self] in self?.finish() }
        deadline = finish
        DispatchQueue.main.asyncAfter(deadline: .now() + duration + 0.08, execute: finish)
    }

    @available(macOS 14.0, *)
    @objc private func frame(_ link: CADisplayLink) { advance(link.targetTimestamp) }
    @objc private func legacyFrame(_ timer: Timer) { advance(CACurrentMediaTime()) }

    private func advance(_ time: CFTimeInterval) {
        // Display link startup can take several frames. Start on the first drawable frame.
        let origin = began ?? (time - interval)
        began = origin
        let t = CGFloat(max(0, (time - origin) / duration))
        if t >= 1 { finish(); return }
        position = start + (end - start) * t * t * (3 - 2 * t)
    }

    private func cancel() {
        deadline?.cancel()
        deadline = nil
        stopFrames?()
        stopFrames = nil
    }

    func finish() {
        guard stopFrames != nil else { return }
        cancel()
        position = end
    }
}

private struct PanelViewSwitch: View {
    @Binding var gpu: Bool
    let window: NSWindow?
    @StateObject private var motion: SwitchMotion

    init(gpu: Binding<Bool>, window: NSWindow?) {
        _gpu = gpu
        self.window = window
        let initial = gpu.wrappedValue
        _motion = StateObject(wrappedValue: SwitchMotion(gpu: initial))
    }
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private let half: CGFloat = 87
    private let height: CGFloat = 29

    private func label(_ isGPU: Bool, _ title: String, selected: Bool) -> some View {
        HStack(spacing: 6) {
            if isGPU { GPUIcon(size: 17) }
            else { Image(systemName: "network").font(.system(size: 14, weight: .medium)).frame(width: 17) }
            Text(title).font(.system(size: 13, weight: selected ? .semibold : .medium))
        }
        .foregroundStyle(selected ? Color.white : Color.primary.opacity(contrast == .increased ? 1 : 0.69))
    }

    private func tab(_ isGPU: Bool, title: String) -> some View {
        let selected = gpu == isGPU
        let weight = Double(isGPU ? motion.position : 1 - motion.position)
        return Button {
            if !selected { gpu = isGPU }
        } label: {
            ZStack {
                label(isGPU, title, selected: false).opacity(1 - weight)
                label(isGPU, title, selected: true).opacity(weight)
            }
            .frame(width: half, height: height)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(isGPU ? "查看 GPU 与显存" : "管理代理连接")
        .accessibilityLabel(title)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    var body: some View {
        let track = RoundedRectangle(cornerRadius: 11, style: .continuous)
        let thumb = RoundedRectangle(cornerRadius: 8, style: .continuous)
        let blue = contrast == .increased ? Color(red: 0.07, green: 0.28, blue: 0.68)
            : Color(red: 0.13, green: 0.39, blue: 0.84)
        HStack(spacing: 0) {
            tab(false, title: "代理")
            tab(true, title: "GPU")
        }
        .background {
            thumb.fill(blue.gradient)
                .overlay(thumb.strokeBorder(.white.opacity(0.16), lineWidth: 0.5))
                .shadow(color: blue.opacity(0.2), radius: 2, y: 1)
                .frame(width: half, height: height)
                .offset(x: (motion.position - 0.5) * half)
                .allowsHitTesting(false)
        }
        .padding(3)
        .background(track.fill(Color.primary.opacity(scheme == .dark ? 0.10 : 0.055)))
        .overlay(track.strokeBorder(Color.primary.opacity(contrast == .increased ? 0.44 : 0.09), lineWidth: 0.5)
            .allowsHitTesting(false))
        .accessibilityElement(children: .contain)
        .accessibilityLabel("视图")
        .onChange(of: gpu) { target in motion.move(to: target, window: window, reduceMotion: reduceMotion) }
        .onChange(of: reduceMotion) { if $0 { motion.finish() } }
        .onDisappear { motion.finish() }
    }
}

private struct ClashPortSheet: View {
    @ObservedObject var model: ProxyModel
    @ObservedObject var draft: ClashDraft
    private var port:Int? { draft.port(model) }
    private var affected:[String] { model.affectedByClash(port) }
    private var reconnect:Bool { !affected.isEmpty }
    private var confirmation:String {
        let list = draft.approved.map { "\(model.name($0.host)) · \($0.remote) → \(ProxyPort.label(draft.approvedPort))" }
        return (list.prefix(5) + (list.count > 5 ? ["另有 \(list.count-5) 台"] : [])).joined(separator:"\n") +
            "\n\n将逐台重连并验证，期间该主机的代理请求可能短暂中断。"
    }
    private func close() {
        if model.clashEditor === draft { model.clashEditor = nil }
    }
    private var summary:some View {
        HStack(spacing:12) {
            Image(systemName:"desktopcomputer").font(.system(size:19,weight:.medium))
                .foregroundStyle(Color.accentColor).frame(width:38,height:38)
                .background(Color.accentColor.opacity(0.10),in:RoundedRectangle(cornerRadius:10))
            VStack(alignment:.leading,spacing:3) {
                Text("Mac · Clash 端口").font(.title3.weight(.semibold))
                Text("当前 \(model.clashMode)  ·  127.0.0.1:\(ProxyPort.label(model.clashPort))")
                    .font(.callout).monospacedDigit().foregroundStyle(.secondary)
            }
            Spacer()
            Button("恢复默认") {
                draft.automatic = true
                if let factory = model.factoryClashPort { draft.input = String(factory) }
                model.detectedClashPort = ClashSource.detect()
            }.buttonStyle(.link).help("恢复自动跟随。无法识别时，先验证出厂端口。")
        }
    }
    private var listener:some View {
        VStack(alignment:.leading,spacing:12) {
            Picker("端口来源",selection:$draft.automatic) {
                Text("自动跟随").tag(true)
                Text("手动指定").tag(false)
            }.pickerStyle(.segmented).labelsHidden()
            HStack(spacing:8) {
                if draft.automatic {
                    Text(model.detectedClashPort == nil ? "未识别 · 验证默认端口" : "Clash Verge 混合端口")
                    Spacer()
                    Text(ProxyPort.label(port))
                        .monospacedDigit().fontWeight(.medium)
                } else {
                    Text("127.0.0.1").foregroundStyle(.secondary).monospacedDigit()
                    TextField("1–65535",text:$draft.input)
                        .textFieldStyle(.roundedBorder).monospacedDigit().frame(width:82)
                    Spacer()
                }
                Button("检测端口") { model.checkClash(draft,save:false) }
                    .disabled(!draft.automatic && port == nil)
            }.frame(height:24)
            Group {
                if draft.busy {
                    HStack(spacing:6) {
                        ProgressView().controlSize(.small)
                        Text("正在验证 HTTP 代理与两项 HTTPS 访问…")
                    }
                } else if let result = draft.result {
                    Label(result.text,systemImage:result.passed ? "checkmark.circle.fill" : "exclamationmark.circle")
                        .foregroundStyle(result.passed ? Color.green : Color.orange)
                } else if port == nil {
                    Text(draft.automatic ? "未识别到混合端口，可手动填写本机 HTTP 或混合端口。" : "端口号应为 1–65535 的整数。")
                        .foregroundStyle(Color.orange)
                } else {
                    Text("保存前会验证 OpenAI 和 Hugging Face 的 HTTPS 访问。")
                }
            }.font(.callout).foregroundStyle(.secondary)
                .frame(maxWidth:.infinity,minHeight:20,alignment:.leading)
        }
    }
    private var saveSummary:some View {
        VStack(alignment:.leading,spacing:6) {
            if reconnect {
                Label("保存后将逐台重连 \(affected.count) 台主机，代理可能短暂中断。",systemImage:"arrow.triangle.2.circlepath")
                    .foregroundStyle(Color.orange)
                Text("当前映射  " + affected.prefix(2).map { model.name($0) + "  " + model.mapping($0) }.joined(separator:"    ·    ") +
                     (affected.count > 2 ? "    另有 \(affected.count-2) 台" : ""))
                    .lineLimit(1).truncationMode(.tail).font(.caption).monospacedDigit().foregroundStyle(.secondary)
            } else if port != nil && model.retryWillFollowClash(port) {
                Label("正在等待 Clash 的隧道会自动重试此端口。",systemImage:"arrow.clockwise").foregroundStyle(.secondary)
            } else if port != nil {
                Label(model.states.values.contains(where:{ $0.active }) ?
                      "当前连接已使用此端口，无需重连。" : "当前没有已连接的主机，保存后用于新连接。",
                      systemImage:"checkmark.circle").foregroundStyle(.secondary)
            } else {
                Text("选择有效端口后，将显示需要重连的主机。").foregroundStyle(.secondary)
            }
        }.font(.callout).frame(maxWidth:.infinity,alignment:.leading)
    }
    var body:some View {
        VStack(alignment:.leading,spacing:16) {
            Group {
                summary
                listener
                Divider()
                saveSummary
            }.disabled(draft.busy)
            Text("仅更改本应用的转发目标。请先在 Clash 中开启对应端口，服务器端口和 Codex 配置保持不变。")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
            HStack {
                if let previous = model.previousClash, previous.port != model.clashPort {
                    Button("用上次端口 " + String(previous.port)) { draft.use(previous.port) }
                        .buttonStyle(.link).disabled(draft.busy)
                } else if let factory = model.factoryClashPort, !draft.automatic {
                    Button("默认端口 " + String(factory)) { draft.use(factory) }
                        .buttonStyle(.link).disabled(draft.busy)
                }
                Spacer()
                Button("取消",action:close).keyboardShortcut(.cancelAction)
                Button(reconnect ? "保存并重连" : "保存") { model.checkClash(draft,save:true) }
                    .keyboardShortcut(.defaultAction).disabled(draft.busy || !model.hasClashChanges(draft))
            }
        }
        .padding(22).frame(width:460)
        .background(SheetCloseTarget { close() })
        .alert("切换 \(draft.approved.count) 台主机的本机端口？",isPresented:$draft.confirm) {
            Button("取消",role:.cancel) {}
            Button("确认重连") { model.checkClash(draft,save:true,confirmed:true) }
        } message: { Text(confirmation) }
    }
}

private struct ProxyPanel: View {
    @ObservedObject var model: ProxyModel
    private let blue = Color(red: 0.22, green: 0.43, blue: 0.88)

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            header
            if model.gpuView {
                GPUBoard(model:model)
            } else {
            HStack(spacing: 10) {
                remotePorts
                Image(systemName: "arrow.right").foregroundStyle(.secondary)
                portCard("Mac · Clash", port: model.clashPort, icon: "desktopcomputer").frame(width:222)
            }
            // Keep wide host rows from shifting the header at the minimum window width.
            servers.frame(minWidth: 0, maxWidth: .infinity)
            if let host = model.outputHost { terminal(host) }
            if !model.clearShown && !model.clearResult.isEmpty {
                HStack {
                    Label(model.clearResult,systemImage:model.clearSucceeded ? "checkmark.circle" : "exclamationmark.circle")
                        .font(.callout).foregroundStyle(model.clearSucceeded ? Color.green : Color.orange)
                    Button { model.clearResult = "" } label: { Image(systemName:"xmark") }
                        .buttonStyle(.plain).accessibilityLabel("关闭清除结果")
                }
            }
            if let message = model.message {
                Label(message, systemImage: "exclamationmark.circle").textSelection(.enabled)
                    .font(.callout).foregroundStyle(.orange)
            }
            if let success = model.keySetupSuccess {
                Label(success, systemImage: "checkmark.circle.fill").textSelection(.enabled)
                    .font(.callout).foregroundStyle(.green)
            }
            footer
            }
        }
        .padding(24)
        .frame(minWidth: 864, minHeight: model.outputHost == nil ? 460 : 612)
        .background(Color(nsColor: .windowBackgroundColor))
        .tint(blue)
        .alert("同步此主机的密钥路径？",isPresented:Binding(
            get:{ model.pendingIdentity != nil },set:{ if !$0 { model.pendingIdentity = nil } }),presenting:model.pendingIdentity) { plan in
            Button("保留原配置",role:.cancel) { model.message="公钥已通过验证，已保留本机 SSH 配置。" }
            Button("备份并同步") { model.confirmIdentity(plan) }
        } message: { plan in
            Text("\(plan.target.account) · \(plan.target.hostname):\(plan.target.port)\n原路径　\(plan.previous.joined(separator:"、"))\n新路径　\(plan.path)\n仅调整这个别名，保留共享规则。普通 SSH 验证失败时恢复原配置。")
        }
        .alert("恢复远程备份？",isPresented:Binding(
            get:{ model.syncPrompt != nil },set:{ if !$0 { model.syncPrompt = nil } }),presenting:model.syncPrompt) { host in
            Button("取消",role:.cancel) {}
            Button("恢复备份",role:.destructive) { model.requestSync(host,restore:true) }
        } message: { host in
            Text(model.hostInfo(host) + "\n关闭此主机的自动同步，恢复首次同步前的文件，包括 Codex 的 PATH。若要保留 Codex 的命令路径，请改用「一键清除」。")
        }
        .sheet(item:model.clashSheet(settings:false)) { ClashPortSheet(model:model,draft:$0) }
        .sheet(isPresented:$model.tmuxShown) { TmuxSheet(model:model) }
        .sheet(isPresented:$model.clearShown,onDismiss:{
            if let host = model.nextSetupAfterClear {
                model.nextSetupAfterClear = nil
                if model.setupRun == nil && model.visibleHosts.contains(host) { model.showSetup(host) }
            }
        }) { ClearProxySheet(model:model) }
        .sheet(item:$model.codeFolders) { request in
            CodeFolderSheet(model:model,folders:request)
        }
        .sheet(item:$model.hostEditor) { request in
            if request.editPort, let host = request.host { PortSheet(model:model,host:host) }
            else { HostEditor(model:model,target:request.host) }
        }
        .sheet(isPresented:$model.codexPanel,onDismiss:{
            if let target = model.nextProxyHost {
                model.nextProxyHost = nil
                model.showSetup(target.isEmpty ? nil : target,install:false)
            }
        }) { CodexInstallSheet(model:model) }
        .sheet(isPresented:$model.setupShown,onDismiss:{
            if let target = model.nextCodexHost {
                model.nextCodexHost = nil
                model.showCodex(target)
            }
        }) { SetupSheet(model:model) }
        .sheet(isPresented:$model.addingSSH,onDismiss:{ model.proxyAfterSSH = false }) { NewSSHSheet(model:model) }
        .sheet(item: $model.keySetupTarget) { target in KeySetupSheet(model:model,offered:target) }
    }

    private var header: some View {
        HStack(spacing: 12) {
            Image(nsImage: NSApplication.shared.applicationIconImage)
                .resizable()
                .interpolation(.high)
                .scaledToFit()
                // The app icon includes transparent padding around the tile.
                .frame(width: 56, height: 56)
                .frame(width: 46, height: 46)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text("服务器代理").font(.system(size: 26, weight: .semibold))
                Text(model.gpuView ? "显存、计算利用率与设备状态" : "选择服务器，经 SSH 转发到本机 Clash")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            pill(model.clashReachable.map { $0 ? "Clash 可达" : "Clash 不可达" } ?? "检查 Clash…",
                 color: model.clashReachable.map { $0 ? .green : .red } ?? .secondary)
            Button { model.showSettings() } label: {
                Image(systemName:"gearshape").font(.system(size:17)).padding(5)
            }.buttonStyle(.plain).keyboardShortcut(",", modifiers:.command).help("设置（⌘,）").accessibilityLabel("设置")
        }
        .overlay { PanelViewSwitch(gpu: $model.gpuView, window: model.mainWindow) }
    }

    private var remotePorts: some View {
        let hosts = model.connectedHosts
        return VStack(alignment:.leading,spacing:5) {
            HStack {
                Label("远程代理端口",systemImage:"server.rack")
                Text("·  \(hosts.count) 台已连接")
                if hosts.count > 4 {
                    Label("滚动查看更多",systemImage:"arrow.up.arrow.down").font(.caption)
                }
                Spacer()
                Text("127.0.0.1").font(.system(.caption,design:.monospaced))
            }.font(.callout.weight(.medium)).foregroundStyle(.secondary)
            Group {
                if hosts.isEmpty {
                    Text("默认 \(ProxyPort.label(model.defaultPort)) · 可在「编辑」中为每台主机设置")
                        .foregroundStyle(.secondary).font(.callout)
                } else if hosts.count <= 2 {
                    portGrid(hosts)
                } else {
                    ScrollView { portGrid(hosts).padding(.trailing,8) }
                }
            }.frame(height:46)
        }
        .padding(14).frame(maxWidth:.infinity,alignment:.leading)
        .background(blue.opacity(0.09),in:RoundedRectangle(cornerRadius:13))
    }

    @ViewBuilder private func syncMenu(_ host:String) -> some View {
        let state = model.state(for:host)
        Divider()
        Button("② 配置代理…") { model.showSetup(host,install:false) }
            .disabled(model.reading || model.setupRun != nil)
        if state.phase == .connected {
            Button("③ 配置 Codex…") { model.showCodex(host) }
        }
        Divider()
        Button("一键清除配置…") { model.showClear(host) }
            .disabled(model.reading || model.clearing != nil)
        Button("一键配置…") { model.showSetup(host) }
            .disabled(model.reading || model.setupRun != nil)
        if state.phase == .connected {
            Divider()
            Text(model.syncHeld(host) ? "自动同步已暂停 · 请在第 2 步确认命令" : "远端配置 · " + state.syncDescription)
            if let names = state.commands {
                Menu("复制代理命令") {
                    ForEach([names.on,names.off,names.test,names.status],id:\.self) { command in
                        Button(command) { copyHostText(command) }
                    }
                }
            }
            Button("恢复远端备份…") { model.syncPrompt = host }
                .disabled(!model.canSync(host,restore:true))
        }
    }

    private func portTip(_ host:String) -> String {
        let next = model.configuredPort(host)
        var text = model.hostInfo(host) + "\n" + model.proxyAddress(host)
        text += "\n远端配置 · " + model.state(for:host).syncDescription
        if model.waitsForClash(host) {
            text += "\n本机端口待切换 · \(model.mapping(host))，下次使用 \(ProxyPort.label(model.clashPort))"
        }
        text += next == model.currentPort(host) ? "\n点击编辑，右键复制代理地址" : "\n下次连接使用 \(ProxyPort.label(next))"
        return text
    }

    private func portGrid(_ hosts:[String]) -> some View {
        LazyVGrid(columns:Array(repeating:GridItem(.flexible(),spacing:18),count:min(2,hosts.count)),spacing:4) {
            ForEach(hosts,id:\.self) { host in
                let port = model.currentPort(host)
                let next = model.configuredPort(host)
                let pendingLocal = model.waitsForClash(host)
                Button { model.hostEditor = HostEditRequest(host:host,editPort:true) } label: {
                    HStack(spacing:7) {
                        Text(verbatim:model.name(host)).lineLimit(1).truncationMode(.middle)
                            .font(.system(size:13,weight:.medium))
                        if next != port || pendingLocal {
                            Image(systemName:"clock").foregroundStyle(.orange)
                        }
                        let sync = model.state(for:host)
                        if model.syncEnabled(host) || !["","ready"].contains(sync.syncCode) {
                            Image(systemName:sync.syncIcon).foregroundStyle(sync.syncColor)
                                .help(sync.syncDescription)
                        }
                        Text(ProxyPort.label(port)).font(.system(size:hosts.count < 3 ? 19 : 15,weight:.semibold,design:.monospaced))
                            .foregroundStyle(blue).fixedSize()
                    }
                    .frame(maxWidth:.infinity,alignment:.leading).frame(height:hosts.count < 3 ? 32 : 21)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(portTip(host))
                .contextMenu {
                    CodeMenuItem(model:model,host:host)
                    Divider()
                    Button("复制代理地址") { copyHostText(model.proxyAddress(host)) }.disabled(portUnavailable(host))
                    Button("编辑代理端口…") { model.hostEditor = HostEditRequest(host:host,editPort:true) }
                    syncMenu(host)
                }
            }
        }
    }

    private func portCard(_ label: String, port: Int?, icon: String) -> some View {
        Button { model.editClash() } label: {
            VStack(alignment:.leading,spacing:5) {
                HStack(spacing:5) {
                    Label(label,systemImage:icon).font(.callout.weight(.medium)).foregroundStyle(.secondary)
                    Spacer()
                    Text(model.followClash ? "自动" : "手动").font(.caption).foregroundStyle(.secondary)
                    Image(systemName:"pencil").font(.callout.weight(.semibold)).foregroundStyle(blue)
                }
                HStack(alignment:.firstTextBaseline,spacing:8) {
                    Text(ProxyPort.label(port)).font(.system(size:25,weight:.semibold,design:.monospaced))
                    Text("127.0.0.1").font(.system(.caption,design:.monospaced)).foregroundStyle(.secondary)
                }.frame(height:46)
            }
            .padding(14).frame(maxWidth:.infinity,alignment:.leading)
            .background(blue.opacity(0.09),in:RoundedRectangle(cornerRadius:13))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(model.switchingClash || model.clashEditor != nil)
        .help("编辑本机 Clash 端口 · " + model.clashSummary)
        .accessibilityLabel("编辑本机 Clash 端口 " + ProxyPort.label(port))
    }

    private func hostAction(_ title: String, icon: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 4) {
                Image(systemName: icon).frame(width: 14, height: 14).accessibilityHidden(true)
                Text(title)
            }
            .font(.system(size: 13, weight: .medium))
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 3)
            .frame(height: 24)
            .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .accessibilityLabel(title)
    }

    private var servers: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("SSH 主机").font(.headline)
                hostAction("编辑", icon: "pencil") { model.hostEditor = HostEditRequest() }
                    .disabled(model.reading || model.hosts.isEmpty)
                    .help("选择显示的主机并修改显示名称")
                if model.visibleHosts.count < model.hosts.count {
                    Text("\(model.visibleHosts.count) / \(model.hosts.count)").font(.caption)
                        .monospacedDigit().foregroundStyle(.secondary).help("已显示 / 全部主机")
                }
                Spacer()
                if !model.selected.isEmpty {
                    Text("已选 \(model.selected.count) 台").font(.caption).foregroundStyle(.secondary)
                }
                hostAction("新建 SSH", icon:"1.circle") { model.addingSSH = true }
                    .disabled(model.reading || model.launching)
                    .help("第 1 步 · 粘贴 SSH 命令或手动添加主机")
                hostAction("配置代理", icon:"2.circle") { model.showSetup(install:false) }
                    .disabled(model.reading || model.launching || model.setupRun != nil)
                    .help("第 2 步 · 连接 SSH 并配置代理端口，不安装 Codex")
                hostAction("配置 Codex", icon:"3.circle") { model.showCodex() }
                    .help("第 3 步 · 检查安装、修复 PATH 并验证登录和桌面端环境")
                Divider().frame(height:14)
                hostAction(model.setupRun == nil ? "一键配置" : "配置进度", icon:"wand.and.stars") { model.showSetup() }
                    .disabled(model.reading || model.launching)
                    .help("为已添加的主机依次执行第 2 步和第 3 步")
                ViewThatFits(in:.horizontal) {
                    hostAction(model.clearing == nil ? "一键清除" : "清除进度", icon:"eraser") { model.showClear() }
                    Button { model.showClear() } label: { Image(systemName:"eraser").padding(4) }
                        .buttonStyle(.borderless).accessibilityLabel("一键清除配置")
                }
                .disabled(model.reading || model.launching || model.hosts.isEmpty)
                .help("一键清除指定主机的远程代理配置，保留 SSH 和 Codex")
                Divider().frame(height:14)
                Button { model.loadHosts() } label: {
                    Image(systemName: "arrow.clockwise").padding(4)
                }
                .buttonStyle(.borderless)
                .disabled(model.reading || model.launching)
                .help("重新读取 SSH 配置")
                .accessibilityLabel("刷新 SSH 主机")
                Button { model.disconnectAll() } label: {
                    Image(systemName: "power")
                        .foregroundStyle(model.canDisconnectAll ? Color.red : Color.secondary)
                        .padding(4)
                }
                .buttonStyle(.borderless)
                .disabled(!model.canDisconnectAll)
                .help("断开所有 SSH 隧道并取消重连")
                .accessibilityLabel("全部断开")
            }
            let visible = model.visibleHosts
            ScrollView {
                VStack(spacing: 0) {
                    if visible.isEmpty && !model.hosts.isEmpty {
                        Button("已隐藏全部主机，点此编辑") { model.hostEditor = HostEditRequest() }
                            .buttonStyle(.link).padding(20).frame(maxWidth:.infinity)
                    } else if model.hosts.isEmpty {
                        Text(model.reading ? "正在读取 SSH 配置…" : "没有找到主机，请点击「① 新建 SSH」。")
                            .font(.callout).foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(14)
                    }
                    ForEach(visible, id: \.self) { host in
                        row(host)
                        if host != visible.last { Divider().padding(.horizontal, 14) }
                    }
                }
            }
            .frame(minHeight: 182, maxHeight: .infinity)
            .clipShape(RoundedRectangle(cornerRadius: 12))
            .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.primary.opacity(0.09)))
        }
    }

    // Keep the same grid for idle, connecting, healthy and error states.
    private func row(_ host: String) -> some View {
        let status = model.state(for: host)
        let selection = Binding<Bool>(
            get: { model.selected.contains(host) },
            set: { checked in
                guard !model.state(for: host).active else { return }
                if checked { model.selected.insert(host) } else { model.selected.remove(host) }
            }
        )
        return HStack(spacing: 8) {
            HStack(spacing: 8) {
                Group {
                    if status.active {
                        Image(systemName: status.icon)
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(status.color)
                            .accessibilityHidden(true)
                    } else {
                        Toggle(host, isOn: selection)
                            .labelsHidden()
                            .toggleStyle(.checkbox)
                            .accessibilityLabel(model.identifiedName(host))
                    }
                }
                .frame(width: 18)
                VStack(alignment:.leading,spacing:3) {
                    Text(verbatim:model.name(host))
                        .font(.system(size:14,weight:.semibold)).foregroundStyle(.primary)
                    Text(verbatim:model.endpoints[host] ?? (model.reading ? "正在读取地址…" : "SSH 别名 · \(host)"))
                        .font(.system(size:11)).monospacedDigit().foregroundStyle(.secondary)
                        .minimumScaleFactor(0.92).textSelection(.enabled)
                }
                .lineLimit(1).truncationMode(.middle)
                .frame(minWidth:135,idealWidth:198,maxWidth:226,alignment:.leading)
                .contentShape(Rectangle())
                .onTapGesture { if !status.active { selection.wrappedValue.toggle() } }
                .help(model.hostInfo(host))
                Group {
                    if !status.clashDown && !status.readings.isEmpty {
                        Grid(alignment: .leading, horizontalSpacing: 6, verticalSpacing: 3) {
                            ForEach(status.readings, id: \.site) { reading in
                                GridRow {
                                    Text(reading.site).fixedSize(horizontal: true, vertical: false)
                                    Text(reading.result).gridCellColumns(reading.latency == nil ? 2 : 1)
                                    if let latency = reading.latency {
                                        Text(latency).gridColumnAlignment(.trailing)
                                    }
                                }
                            }
                        }
                        .lineLimit(1).minimumScaleFactor(0.85)
                    } else {
                        Text(status.detail).lineSpacing(2).lineLimit(2)
                    }
                }
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(.primary).monospacedDigit()
                .frame(minWidth:176,maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
                .help(status.detail)
                VStack(spacing: 2) {
                    pill(status.title, color: status.color)
                    Text(verbatim:model.mapping(host))
                        .font(.system(size:11,weight:.medium,design:.monospaced))
                        .lineLimit(1).minimumScaleFactor(0.9).foregroundStyle(.secondary)
                        .help(status.active ? "当前隧道的远程端口 → Mac Clash 端口。下次连接的本机端口为 " + ProxyPort.label(model.clashPort) : "下次连接的远程端口 → Mac Clash 端口")
                }
                .frame(width: 94)
            }
            .frame(height: 56)
            .contentShape(Rectangle())
            .simultaneousGesture(TapGesture(count: 2).onEnded { model.connect(host: host) })
            HStack(alignment: .center, spacing: 7) {
                CodeButton(model:model,host:host)
                HostGPUButton(model:model,host:host)
                Button("检测") { model.check(host) }
                    .disabled(!status.canProbe)
                    .help("通过当前隧道检测两个 HTTPS 地址。OpenAI 返回 401 说明接口可达，未验证登录。")
                    .buttonStyle(HostActionStyle(width: 40))
                Button("代理端口") { model.hostEditor = HostEditRequest(host:host,editPort:true) }
                    .help("编辑 \(model.name(host)) 的远程代理端口")
                    .accessibilityLabel("配置 \(host) 的代理端口")
                    .buttonStyle(HostActionStyle(width: 66))
                Button("终端") { model.showOutput(host) }
                    .accessibilityLabel("查看 \(host) 终端")
                    .buttonStyle(HostActionStyle(width: 40))
                Button(model.keySetupHost == host ? "配置中" : "密钥") { model.prepareKeySetup(host) }
                    .disabled(model.keySetupHost != nil || status.phase == .connecting || status.phase == .queued || status.phase == .reconnecting)
                    .help("为当前 SSH 账号登记 Mac 公钥")
                    .accessibilityLabel("配置 \(host) 密钥登录")
                    .buttonStyle(HostActionStyle(width: 50))
                if model.waitingToReconnect(host) {
                    Button("取消") { model.disconnect(host) }
                        .help("取消自动重连，保持断开").buttonStyle(HostActionStyle(width: 40))
                } else if status.active {
                    Button("断开") { model.disconnect(host) }
                        .disabled(!status.phase.canRequestStop)
                        .accessibilityLabel("断开 \(host)")
                        .buttonStyle(HostActionStyle(width: 40))
                } else {
                    Button("连接") { model.connect(host: host) }
                        .disabled(model.launching || model.keySetupHost == host)
                        .accessibilityLabel("连接 \(host)")
                        .buttonStyle(HostActionStyle(width: 40))
                }
            }
            .controlSize(.small)
            .fixedSize()
        }
        .padding(.horizontal, 14)
        .frame(height: 60)
        .background(status.active ? status.color.opacity(0.065) : Color.clear)
        .overlay(alignment: .leading) {
            if status.active {
                Capsule().fill(status.color).frame(width: 3).padding(.vertical, 9)
            }
        }
        .contentShape(Rectangle())
        .contextMenu {
            CodeMenuItem(model:model,host:host)
            Button { model.toggleQuickGPU(host) } label: { Label { Text("查看 GPU") } icon: { GPUIcon(size: 17) } }
                .disabled(!model.canViewGPU(host))
            Button { model.showTmux(host) } label: { Label("安装 tmux…",systemImage:"terminal") }
            Divider()
            Button("编辑显示名称…") { model.hostEditor = HostEditRequest(host:host) }
            Button("编辑代理端口…") { model.hostEditor = HostEditRequest(host:host,editPort:true) }
            Button("复制代理地址") { copyHostText(model.proxyAddress(host)) }.disabled(portUnavailable(host))
            Button("复制 SSH 别名") { copyHostText(host) }
            if let endpoint = model.endpoints[host] {
                Button("复制登录地址和端口") { copyHostText(endpoint) }
            }
            syncMenu(host)
        }
    }

    private func portUnavailable(_ host:String) -> Bool { model.currentPort(host) == nil }

    private func copyHostText(_ text:String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text,forType:.string)
    }

    private func pill(_ title: String, color: Color) -> some View {
        HStack(spacing: 5) {
            Circle().fill(color).frame(width: 6, height: 6).accessibilityHidden(true)
            Text(title).font(.system(size: 12, weight: .semibold)).foregroundStyle(.primary)
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 5)
        .background(color.opacity(0.13), in: Capsule())
    }

    private func terminal(_ host: String) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 7) {
                Image(systemName: "terminal")
                Text("\(model.identifiedName(host)) · SSH 终端").lineLimit(1).truncationMode(.middle).font(.system(.caption, design: .monospaced).weight(.semibold))
                Spacer()
                Button { model.outputHost = nil } label: { Image(systemName: "xmark") }
                    .buttonStyle(.plain)
                    .accessibilityLabel("关闭终端")
            }
            .foregroundStyle(Color.white.opacity(0.8))
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(Color.white.opacity(0.07))
            ScrollViewReader { scroll in
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        Text(verbatim: model.outputText.isEmpty ? "等待 SSH 日志…" : model.outputText)
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(Color(red: 0.83, green: 0.89, blue: 0.97))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Color.clear.frame(height: 1).id("terminalEnd")
                    }
                    .padding(12)
                }
                .onReceive(model.$outputText.dropFirst().receive(on: RunLoop.main)) { _ in scroll.scrollTo("terminalEnd", anchor: .bottom) }
                .onAppear { scroll.scrollTo("terminalEnd", anchor: .bottom) }
            }
        }
        .frame(height: 140)
        .background(Color(red: 0.075, green: 0.105, blue: 0.16))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var footer: some View {
        HStack {
            VStack(alignment: .leading, spacing: 4) {
                if let progress = model.clashProgress ?? model.portMoveLabel {
                    Label(progress,systemImage:"arrow.triangle.2.circlepath").font(.callout)
                } else if model.pendingClashCount > 0 || model.clashNotice != nil {
                    Label(model.clashSummary,systemImage:model.pendingClashCount > 0 ? "clock" : "info.circle")
                        .font(.callout).lineLimit(1).help(model.clashSummary)
                } else if model.connectedHosts.contains(where:{ model.currentPort($0) != model.configuredPort($0) }) {
                    Label("端口待切换，请在「代理端口」中保存并重连",systemImage:"clock").font(.callout)
                } else if model.connectedHosts.contains(where:{ model.currentPort($0) != model.defaultPort }) {
                    Text("右键点击上方端口，复制该主机的代理地址").font(.callout)
                } else if let host = model.connectedHosts.first, let names = model.state(for:host).commands,
                          model.connectedHosts.allSatisfy({model.state(for:$0).commands == names}) {
                    Text("服务器终端  " + names.on).font(.system(.callout,design:.monospaced)).textSelection(.enabled)
                } else if model.connectedHosts.contains(where:{model.state(for:$0).commands != nil}) {
                    Text("右键主机名称，复制该主机的代理命令").font(.callout)
                } else {
                    Text("首次使用请在「② 配置代理」中设置命令名称").font(.callout)
                }
                if model.hasPending {
                    Text("需要密码或指纹确认时会弹出认证窗口。")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            Button { model.showTmux() } label: {
                Label("安装 tmux",systemImage:"terminal")
            }
            .controlSize(.large)
            .help("复制安装命令，或在终端通过 SSH 安装 tmux")
            Button(model.launching ? "正在连接…" : "连接所选") { model.connect() }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .keyboardShortcut(.defaultAction)
                .disabled(!model.canLaunch)
        }
    }
}

private enum TerminalMark {
    // Fixed-size native template. The command prompt and two endpoints echo the Dock icon.
    static func image(_ state: Int, menuBar: Bool = false) -> NSImage {
        let image = NSImage(size: NSSize(width:22,height:20), flipped:false) { _ in
            // Keep the full template canvas and hit area. Inset only the menu bar artwork.
            NSGraphicsContext.saveGraphicsState()
            defer { NSGraphicsContext.restoreGraphicsState() }
            if menuBar, let context = NSGraphicsContext.current?.cgContext {
                context.translateBy(x: 11, y: 10)
                context.scaleBy(x: 0.9, y: 0.9)
                context.translateBy(x: -11, y: -10)
            }
            NSColor.black.set()
            func stroke(_ points: [(CGFloat,CGFloat)], _ width: CGFloat = 1.65) {
                let p = NSBezierPath()
                p.lineWidth = width
                p.lineCapStyle = .round
                p.lineJoinStyle = .round
                for (i, point) in points.enumerated() {
                    let v = NSPoint(x:point.0,y:point.1)
                    if i == 0 { p.move(to:v) } else { p.line(to:v) }
                }
                p.stroke()
            }
            func dot(_ x: CGFloat, _ y: CGFloat, _ r: CGFloat) {
                NSBezierPath(ovalIn:NSRect(x:x-r,y:y-r,width:2*r,height:2*r)).fill()
            }
            let outline = NSBezierPath(roundedRect:NSRect(x:2,y:6,width:18,height:12), xRadius:2.8,yRadius:2.8)
            outline.lineWidth = 1.6
            outline.stroke()
            switch state {
            case 1:
                stroke([(5.7,12),(9.3,9.3),(16.2,14.8)],2)
            case 2:
                for x:CGFloat in [7,11,15] { dot(x,12,1.05) }
            case 3:
                stroke([(6,10.8),(6,13.6),(15.8,13.6),(13.7,15.5)],1.4)
                stroke([(16,13),(16,10.2),(6.2,10.2),(8.3,8.4)],1.4)
            case 4:
                stroke([(11,15.2),(11,12)],2.1)
                dot(11,9,1.05)
            case 5:
                stroke([(8,14.8),(14,9.2)],2)
                stroke([(14,14.8),(8,9.2)],2)
            default:
                stroke([(6,14.2),(9,12),(6,9.8)])
                stroke([(11.5,9.8),(15.8,9.8)])
            }
            dot(3.4,2.45,1.45); dot(18.6,2.45,1.45)
            if state == 0 || state == 5 {
                stroke([(4,2.45),(8.4,2.45)],1.4)
                stroke([(13.6,2.45),(18,2.45)],1.4)
            } else { stroke([(4,2.45),(18,2.45)],1.4) }
            return true
        }
        image.isTemplate = true
        return image
    }
}

private final class TrayPanel: NSPanel {
    override var canBecomeKey: Bool { true }
}

@MainActor
private final class TrayController: NSObject, NSWindowDelegate {
    private let item = NSStatusBar.system.statusItem(withLength:NSStatusItem.squareLength)
    private weak var model: ProxyModel?
    private var lastKey = ""
    private var panel: TrayPanel?
    private var outsideClick: Any?
    private var localClick: Any?
    private var anchorScreen: NSScreen?
    private var anchorX: CGFloat = 0

    init(model: ProxyModel) {
        self.model = model
        super.init()
        item.button?.target = self
        item.button?.action = #selector(toggle)
        // Toggle only once, before a mouse-up can reopen a dismissed card.
        item.button?.sendAction(on: [.leftMouseDown, .rightMouseUp])
        NotificationCenter.default.addObserver(self, selector: #selector(dismiss),
            name: NSApplication.didChangeScreenParametersNotification, object: nil)
        update()
    }

    func update() {
        guard let model, let button = item.button else { return }
        fitPanel()
        let label = model.menuLabel
        let id = model.primary.priority
        let key = "\(id)-\(label)"
        guard lastKey != key else { return }
        if !lastKey.isEmpty && !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion {
            button.wantsLayer = true
            let fade = CATransition()
            fade.type = .fade
            fade.duration = 0.14
            fade.preferredFrameRateRange = PanelFrameRate.range(PanelFrameRate.peak(for: button.window))
            button.layer?.add(fade, forKey:"proxy.state")
        }
        lastKey = key
        item.length = NSStatusItem.squareLength
        button.image = TerminalMark.image(id, menuBar: true)
        button.imagePosition = .imageOnly
        button.title = ""
        button.toolTip = "服务器代理 · " + label
        button.setAccessibilityLabel("服务器代理 · " + label)
    }


    var cardVisible: Bool { panel?.isVisible == true }

    // The menu bar may forward the press via a separate system window.
    // Keep that press out of both the focus-loss and outside-click handlers.
    var iconFrame: NSRect {
        guard let button = item.button, let window = button.window else { return .zero }
        return window.convertToScreen(button.convert(button.bounds, to:nil))
    }

    func dismissOutside(at point: NSPoint) {
        let frame = iconFrame
        if frame.insetBy(dx:-2,dy:-2).contains(point) && !frame.isEmpty { return }
        if let screen = anchorScreen, screen.frame.contains(point),
           point.y >= screen.frame.maxY - NSStatusBar.system.thickness - 2,
           abs(point.x - anchorX) <= max(frame.width, NSStatusBar.system.thickness)/2 + 2 {
            return
        }
        dismiss()
    }

    @objc func toggle() {
        guard let model, let button = item.button else { return }
        let event = NSApp.currentEvent
        if event?.type == .rightMouseUp || event?.modifierFlags.contains(.control) == true {
            dismiss()
            model.refresh(forceClash:true)
            let menu = quickMenu(model)
            item.menu = menu
            defer { item.menu = nil }
            button.performClick(nil)
            return
        }
        if panel != nil { dismiss(); return }
        model.refresh(forceClash:true)
        guard let window = button.window else { return }
        let rect = window.convertToScreen(button.convert(button.bounds, to:nil))
        let point = NSEvent.mouseLocation
        let clicked = event?.type == .leftMouseDown
        guard let screen = (clicked ? NSScreen.screens.first { $0.frame.contains(point) } : nil)
            ?? window.screen ?? NSScreen.main else { return }
        anchorScreen = screen
        anchorX = clicked && !rect.insetBy(dx:-2,dy:-2).contains(point) ? point.x : rect.midX
        let card = TrayCard(model:model) { [weak self] in self?.dismiss() }
        let view = NSHostingView(rootView:card.fixedSize().background(.regularMaterial,
            in:RoundedRectangle(cornerRadius:20,style:.continuous))
            .overlay(RoundedRectangle(cornerRadius:20,style:.continuous).strokeBorder(.primary.opacity(0.12))))
        let p = TrayPanel(contentRect:.zero,styleMask:[.borderless],
                          backing:.buffered,defer:false)
        p.isOpaque = false
        p.backgroundColor = .clear
        p.hasShadow = true
        p.level = .popUpMenu
        p.hidesOnDeactivate = false
        p.isReleasedWhenClosed = false
        p.collectionBehavior = [.moveToActiveSpace,.fullScreenAuxiliary,.transient]
        p.contentView = view
        p.delegate = self
        panel = p
        fitPanel()
        button.highlight(true)
        NSApp.activate(ignoringOtherApps:true)
        p.makeKeyAndOrderFront(nil)
        let clicks: NSEvent.EventTypeMask = [.leftMouseDown,.rightMouseDown,.otherMouseDown]
        outsideClick = NSEvent.addGlobalMonitorForEvents(matching:clicks) { [weak self] _ in
            self?.dismissOutside(at: NSEvent.mouseLocation)
        }
        localClick = NSEvent.addLocalMonitorForEvents(matching:[clicks,.keyDown]) { [weak self] e in
            guard let self else { return e }
            if e.type == .keyDown {
                if e.keyCode == 53 { self.dismiss(); return nil }
            } else if e.window !== self.panel && e.window !== self.item.button?.window {
                self.dismissOutside(at: NSEvent.mouseLocation)
            }
            return e
        }
    }

    static func position(width: CGFloat, height: CGFloat, center: CGFloat, visible: NSRect,
                         barBottom: CGFloat) -> NSRect {
        let x = min(max(visible.minX + 6, center - width/2), visible.maxX - width - 6)
        let top = min(visible.maxY,barBottom) - 5
        return NSRect(x:x.rounded(),y:(top-height).rounded(),width:width,height:height)
    }

    private func fitPanel() {
        guard let panel, let screen = anchorScreen, let view = panel.contentView else { return }
        view.layoutSubtreeIfNeeded()
        let size = view.intrinsicContentSize
        let frame = Self.position(width:ceil(size.width),height:ceil(size.height),center:anchorX,
            visible:screen.visibleFrame,barBottom:screen.frame.maxY - NSStatusBar.system.thickness)
        guard panel.frame != frame else { return }
        panel.setFrame(frame,display:true)
        panel.invalidateShadow()
    }

    func windowDidResignKey(_ notification: Notification) {
        if let window = notification.object as? NSWindow, window === panel {
            dismissOutside(at: NSEvent.mouseLocation)
        }
    }

    @objc func dismiss() {
        if let outsideClick { NSEvent.removeMonitor(outsideClick); self.outsideClick = nil }
        if let localClick { NSEvent.removeMonitor(localClick); self.localClick = nil }
        panel?.delegate = nil
        panel?.orderOut(nil)
        panel = nil
        anchorScreen = nil
        item.button?.highlight(false)
    }

    private enum Action: Equatable {
        case panel, settings, addSSH, reload, check, connect(String), disconnect(String), code(String), log(String), quit
    }

    func quickMenu(_ model: ProxyModel) -> NSMenu {
        let menu = NSMenu()
        menu.autoenablesItems = false
        @discardableResult
        func add(_ title:String, _ icon:String, _ action:Action?, to parent:NSMenu,
                 enabled:Bool = true) -> NSMenuItem {
            let entry = NSMenuItem(title:title,action:action == nil ? nil : #selector(runAction(_:)),keyEquivalent:"")
            entry.target = self
            entry.representedObject = action
            entry.isEnabled = enabled
            entry.image = NSImage(systemSymbolName:icon,accessibilityDescription:nil)
            parent.addItem(entry)
            return entry
        }
        func list(_ title:String, _ icon:String, _ hosts:[String], _ action:(String)->Action) {
            let parent = add(title,icon,nil,to:menu,enabled:!hosts.isEmpty)
            guard !hosts.isEmpty else { return }
            let sub = NSMenu(title:title)
            sub.autoenablesItems = false
            for host in hosts {
                add(model.identifiedName(host),"server.rack",action(host),to:sub).toolTip = model.hostInfo(host)
            }
            parent.submenu = sub
        }
        add("打开面板","macwindow",.panel,to:menu).keyEquivalent = "1"
        menu.addItem(.separator())
        list("连接","bolt",model.visibleHosts.filter { model.canConnect($0) && !model.launching },Action.connect)
        list("断开","bolt.slash",model.orderedHosts.filter { model.waitingToReconnect($0) || model.state(for:$0).phase.canRequestStop },Action.disconnect)
        add("立即检测","waveform.path.ecg",.check,to:menu,enabled:model.hosts.contains{ model.state(for:$0).canProbe }).keyEquivalent = "r"
        list(VSCodeRemote.title,"chevron.left.forwardslash.chevron.right",model.visibleHosts,Action.code)
        list("查看日志","terminal",model.visibleHosts,Action.log)
        add("新建 SSH…","1.circle",.addSSH,to:menu,enabled:!model.reading && !model.launching && model.keySetupTarget == nil)
        add("刷新服务器列表","arrow.clockwise",.reload,to:menu,enabled:!model.reading)
        menu.addItem(.separator())
        let settings = add("设置…","gearshape",.settings,to:menu)
        settings.keyEquivalent = ","
        settings.keyEquivalentModifierMask = .command
        add("退出服务器代理","power",.quit,to:menu).keyEquivalent = "q"
        return menu
    }

    @objc private func runAction(_ sender:NSMenuItem) {
        guard let model, let action = sender.representedObject as? Action else { return }
        // Batch checks refresh all hosts once after submitting their requests.
        if action != .check { model.refresh() }
        switch action {
        case .panel: model.openPanel()
        case .settings: model.showSettings()
        case .addSSH: model.openPanel(); model.addingSSH = true
        case .reload: model.loadHosts()
        case .check: model.checkAvailable()
        case .connect(let host): model.connect(host:host)
        case .disconnect(let host):
            guard model.hosts.contains(host), model.waitingToReconnect(host) || model.state(for:host).phase.canRequestStop else { return }
            model.disconnect(host)
        case .code(let host): model.openVSCode(host)
        case .log(let host): model.showOutput(host); model.openPanel()
        case .quit: NSApp.terminate(nil)
        }
        if model.message != nil {
            switch action {
            case .check, .connect, .disconnect: model.openPanel()
            default: break
            }
        }
    }
}

private struct TrayCard: View {
    @ObservedObject var model: ProxyModel
    let close: () -> Void
    private func hostRows(_ hosts: [String]) -> some View {
        VStack(alignment:.leading,spacing:9) {
            ForEach(hosts,id:\.self) { host in
                let state = model.state(for:host)
                VStack(alignment:.leading,spacing:4) {
                    HStack {
                        Text(verbatim:model.name(host)).font(.body.weight(.semibold)).lineLimit(1).truncationMode(.middle).help(model.hostInfo(host))
                        Spacer()
                        Circle().fill(state.color).frame(width:7,height:7)
                        Text(state.title).font(.callout).fixedSize()
                    }
                    if !state.detail.isEmpty {
                        Text(state.detail).font(.callout).monospacedDigit().lineLimit(2)
                            .foregroundStyle(.secondary).lineSpacing(1)
                    }
                    if model.gpuTray && state.phase == .connected && model.presentation.shows(host),
                       let summary=model.gpuData[host]?.summary(model.gpuOptions), !summary.isEmpty {
                        HStack(spacing: 5) {
                            GPUIcon(size: 13)
                            Text(summary)
                                .lineLimit(1).minimumScaleFactor(0.85)
                        }.font(.caption).monospacedDigit().foregroundStyle(.secondary)
                    }
                }
                .contentShape(Rectangle())
                .contextMenu { CodeMenuItem(model:model,host:host) }
            }
        }.frame(maxWidth:.infinity,alignment:.leading)
    }

    var body: some View {
        let hosts = model.menuHosts
        VStack(alignment:.leading,spacing:11) {
            HStack(spacing:10) {
                Image(nsImage: TerminalMark.image(model.primary.priority)).renderingMode(.template)
                    .foregroundStyle(model.primary.color).frame(width:34,height:34)
                    .background(model.primary.color.opacity(0.13),in:RoundedRectangle(cornerRadius:10))
                VStack(alignment:.leading,spacing:2) {
                    Text(model.menuLabel).font(.headline)
                    Text(model.pendingClashCount > 0 ? model.clashSummary :
                        (model.clashReachable == true ? "Clash 可达  ·  " + ProxyPort.label(model.clashPort) : "正在等待 Clash"))
                        .lineLimit(1).minimumScaleFactor(0.85)
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button { close(); model.showSettings() } label: { Image(systemName:"gearshape") }
                    .keyboardShortcut(",", modifiers:.command).help("设置（⌘,）").buttonStyle(.plain).accessibilityLabel("设置")
            }
            Divider()
            if hosts.isEmpty {
                Text("右键菜单栏图标可快速连接服务器。").foregroundStyle(.secondary)
            } else {
                ViewThatFits(in: .vertical) {
                    hostRows(hosts).fixedSize(horizontal: false, vertical: true)
                    ScrollView { hostRows(hosts).padding(.trailing, 10) }
                        .frame(height: model.gpuTray ? 228 : 174)
                }.frame(maxHeight: model.gpuTray ? 228 : 174, alignment: .top)
            }
            HStack {
                Button("打开面板") { close(); model.gpuView=false; model.openPanel() }.buttonStyle(.borderedProminent)
                    .help("打开面板（⌘1）")
                if model.gpuTray { Button("GPU") { close(); model.openGPU() } }
                Button("检测") { model.checkAvailable() }
                    .disabled(!hosts.contains { model.state(for:$0).canProbe })
                    .help("检测所有可用隧道（⌘R）")
                Spacer()
                Button { NSApp.terminate(nil) } label: { Image(systemName:"power") }
                    .buttonStyle(.plain).help("断开全部代理并退出（⌘Q）").accessibilityLabel("退出服务器代理")
            }
        }.padding(.horizontal,16).padding(.vertical,14).frame(width:312).textSelection(.enabled)
    }
}

private struct Preferences: View {
    @ObservedObject var model: ProxyModel
    @AppStorage("probeSeconds") var probe = 300
    @AppStorage("ackSeconds") var ack = 6
    @AppStorage("portLimit") var port = PortConflictWait.defaultSeconds
    private let labels = ["未连接","正常","检测","重连","异常","失效"]
    var body: some View {
        VStack(spacing:0) {
            Picker("",selection:$model.section) {
                Text("通用").tag(0)
                Text("连接与检测").tag(1)
                Text("通知").tag(2)
                Text("GPU").tag(3)
            }.pickerStyle(.segmented).labelsHidden().padding(.horizontal,36).padding(.vertical,16)
            Form {
                if model.section == 0 {
                    Section {
                        if model.loginStatus == .notFound {
                            HStack {
                                Text("登录时自动启动")
                                Spacer()
                                Text(model.systemLogin.map { $0 ? "已开启" : "已关闭" } ?? "以系统设置为准")
                                    .font(.callout).foregroundStyle(.secondary)
                                Button("打开登录项") { SMAppService.openSystemSettingsLoginItems() }
                            }.help("由 macOS 管理，请在「登录时打开」中添加或移除服务器代理。")
                        } else {
                            Toggle("登录时自动启动", isOn: Binding(
                                get: { model.loginStatus == .enabled },
                                set: { model.setLogin($0) }
                            ))
                        }
                        if model.loginStatus == .requiresApproval || model.loginError != nil {
                            HStack {
                                Text(model.loginError ?? "请在系统设置中允许登录项。")
                                    .font(.callout).foregroundStyle(.secondary)
                                Spacer()
                                Button("打开登录项") { SMAppService.openSystemSettingsLoginItems() }
                            }
                        }
                        HStack {
                            Text("菜单栏图标")
                            Spacer()
                            Image(nsImage:TerminalMark.image(model.primary.priority,menuBar:true)).renderingMode(.template)
                        }
                    } header: { Text("启动与显示") } footer: {
                        Text("登录后静默运行，仅显示菜单栏图标，不自动连接服务器。")
                    }
                    Section {
                        HStack {
                            ForEach(labels.indices,id:\.self) { i in
                                VStack(spacing:8) {
                                    Image(nsImage: TerminalMark.image(i,menuBar:true)).renderingMode(.template)
                                    Text(labels[i]).font(.caption)
                                }.frame(maxWidth:.infinity)
                            }
                        }.padding(.vertical,8)
                    } header: { Text("图标含义") } footer: {
                        Text("多台服务器同时运行时优先显示异常状态。单击菜单栏图标查看每台主机的检测结果。")
                    }
                } else if model.section == 1 {
                    Section("Mac · Clash 端口") {
                        HStack {
                            Text(model.clashSummary).monospacedDigit().lineLimit(2)
                            Spacer()
                            Button("编辑…") { model.editClash(settings:true) }
                                .disabled(model.switchingClash || model.clashEditor != nil)
                        }
                    }
                    Section("默认远程代理端口") {
                        HStack {
                            TextField(ProxyPort.label(model.remotePort),text:$model.portDraft)
                                .labelsHidden().textFieldStyle(.roundedBorder).lineLimit(1).monospacedDigit().frame(width:94).onSubmit { model.saveDefault() }
                            Button("应用") { model.saveDefault() }.disabled(model.invalidDefault)
                            Button("恢复默认") { model.portDraft = ""; model.saveDefault() }
                            Spacer()
                            Text("当前 " + ProxyPort.label(model.defaultPort)).monospacedDigit().foregroundStyle(.secondary)
                        }
                        Text(model.invalidDefault ? "请输入 1–65535 的整数。" : "仅影响未单独设置端口的主机，下次连接生效。")
                            .font(.callout).foregroundStyle(model.invalidDefault ? Color.red : Color.secondary)
                    }
                    .disabled(model.switchingClash)
                    Section("健康检测") {
                        Picker("正常时检测间隔",selection:$probe) {
                            ForEach([120,180,300],id:\.self) { Text("\($0 / 60) 分钟").tag($0) }
                        }
                        Text("首次异常在 10 秒后复检，持续异常每 30 秒复检。").font(.callout).foregroundStyle(.secondary)
                    }
                    Section {
                        Picker("唤醒后单次应答等待",selection:$ack) {
                            ForEach([5,6,10],id:\.self) { Text("\($0) 秒").tag($0) }
                        }
                        Picker("端口冲突等待上限",selection:Binding(
                            get: { PortConflictWait.resolve(port) }, set: { port = $0 }
                        )) {
                            ForEach(PortConflictWait.choices,id:\.self) { Text("\($0) 秒").tag($0) }
                        }
                    } header: { Text("自动恢复") } footer: {
                        Text("连续两次未收到 SSH 应答才重连。端口占用满 35 秒时提示，并继续等待至上限。设置在下次手动连接时生效。")
                    }
                    Button("恢复连接默认值") { probe=300; ack=6; port=PortConflictWait.defaultSeconds }
                } else if model.section == 3 {
                    GPUPreferences(model:model)
                } else {
                    Section("连接事件") {
                        Toggle("连接、断开和恢复时通知",isOn:$model.notices)
                        Toggle("播放通知声音", isOn:Binding(
                            get: { model.notificationSound }, set: { model.setNotificationSound($0) }
                        )).disabled(!model.notices || model.permissionBusy)
                    }
                    Section {
                        HStack {
                            Text("系统通知")
                            Spacer()
                            Text(model.permissionTitle).foregroundStyle(.secondary)
                        }
                        HStack {
                            Text("通知声音")
                            Spacer()
                            if model.needsSoundPermission {
                                Button("申请声音权限") { Task { await model.requestPermission() } }
                                    .buttonStyle(.link).disabled(model.permissionBusy)
                            }
                            Text(model.soundTitle).foregroundStyle(model.soundUnavailable ? Color.orange : Color.secondary)
                        }
                        HStack {
                            if model.permission == .notDetermined {
                                Button("申请授权") { Task { await model.requestPermission() } }
                                    .disabled(!model.notices || model.permissionBusy)
                            } else {
                                Button("发送测试通知") { model.testNotification() }
                                    .disabled(!model.notices || !model.allowed || model.permissionBusy)
                            }
                            Button("打开系统通知设置") { model.openSystemNotifications() }
                            Spacer()
                            Button { Task { await model.readPermission() } } label: { Image(systemName:"arrow.clockwise") }
                                .accessibilityLabel("刷新授权状态")
                        }
                    } header: { Text("授权与测试") } footer: {
                        Text(model.notificationHint)
                    }
                }
            }.formStyle(.grouped).textSelection(.enabled)
        }.frame(width:520,height:432)
        .sheet(item:model.clashSheet(settings:true)) { ClashPortSheet(model:model,draft:$0) }
        .task { await model.readPermission() }
    }
}

private enum LoginItem {
    // A previous ad-hoc build can leave a stale SMAppService record after a move.
    // Read the user's login list only on .notFound. All edits stay in System Settings.
    static func registered(_ bundle:URL)->Bool? {
        guard let list=LSSharedFileListCreate(nil,kLSSharedFileListSessionLoginItems.takeUnretainedValue(),nil)?.takeRetainedValue(),
              let items=LSSharedFileListCopySnapshot(list,nil)?.takeRetainedValue() as? [LSSharedFileListItem] else { return nil }
        let flags=UInt32(kLSSharedFileListNoUserInteraction | kLSSharedFileListDoNotMountVolumes)
        var incomplete=false
        for item in items {
            guard let url=LSSharedFileListItemCopyResolvedURL(item,flags,nil)?.takeRetainedValue() as URL? else { incomplete=true; continue }
            if url.resolvingSymlinksInPath().standardizedFileURL.path==bundle.resolvingSymlinksInPath().standardizedFileURL.path { return true }
        }
        return incomplete ? nil:false
    }

    static func set(_ enabled: Bool) throws {
        let service = SMAppService.mainApp
        if enabled {
            if service.status == .requiresApproval { SMAppService.openSystemSettingsLoginItems() }
            else if service.status != .enabled { try service.register() }
        } else if service.status == .enabled || service.status == .requiresApproval {
            try service.unregister()
        }
    }
}

// Associate cancellation with the actual sheet window, including nested sheets.
// This avoids closing the parent window or submitting the default button.
private struct SheetCloseTarget: NSViewRepresentable {
    let cancel: () -> Void
    final class Target: NSView {
        var cancel: () -> Void = {}
        override func hitTest(_ point: NSPoint) -> NSView? { nil }
    }
    func makeNSView(context: Context) -> Target { Target() }
    func updateNSView(_ view: Target, context: Context) { view.cancel = cancel }

    @MainActor static func find(in view: NSView?) -> Target? {
        guard let view else { return nil }
        if let target = view as? Target { return target }
        for child in view.subviews {
            if let target = find(in:child) { return target }
        }
        return nil
    }
}

private extension NSApplication {
    var shortcutWindow: NSWindow? {
        // AppKit can briefly leave keyWindow nil after ending a nested sheet.
        guard var window = modalWindow ?? keyWindow ?? mainWindow else { return nil }
        while let sheet = window.attachedSheet { window = sheet }
        return window
    }
}

private enum ProxyShortcut: String {
    case dismissGPU
    case settings = ",", close = "w", quit = "q", panel = "1", check = "r", hide = "h"

    init?(_ event: NSEvent) {
        let modifiers: NSEvent.ModifierFlags = [.command,.shift,.option,.control]
        guard event.type == .keyDown,
              event.modifierFlags.intersection(modifiers) == .command else { return nil }
        let key = event.charactersIgnoringModifiers?.lowercased() ?? ""
        if key == "，" || (event.keyCode == 43 && key.isEmpty) {
            self = .settings
        } else {
            self.init(rawValue:key)
        }
    }
}

@MainActor
private final class ProxyApplication: NSApplication {
    var handleShortcut: ((ProxyShortcut) -> Bool)?

    // Route editing only to the focused responder, never to an underlying window.
    private func edit(_ event: NSEvent) -> Bool {
        guard event.type == .keyDown, let responder = shortcutWindow?.firstResponder else { return false }
        let flags = event.modifierFlags.intersection([.command,.shift,.option,.control])
        guard flags == .command || flags == [.command,.shift] else { return false }
        let key = event.charactersIgnoringModifiers?.lowercased() ?? ""
        let editor = responder as? NSTextView
        if key == "z", let editor, editor.isEditable, let undo = editor.undoManager {
            if flags.contains(.shift) { undo.redo() } else { undo.undo() }
            return true
        }
        guard flags == .command else { return false }
        switch key {
        case "a": return responder.tryToPerform(#selector(NSText.selectAll(_:)), with:nil)
        case "c": return responder.tryToPerform(#selector(NSText.copy(_:)), with:nil)
        case "x" where editor?.isEditable == true: editor?.cut(nil); return true
        case "v" where editor?.isEditable == true: editor?.pasteAsPlainText(nil); return true
        default: return false
        }
    }

    override func sendEvent(_ event: NSEvent) {
        if edit(event) { return }
        // A transient popover may leave keyboard focus in the host list.
        if event.type == .keyDown, event.keyCode == 53,
           event.modifierFlags.intersection([.command, .control, .option, .shift]).isEmpty,
           handleShortcut?(.dismissGPU) == true { return }
        // Only events delivered to this app. Do not register system-wide hotkeys.
        if let shortcut = ProxyShortcut(event), let handleShortcut {
            if event.isARepeat || handleShortcut(shortcut) { return }
        }
        super.sendEvent(event)
    }
}

private extension ProxyModel {
    func handleShortcut(_ shortcut: ProxyShortcut) -> Bool {
        let card = statusItem?.cardVisible == true
        let window = NSApp.shortcutWindow
        if !card, let host = quickGPUHost, window?.isSheet != true, (settingsWindow == nil || window !== settingsWindow) {
            switch shortcut {
            case .close, .dismissGPU: quickGPUHost = nil
            case .check: refreshQuickGPU(host)
            case .settings: quickGPUHost = nil; showSettings()
            case .panel: quickGPUHost = nil; openPanel()
            case .quit: NSApp.terminate(nil)
            case .hide: quickGPUHost = nil; NSApp.hide(nil)
            }
            return true
        }
        if !card, let window, window.isSheet {
            switch shortcut {
            case .close:
                let parent = window.sheetParent
                if let target = SheetCloseTarget.find(in:window.contentView) { target.cancel() }
                else { window.cancelOperation(nil) }
                if let parent, parent.isVisible, parent.attachedSheet == nil,
                   NSApp.isActive, NSApp.keyWindow == nil { parent.makeKey() }
            case .settings: showSettings()
            case .hide: NSApp.hide(nil)
            case .quit: NSApp.terminate(nil)
            case .panel, .check, .dismissGPU: return false
            }
            return true
        }
        guard card || window != nil else { return false }
        if !card, window !== mainWindow, window !== settingsWindow {
            guard shortcut == .close, let window, window.styleMask.contains(.closable) else { return false }
            window.performClose(nil)
            return true
        }
        switch shortcut {
        case .dismissGPU: return false
        case .settings: showSettings()
        case .close:
            // A borderless NSPanel does not implement the standard close button.
            if card { statusItem?.dismiss() }
            else if let window {
                window.performClose(nil)
                if window === settingsWindow, !window.isVisible, let mainWindow,
                   mainWindow.isVisible, !mainWindow.isMiniaturized {
                    var target = mainWindow
                    while let sheet = target.attachedSheet { target = sheet }
                    target.makeKeyAndOrderFront(nil)
                }
            }
        case .quit: NSApp.terminate(nil)
        case .panel: openPanel()
        case .check:
            guard card || window === mainWindow else { return false }
            if gpuView && !card { refreshGPU(force:true) } else { checkAvailable() }
        case .hide:
            statusItem?.dismiss()
            NSApp.hide(nil)
        }
        return true
    }
}

@MainActor
private final class ProxyApplicationDelegate: NSObject, NSApplicationDelegate {
    private let model = ProxyModel()
    static func shouldOpenPanel(for event: NSAppleEventDescriptor?) -> Bool {
        guard let event, event.eventID == kAEOpenApplication else { return true }
        return event.paramDescriptor(forKeyword:keyAEPropData)?.enumCodeValue != keyAELaunchedAsLogInItem
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let showPanel = Self.shouldOpenPanel(for:NSAppleEventManager.shared().currentAppleEvent)
        (NSApp as? ProxyApplication)?.handleShortcut = { [weak self] shortcut in
            self?.model.handleShortcut(shortcut) ?? false
        }
        model.startMonitoring()
        if showPanel { model.openPanel() }
    }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        model.openPanel()
        return false
    }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        model.beginQuit(sender)
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

@main
struct FylProxyApp {
    @MainActor static func main() {
        let args = CommandLine.arguments
        // Exercise the same notification path without a window, SSH or a second monitor.
        if args.count == 2 && args[1] == "--test-notification" {
            Task { @MainActor in
                let model = ProxyModel()
                let submitted = await model.sendTest()
                print("系统通知 " + model.permissionTitle + " · 通知声音 " + model.soundTitle)
                print(model.notificationHint)
                exit(submitted ? 0 : 1)
            }
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 8))
            fputs("系统通知测试超时。\n", stderr)
            exit(2)
        }
        // Installer only. No signals here. Normal in-app Quit still disconnects.
        if args.count == 3 && args[1] == "--prepare-update" {
            guard let pid = Int32(args[2]), pid > 1, pid != getpid(),
                  processInfo(pid)?.pbi_uid == geteuid(), let path = processPath(pid),
                  URL(fileURLWithPath:path).standardizedFileURL == Bundle.main.executableURL?.standardizedFileURL
            else { exit(2) }
            let root = TunnelStore().root
            do {
                try FileManager.default.createDirectory(at:root, withIntermediateDirectories:true,
                                                        attributes:[.posixPermissions:0o700])
                try Data().write(to:root.appendingPathComponent(".update-\(pid)"), options:.atomic)
            } catch { exit(1) }
            return
        }
        if args.count == 2 && ["--enable-login", "--login-status"].contains(args[1]) {
            do {
                let service=SMAppService.mainApp
                if service.status == .notFound, LoginItem.registered(Bundle.main.bundleURL) == true {
                    print("enabled")
                    return
                }
                if args[1] == "--enable-login" { try LoginItem.set(true) }
                switch service.status {
                case .enabled: print("enabled")
                case .requiresApproval: print("requiresApproval")
                case .notRegistered: print("notRegistered")
                default: print("notFound")
                }
            } catch {
                fputs("登录项注册失败：\(error)\n", stderr)
                exit(1)
            }
            return
        }
        let app = ProxyApplication.shared
        app.setActivationPolicy(.accessory)
        let delegate = ProxyApplicationDelegate()
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
    }
}
