// scuro-vz starts one Linux VM with Apple's Virtualization framework, for the tests
// in tools/mac. It decides nothing: the program that starts it checks the image and
// says what the VM gets. Each scuro-vz has one VM, so a connection that arrives here
// belongs to that VM.
//
// Descriptor 3 is a socket to the program that started it. Each message is one line
// of JSON. The first line is the Setup. Then that program sends Requests, and scuro-vz
// answers each one and reports Events. A connection to the guest goes over the socket
// as a descriptor, so scuro-vz does not see what it carries. It keeps its own until the
// request "received" with the number of the descriptor: macOS can lose one that the
// sender closes while it is on its way. When the socket closes, the VM ends.
import Foundation
import Virtualization

let control: Int32 = 3

struct Setup: Decodable {
    struct Disk: Decodable {
        let path, serial: String
        let read_only: Bool
    }
    let kernel, command_line, console: String
    let cpus: Int
    let memory_mib: UInt64
    let disks: [Disk]
    let ports: [UInt32]  // of the host, that the guest can connect to
}

struct Request: Decodable {
    let id: Int
    let op: String
    let port: UInt32?
}

// A Message with an id answers the request with that id. Without one it is an event.
struct Message: Encodable {
    var id: Int?
    var event: String?
    var port: UInt32?
    var error: String?
    var fd: Int?  // number of the descriptor that comes with this message
}

struct Problem: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

func text(_ error: Error) -> String {
    let e = error as NSError
    let cause = (e.userInfo[NSUnderlyingErrorKey] as? NSError).map { " (\($0.domain) \($0.code))" } ?? ""
    return "\(e.localizedDescription) [\(e.domain) \(e.code)]\(cause)"
}

var sentDescriptors = 0
var onTheirWay: [Int: VZVirtioSocketConnection] = [:]

func send(_ message: Message, _ connection: VZVirtioSocketConnection) {
    onTheirWay[sentDescriptors + 1] = connection
    send(message, descriptor: connection.fileDescriptor)
}

// send runs on the main queue only, so messages do not mix.
func send(_ message: Message, descriptor: Int32 = -1) {
    var message = message
    if descriptor >= 0 {
        sentDescriptors += 1
        message.fd = sentDescriptors
    }
    var line = try! JSONEncoder().encode(message)
    line.append(10)
    // struct cmsghdr with one descriptor. Swift does not have the C macros for it.
    var rights = (length: UInt32(16), level: SOL_SOCKET, type: SCM_RIGHTS, descriptor: descriptor)
    let sent = line.withUnsafeMutableBytes { bytes in
        withUnsafeMutablePointer(to: &rights) { rights in
            var part = iovec(iov_base: bytes.baseAddress, iov_len: bytes.count)
            return withUnsafeMutablePointer(to: &part) { part in
                var header = msghdr()
                header.msg_iov = part
                header.msg_iovlen = 1
                if descriptor >= 0 {
                    header.msg_control = UnsafeMutableRawPointer(rights)
                    header.msg_controllen = 16
                }
                return sendmsg(control, &header, 0)
            }
        }
    }
    if sent != line.count { exit(1) }
}

func configuration(_ s: Setup) throws -> VZVirtualMachineConfiguration {
    let c = VZVirtualMachineConfiguration()
    c.platform = VZGenericPlatformConfiguration()
    let loader = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: s.kernel))
    loader.commandLine = s.command_line
    c.bootLoader = loader
    c.cpuCount = s.cpus
    c.memorySize = s.memory_mib << 20
    c.storageDevices = try s.disks.map { disk in
        let file = try VZDiskImageStorageDeviceAttachment(
            url: URL(fileURLWithPath: disk.path), readOnly: disk.read_only, cachingMode: .automatic,
            synchronizationMode: disk.read_only ? .none : .fsync)
        let device = VZVirtioBlockDeviceConfiguration(attachment: file)
        try VZVirtioBlockDeviceConfiguration.validateBlockDeviceIdentifier(disk.serial)
        device.blockDeviceIdentifier = disk.serial
        return device
    }
    // A kernel without a driver for it shows nothing and starts all the same.
    let console = VZVirtioConsoleDeviceSerialPortConfiguration()
    console.attachment = try VZFileSerialPortAttachment(url: URL(fileURLWithPath: s.console), append: false)
    c.serialPorts = [console]
    c.socketDevices = [VZVirtioSocketDeviceConfiguration()]
    c.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    c.networkDevices = []  // the router on the host is the only way out
    try c.validate()
    return c
}

final class Machine: NSObject, VZVirtualMachineDelegate, VZVirtioSocketListenerDelegate {
    let vm: VZVirtualMachine
    let listener = VZVirtioSocketListener()

    init(_ s: Setup) throws {
        vm = VZVirtualMachine(configuration: try configuration(s))
        super.init()
        vm.delegate = self
        listener.delegate = self
        for port in s.ports { device.setSocketListener(listener, forPort: port) }
    }

    var device: VZVirtioSocketDevice { vm.socketDevices[0] as! VZVirtioSocketDevice }

    func start() {
        vm.start { result in
            switch result {
            case .success: send(Message(event: "started"))
            case .failure(let error): finish(text(error))
            }
        }
    }

    func handle(_ r: Request) {
        let done: (Error?) -> Void = { send(Message(id: r.id, error: $0.map(text))) }
        switch r.op {
        case "received":
            onTheirWay[r.id] = nil
        case "connect":
            device.connect(toPort: r.port ?? 0) { result in
                switch result {
                case .success(let c): send(Message(id: r.id), c)
                case .failure(let error): done(error)
                }
            }
        case "pause":
            vm.pause { result in done(result.problem) }
        case "resume":
            vm.resume { result in done(result.problem) }
        case "request_stop":  // the power button
            do {
                if !vm.canRequestStop { throw Problem("the framework says that it cannot ask this guest") }
                try vm.requestStop()
                done(nil)
            } catch { done(error) }
        case "stop":
            vm.stop { error in
                done(error)
                if error == nil { finish(nil) }
            }
        default:
            done(Problem("unknown request \(r.op)"))
        }
    }

    func listener(_: VZVirtioSocketListener, shouldAcceptNewConnection c: VZVirtioSocketConnection, from _: VZVirtioSocketDevice) -> Bool {
        send(Message(event: "accepted", port: c.destinationPort), c)
        return true
    }

    func guestDidStop(_: VZVirtualMachine) { finish(nil) }
    func virtualMachine(_: VZVirtualMachine, didStopWithError error: Error) { finish(text(error)) }
}

extension Result where Success == Void {
    var problem: Error? { if case .failure(let e) = self { e } else { nil } }
}

func finish(_ error: String?) -> Never {
    send(Message(event: "stopped", error: error))
    exit(error == nil ? 0 : 1)
}

// What this Mac can do, for the report.
func facts() {
    var f: [String: Any] = [
        "macos": ProcessInfo.processInfo.operatingSystemVersionString,
        "virtualization": VZVirtualMachine.isSupported,
        "cpus": VZVirtualMachineConfiguration.maximumAllowedCPUCount,
        "memory_mib": VZVirtualMachineConfiguration.maximumAllowedMemorySize >> 20,
        "sandboxed": ProcessInfo.processInfo.environment["APP_SANDBOX_CONTAINER_ID"] != nil,
    ]
    if #available(macOS 15, *) { f["nested_virtualization"] = VZGenericPlatformConfiguration.isNestedVirtualizationSupported }
    let json = try! JSONSerialization.data(withJSONObject: f, options: [.sortedKeys])
    print(String(decoding: json, as: UTF8.self))
}

// Tries to open a TCP connection, which the App Sandbox must refuse.
func reach(_ address: String, _ port: UInt16) {
    var to = sockaddr_in()
    to.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    to.sin_family = sa_family_t(AF_INET)
    to.sin_port = port.bigEndian
    inet_pton(AF_INET, address, &to.sin_addr)
    let s = socket(AF_INET, SOCK_STREAM, 0)
    let r = withUnsafePointer(to: &to) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    print(s >= 0 && r == 0 ? "connected" : String(cString: strerror(errno)))
}

func readLine(from file: Int32) -> String? {
    guard let f = fdopen(file, "r") else { return nil }
    var line = [CChar](repeating: 0, count: 200)
    return fgets(&line, Int32(line.count), f) == nil ? nil : String(cString: line)
}

signal(SIGPIPE, SIG_IGN)
let arguments = CommandLine.arguments
if arguments.count == 2, arguments[1] == "facts" {
    facts()
    exit(0)
}
if arguments.count == 4, arguments[1] == "reach", let port = UInt16(arguments[3]) {
    reach(arguments[2], port)
    exit(0)
}

if arguments.count == 2, arguments[1] == "descriptor" {  // passes its input on, for a test
    send(Message(event: "accepted", port: 1), descriptor: 0)
    _ = readLine(from: control)
    exit(0)
}

var machine: Machine?

func received(_ line: Data) {
    do {
        if let machine {
            machine.handle(try JSONDecoder().decode(Request.self, from: line))
            return
        }
        let setup = try JSONDecoder().decode(Setup.self, from: line)
        machine = try Machine(setup)
        machine!.start()
    } catch { finish(text(error)) }
}

func ownerIsGone() {
    guard let vm = machine?.vm, vm.canStop else { exit(1) }
    vm.stop { _ in exit(1) }
}

Thread.detachNewThread {
    var buffer = Data()
    var chunk = [UInt8](repeating: 0, count: 1 << 16)
    while true {
        let n = Darwin.read(control, &chunk, chunk.count)
        if n <= 0 {
            DispatchQueue.main.async(execute: ownerIsGone)
            return
        }
        buffer.append(contentsOf: chunk[0..<n])
        while let end = buffer.firstIndex(of: 10) {
            let line = Data(buffer[buffer.startIndex..<end])
            buffer = Data(buffer[(end + 1)...])
            DispatchQueue.main.async { received(line) }
        }
    }
}
dispatchMain()
