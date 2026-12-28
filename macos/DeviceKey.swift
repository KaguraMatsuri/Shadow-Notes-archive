import CryptoKit
import Foundation
import LocalAuthentication
import Security

// Capability detection never uses an existing user's key, and failures of a
// requested operation are never interpreted as a change in hardware support.
@_cdecl("shadow_device_capability")
public func capability() -> Int32 {
    guard SecureEnclave.isAvailable else { return 0 }
    if #available(macOS 26, *) { return 1 }
    return 2
}

// Layout of the local device record: 1568 bytes of KEM ciphertext followed by
// Apple's device-bound representation. It never enters the backup snapshot.
@_cdecl("shadow_mlkem1024_enroll")
public func enroll(_ record: UnsafeMutablePointer<UInt8>, _ capacity: Int,
                   _ secret: UnsafeMutablePointer<UInt8>) -> Int {
    guard #available(macOS 26, *), SecureEnclave.isAvailable,
          let access = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .userPresence], nil) else { return 0 }
    do {
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        let key = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: access, authenticationContext: context)
        let result = try key.publicKey.encapsulate()
        let handle = key.dataRepresentation
        let length = result.encapsulated.count + handle.count
        guard length <= capacity, result.encapsulated.count == 1568,
              !handle.isEmpty, result.sharedSecret.bitCount == 256 else { return 0 }
        result.encapsulated.copyBytes(to: record, count: 1568)
        handle.copyBytes(to: record.advanced(by: 1568), count: handle.count)
        result.sharedSecret.withUnsafeBytes { secret.update(from: $0.bindMemory(to: UInt8.self).baseAddress!, count: 32) }
        return length
    } catch { return 0 }
}

@_cdecl("shadow_mlkem1024_open")
public func openKey(_ record: UnsafePointer<UInt8>, _ length: Int,
                    _ secret: UnsafeMutablePointer<UInt8>) -> Int32 {
    guard #available(macOS 26, *), SecureEnclave.isAvailable, length > 1568 else { return 0 }
    let context = LAContext()
    defer { context.invalidate() }
    do {
        let handle = Data(bytes: record.advanced(by: 1568), count: length - 1568)
        let key = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: handle, authenticationContext: context)
        let shared = try key.decapsulate(Data(bytes: record, count: 1568))
        guard shared.bitCount == 256 else { return 0 }
        shared.withUnsafeBytes { secret.update(from: $0.bindMemory(to: UInt8.self).baseAddress!, count: 32) }
        return 1
    } catch { return 0 }
}
