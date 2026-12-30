import Darwin
import CryptoKit
import Foundation
import LocalAuthentication
import Security

// No global policy changes. The process must not write a traditional core.
@_cdecl("shadow_disable_core")
public func disableCore() -> Int32 {
    var limit = rlimit(rlim_cur: 0, rlim_max: 0)
    return setrlimit(RLIMIT_CORE, &limit)
}

@_cdecl("shadow_key_page")
public func keyPage() -> UnsafeMutableRawPointer? {
    let size = Int(getpagesize())
    guard let mapping = mmap(nil, size * 3, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0),
          mapping != MAP_FAILED else { return nil }
    // Leave an inaccessible guard page on either side of the locked page.
    let page = mapping.advanced(by: size)
    guard mprotect(page, size, PROT_READ | PROT_WRITE) == 0, mlock(page, size) == 0 else {
        munmap(mapping, size * 3)
        return nil
    }
    return page
}

@_cdecl("shadow_free_key_page")
public func freeKeyPage(_ page: UnsafeMutableRawPointer) {
    let size = Int(getpagesize())
    // The caller has already zeroized the key before the page can be swapped.
    munlock(page, size)
    munmap(page.advanced(by: -size), size * 3)
}

// Capability detection never uses an existing user's key, and failures of a
// requested operation are never interpreted as a change in hardware support.
@_cdecl("shadow_device_capability")
public func capability() -> Int32 {
    guard #available(macOS 26, *), SecureEnclave.isAvailable else { return 0 }
    var brand = [UInt8](repeating: 0, count: 128)
    var length = brand.count
    guard sysctlbyname("machdep.cpu.brand_string", &brand, &length, nil, 0) == 0,
          length > 0, length <= brand.count else { return 0 }
    let name = String(decoding: brand.prefix(while: { $0 != 0 }), as: UTF8.self)
    guard name.hasPrefix("Apple M"), let model = name.dropFirst(7).split(separator: " ").first,
          let generation = UInt(model), generation > 0 else { return 0 }
    return 1
}

// Exercise the native provider without touching a saved binding or prompting.
@_cdecl("shadow_native_ready")
public func nativeReady() -> Int32 {
    guard #available(macOS 26, *), capability() == 1,
          let access = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], nil) else { return 0 }
    let context = LAContext()
    context.interactionNotAllowed = true
    defer { context.invalidate() }
    do {
        let key = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: access, authenticationContext: context)
        let pair = try key.publicKey.encapsulate()
        let recovered = try key.decapsulate(pair.encapsulated)
        return recovered.bitCount == 256 && recovered == pair.sharedSecret ? 1 : 0
    } catch { return 0 }
}

// Layout of the local device record: 1568 bytes of KEM ciphertext followed by
// Apple's device-bound representation. It never enters the backup snapshot.
@_cdecl("shadow_mlkem1024_enroll")
public func enroll(_ record: UnsafeMutablePointer<UInt8>, _ capacity: Int,
                   _ secret: UnsafeMutablePointer<UInt8>, _ silent: Int32) -> Int {
    guard #available(macOS 26, *), SecureEnclave.isAvailable,
          let access = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            silent != 0 ? [.privateKeyUsage] : [.privateKeyUsage, .userPresence], nil) else { return 0 }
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

// Keep user cancellation distinct from a failed device operation.
private func openFailure(_ error: Error) -> Int32 {
    var current: NSError? = error as NSError
    for _ in 0..<8 {
        guard let e = current else { break }
        if (e.domain == LAError.errorDomain && e.code == LAError.Code.userCancel.rawValue)
            || (e.domain == NSOSStatusErrorDomain && e.code == Int(errSecUserCanceled)) {
            return -1
        }
        current = e.userInfo[NSUnderlyingErrorKey] as? NSError
    }
    return 0
}

@_cdecl("shadow_mlkem1024_open")
public func openKey(_ record: UnsafePointer<UInt8>, _ length: Int,
                    _ secret: UnsafeMutablePointer<UInt8>, _ silent: Int32) -> Int32 {
    guard #available(macOS 26, *), SecureEnclave.isAvailable, length > 1568 else { return 0 }
    let context = LAContext()
    context.interactionNotAllowed = silent != 0
    defer { context.invalidate() }
    do {
        let handle = Data(bytes: record.advanced(by: 1568), count: length - 1568)
        let key = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: handle, authenticationContext: context)
        let shared = try key.decapsulate(Data(bytes: record, count: 1568))
        guard shared.bitCount == 256 else { return 0 }
        shared.withUnsafeBytes { secret.update(from: $0.bindMemory(to: UInt8.self).baseAddress!, count: 32) }
        return 1
    } catch { return openFailure(error) }
}

// Older devices keep the P-256 private key inside the Secure Enclave.
// CryptoKit HPKE wraps only the 64-byte ML-KEM seed. The Rust caller
// clears its own buffers. No keychain item or exported private key is needed.
private let seedInfo = Data("shadow/3/device/mlkem1024/seed".utf8)

@_cdecl("shadow_protect_seed")
public func protectSeed(_ seed: UnsafePointer<UInt8>, _ output: UnsafeMutablePointer<UInt8>,
                        _ capacity: Int, _ silent: Int32) -> Int {
    protect(seed, output, capacity, folder: false, silent: silent != 0)
}

@_cdecl("shadow_folder_available")
public func folderAvailable() -> Int32 {
    let context = LAContext()
    defer { context.invalidate() }
    guard SecureEnclave.isAvailable,
          context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
          context.biometryType == .touchID else { return 0 }
    return 1
}

@_cdecl("shadow_folder_protect")
public func protectFolder(_ seed: UnsafePointer<UInt8>, _ output: UnsafeMutablePointer<UInt8>,
                          _ capacity: Int) -> Int {
    guard folderAvailable() == 1 else { return 0 }
    return protect(seed, output, capacity, folder: true)
}

private let folderInfo = Data("shadow/folder/touch-id/1".utf8)

private func protect(_ seed: UnsafePointer<UInt8>, _ output: UnsafeMutablePointer<UInt8>,
                     _ capacity: Int, folder: Bool, silent: Bool = false) -> Int {
    guard SecureEnclave.isAvailable,
          let access = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            folder ? [.privateKeyUsage, .biometryCurrentSet] : (silent ? [.privateKeyUsage] : [.privateKeyUsage, .userPresence]), nil) else { return 0 }
    let context = LAContext()
    context.interactionNotAllowed = true
    defer { context.invalidate() }
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            compactRepresentable: false, accessControl: access, authenticationContext: context)
        var sender = try HPKE.Sender(recipientKey: key.publicKey,
            ciphersuite: .P256_SHA256_AES_GCM_256, info: folder ? folderInfo : seedInfo)
        let clear = Data(bytesNoCopy: UnsafeMutableRawPointer(mutating: seed),
                         count: 64, deallocator: .none)
        let sealed = try sender.seal(clear)
        let handle = key.dataRepresentation
        guard sender.encapsulatedKey.count == 65, sealed.count == 80, !handle.isEmpty,
              145 + handle.count <= capacity else { return 0 }
        sender.encapsulatedKey.copyBytes(to: output, count: 65)
        sealed.copyBytes(to: output.advanced(by: 65), count: 80)
        handle.copyBytes(to: output.advanced(by: 145), count: handle.count)
        return 145 + handle.count
    } catch { return 0 }
}

@_cdecl("shadow_release_seed")
public func releaseSeed(_ record: UnsafePointer<UInt8>, _ length: Int,
                        _ seed: UnsafeMutablePointer<UInt8>, _ silent: Int32) -> Int32 {
    release(record, length, seed, folder: false, silent: silent != 0)
}

@_cdecl("shadow_folder_release")
public func releaseFolder(_ record: UnsafePointer<UInt8>, _ length: Int,
                          _ seed: UnsafeMutablePointer<UInt8>) -> Int32 {
    release(record, length, seed, folder: true)
}

private func release(_ record: UnsafePointer<UInt8>, _ length: Int,
                     _ seed: UnsafeMutablePointer<UInt8>, folder: Bool, silent: Bool = false) -> Int32 {
    guard SecureEnclave.isAvailable, length > 145 else { return 0 }
    let context = LAContext()
    context.interactionNotAllowed = silent
    defer { context.invalidate() }
    do {
        let handle = Data(bytes: record.advanced(by: 145), count: length - 145)
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: handle, authenticationContext: context)
        var recipient = try HPKE.Recipient(privateKey: key,
            ciphersuite: .P256_SHA256_AES_GCM_256, info: folder ? folderInfo : seedInfo,
            encapsulatedKey: Data(bytes: record, count: 65))
        var clear = try recipient.open(Data(bytes: record.advanced(by: 65), count: 80))
        defer { clear.resetBytes(in: clear.indices) }
        guard clear.count == 64 else { return 0 }
        clear.copyBytes(to: seed, count: 64)
        return 1
    } catch { return folder ? 0 : openFailure(error) }
}

// Verify the current executable and sealed resources before opening any vault.
// Local ad-hoc signatures check consistency, not publisher identity.
@_cdecl("shadow_check_bundle")
public func checkBundle() -> Int32 {
    var running: SecCode?
    var disk: SecStaticCode?
    let flags = SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckNestedCode)
    guard SecCodeCopySelf([], &running) == errSecSuccess, let running,
          SecCodeCheckValidity(running, [], nil) == errSecSuccess,
          SecCodeCopyStaticCode(running, [], &disk) == errSecSuccess, let disk,
          SecStaticCodeCheckValidity(disk, flags, nil) == errSecSuccess else { return 0 }
    return 1
}
