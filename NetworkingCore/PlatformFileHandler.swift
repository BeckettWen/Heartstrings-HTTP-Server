import Foundation
import Darwin

private func mimeTypeForPath(_ path: UnsafePointer<CChar>) -> StaticString {
    // Scan backward for the final '.' before any '/' without allocating URL or Dictionary.
    var len = 0
    while path[len] != 0 { len += 1 }
    var dotIndex = -1
    var i = len - 1
    while i >= 0 {
        let ch = path[i]
        if ch == 47 { // '/'
            break
        }
        if ch == 46 { // '.'
            dotIndex = i
            break
        }
        i -= 1
    }
    guard dotIndex > 0, path[dotIndex - 1] != 47, dotIndex + 1 < len else {
        return "application/octet-stream"
    }
    let extLen = len - (dotIndex + 1)
    guard extLen <= 8 else {
        return "application/octet-stream"
    }
    var buf = [UInt8](repeating: 0, count: extLen)
    for k in 0..<extLen {
        var b = UInt8(bitPattern: path[dotIndex + 1 + k])
        if b >= 65 && b <= 90 { b += 32 } // ASCII tolower
        buf[k] = b
    }
    switch String(decoding: buf, as: UTF8.self) {
    case "avif": return "image/avif"
    case "css": return "text/css; charset=utf-8"
    case "csv": return "text/csv; charset=utf-8"
    case "gif": return "image/gif"
    case "htm", "html": return "text/html; charset=utf-8"
    case "ico": return "image/x-icon"
    case "jpeg", "jpg": return "image/jpeg"
    case "js", "mjs": return "text/javascript; charset=utf-8"
    case "json", "map": return "application/json"
    case "mp3": return "audio/mpeg"
    case "mp4": return "video/mp4"
    case "ogg": return "audio/ogg"
    case "otf": return "font/otf"
    case "pdf": return "application/pdf"
    case "png": return "image/png"
    case "svg": return "image/svg+xml"
    case "ttf": return "font/ttf"
    case "txt": return "text/plain; charset=utf-8"
    case "wasm": return "application/wasm"
    case "wav": return "audio/wav"
    case "webm": return "video/webm"
    case "webp": return "image/webp"
    case "woff": return "font/woff"
    case "woff2": return "font/woff2"
    case "xml": return "application/xml; charset=utf-8"
    default: return "application/octet-stream"
    }
}

@_cdecl("heartstrings_swift_prepare_file_response")
public func heartstringsSwiftPrepareFileResponse(
    _ path: UnsafePointer<CChar>?,
    _ isGetRequest: Int32,
    _ descriptorOut: UnsafeMutablePointer<Int32>?,
    _ sizeOut: UnsafeMutablePointer<UInt64>?,
    _ contentTypeOut: UnsafeMutablePointer<CChar>?,
    _ contentTypeCapacity: UInt32
) -> Int32 {
    guard let path, let descriptorOut, let sizeOut, let contentTypeOut else {
        return 5
    }
    descriptorOut.pointee = -1
    sizeOut.pointee = 0
    guard contentTypeCapacity > 0 else {
        return 5
    }
    contentTypeOut[0] = 0

    let descriptor = Darwin.open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK)
    if descriptor == -1 {
        return errno == ENOENT || errno == ENOTDIR ? 1 : 3
    }

    var fileStatus = stat()
    guard Darwin.fstat(descriptor, &fileStatus) == 0 else {
        Darwin.close(descriptor)
        return 4
    }

    guard (fileStatus.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG),
          fileStatus.st_size >= 0 else {
        Darwin.close(descriptor)
        return 2
    }

    let contentType = mimeTypeForPath(path)
    let count = contentType.utf8CodeUnitCount
    guard count + 1 <= Int(contentTypeCapacity) else {
        Darwin.close(descriptor)
        return 5
    }

    contentType.withUTF8Buffer { buffer in
        for index in 0..<buffer.count {
            contentTypeOut[index] = CChar(bitPattern: buffer[index])
        }
    }
    contentTypeOut[count] = 0

    sizeOut.pointee = UInt64(fileStatus.st_size)
    if isGetRequest != 0 {
        descriptorOut.pointee = Int32(descriptor)
    } else {
        descriptorOut.pointee = -1
        Darwin.close(descriptor)
    }
    return 0
}
