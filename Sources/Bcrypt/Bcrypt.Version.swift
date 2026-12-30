public import ASCII

extension Bcrypt {
    public enum Version: ASCII.Code, Sendable {
        case a = 0x61
        case b = 0x62
        case y = 0x79
    }
}

extension Bcrypt.Version {
    var code: ASCII.Code { rawValue }
}

extension Bcrypt.Version: CustomStringConvertible {
    public var description: String { String(ascii: [code]) }
}
