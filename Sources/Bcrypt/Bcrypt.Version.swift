extension Bcrypt {
    public enum Version: UInt8, Sendable {
        case a = 0x61
        case b = 0x62
        case y = 0x79
    }
}

extension Bcrypt.Version: CustomStringConvertible {
    public var description: String {
        switch self {
        case .a: "a"
        case .b: "b"
        case .y: "y"
        }
    }
}
