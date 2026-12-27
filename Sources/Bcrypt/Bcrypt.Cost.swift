extension Bcrypt {
    public struct Cost: Hashable, Sendable {
        public let exponent: Int

        public init(_ exponent: some BinaryInteger) throws(Bcrypt.Error) {
            guard (4...31).contains(exponent) else { throw .cost(Int(clamping: exponent)) }
            self.exponent = Int(exponent)
        }
    }
}

extension Bcrypt.Cost {
    public var rounds: UInt32 { 1 << UInt32(exponent) }
}

extension Bcrypt.Cost: Comparable {
    public static func < (lhs: Self, rhs: Self) -> Bool { lhs.exponent < rhs.exponent }
}

extension Bcrypt.Cost: CustomStringConvertible {
    public var description: String { exponent < 10 ? "0\(exponent)" : "\(exponent)" }
}
