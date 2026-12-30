internal import ASCII
public import Cardinal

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
    public var rounds: Cardinal { Cardinal(UInt(1) << exponent) }
}

extension Bcrypt.Cost: Comparable {
    public static func < (lhs: Self, rhs: Self) -> Bool { lhs.exponent < rhs.exponent }
}

extension Bcrypt.Cost {
    init(tens: ASCII.Code, units: ASCII.Code) throws(Bcrypt.Error) {
        guard let tens = ASCII.Decimal.value(tens), let units = ASCII.Decimal.value(units) else { throw .text }
        try self.init(tens * 10 + units)
    }

    var codes: [ASCII.Code] {
        var codes: [ASCII.Code] = exponent < 10 ? [.`0`] : []
        ASCII.Decimal.serialize(exponent, into: &codes)
        return codes
    }
}

extension Bcrypt.Cost: CustomStringConvertible {
    public var description: String { String(ascii: codes) }
}
