internal import Binary
internal import Blowfish
public import Byte
internal import Cardinal

extension Bcrypt {
    public struct Salt: Hashable, Sendable {
        let bits: UInt128

        public init(_ bytes: some Swift.Collection<Byte>) throws(Bcrypt.Error) {
            guard let bits = UInt128(bytes: bytes, endianness: .big) else {
                throw .saltLength(Cardinal(UInt(bytes.count)))
            }
            self.bits = bits
        }
    }
}

extension Bcrypt.Salt {
    public var bytes: [Byte] { bits.bytes(endianness: .big) }

    var salt: Blowfish.Salt {
        Blowfish.Salt(
            Blowfish.Block(UInt64(truncatingIfNeeded: bits >> 64)),
            Blowfish.Block(UInt64(truncatingIfNeeded: bits))
        )
    }
}
