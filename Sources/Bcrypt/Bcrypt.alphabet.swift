internal import ASCII
internal import Binary
internal import Byte

extension Bcrypt {
    static let alphabet: Binary.Base.`64`.Alphabet = {
        guard
            let alphabet = Binary.Base.`64`.Alphabet(
                "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
            )
        else { preconditionFailure("the alphabet of bcrypt has 64 distinct symbols") }
        return alphabet
    }()

    static func encode(_ bytes: [Byte]) -> [ASCII.Code] {
        var codes: [ASCII.Code] = []
        codes.reserveCapacity((bytes.count * 4 + 2) / 3)
        alphabet.encode(bytes) { piece in
            for index in piece.indices { codes.append(ASCII.Code(unchecked: piece[index])) }
        }
        return codes
    }

    static func decode(_ codes: ArraySlice<ASCII.Code>, trailing: Binary.Base.Trailing) throws(Bcrypt.Error) -> [Byte] {
        do throws(Binary.Base.Decode.Error) {
            return try alphabet.decode(codes.map({ $0.byte }), trailing: trailing)
        } catch {
            throw .text
        }
    }
}
