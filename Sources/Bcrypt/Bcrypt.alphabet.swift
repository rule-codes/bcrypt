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

    static func encode(_ bytes: [UInt8]) -> String {
        alphabet.encode([Byte](bitPatterns: bytes))
    }

    static func decode(_ units: ArraySlice<UInt8>, trailing: Binary.Base.Trailing) throws(Bcrypt.Error) -> [UInt8] {
        do throws(Binary.Base.Decode.Error) {
            return [UInt8](bitPatterns: try alphabet.decode([Byte](bitPatterns: units), trailing: trailing))
        } catch {
            throw .text
        }
    }
}
