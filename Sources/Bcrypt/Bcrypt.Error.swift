extension Bcrypt {
    public enum Error: Swift.Error, Hashable {
        case cost(Int)
        case saltLength(Int)
        case nullInPassword
        case text
    }
}
