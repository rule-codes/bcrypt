# bcrypt

Use this package when you need the bcrypt password hash: hash a password with a cost and a salt you give, read and write the $2a$, $2b$ and $2y$ texts as values, and verify a password against one.

Class: atom.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

## Install

- `.package(url: "https://github.com/rule-codes/bcrypt", branch: "main")`
- `.product(name: "Bcrypt", package: "bcrypt")`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `Bcrypt` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### Bcrypt

- `Bcrypt` (enum)
- `Bcrypt.Cost` (struct)
- `Bcrypt.Digest` (struct)
- `Bcrypt.Error` (enum)
- `Bcrypt.Hash` (struct)
- `Bcrypt.Password` (struct)
- `Bcrypt.Salt` (struct)
- `Bcrypt.Setting` (struct)
- `Bcrypt.Version` (enum)
