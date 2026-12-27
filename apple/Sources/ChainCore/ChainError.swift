public enum ChainError: String, Error, Codable, Sendable {
    case invalidInput, notFound, denied, expired, storageFailure, auditFailure
    case authenticationRequired, unsupported, dependencyMissing, conflict, processFailed, vaultNotInitialized
    case terminalRequired, cancelled, confirmationMismatch, syncUnavailable, localCustodyUnsupported, rateLimited
}
