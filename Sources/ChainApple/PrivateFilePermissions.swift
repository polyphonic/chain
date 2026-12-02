import Darwin
#if !CHAIN_QR_STANDALONE
import ChainCore
#endif

/// Mode bits alone do not exclude access granted by an extended ACL.
/// Fail closed instead of rewriting an owner's existing access policy.
package enum PrivateFilePermissions {
    package static func requireNoACL(_ descriptor: Int32) throws {
        errno = 0
        guard let acl = acl_get_fd_np(descriptor, ACL_TYPE_EXTENDED) else {
            // Darwin reports ENOENT for an existing object without an ACL.
            guard errno == ENOENT else { throw ChainError.invalidInput }
            return
        }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        guard acl_valid(acl) == 0 else { throw ChainError.invalidInput }
        var entry: acl_entry_t?
        errno = 0
        guard acl_get_entry(acl, Int32(ACL_FIRST_ENTRY.rawValue), &entry) == -1, errno == EINVAL else {
            throw ChainError.invalidInput
        }
    }
}
