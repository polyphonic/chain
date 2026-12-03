#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <TargetConditionals.h>
#include <string.h>

// App and extension use the OS-resolved shared container; the CLI can join
// the same catalog. A standalone portable CLI catalog retains its own format.
int32_t chain_kdbx_history_root(const char *catalog, const char *scope, char *output, size_t capacity) {
    @autoreleasepool {
        NSFileManager *fm = NSFileManager.defaultManager;
        NSURL *location = [NSURL fileURLWithFileSystemRepresentation:catalog isDirectory:YES relativeToURL:nil];
        NSString *bundle = NSBundle.mainBundle.bundleIdentifier;
        BOOL app = [bundle isEqual:@"io.polyphonic.chain"] || [bundle isEqual:@"io.polyphonic.chain.autofill"];
        if (!app && ![location.lastPathComponent isEqual:@"KeePass Access"]) return 3;
#if TARGET_OS_OSX
        NSString *group = @"492532F47M.io.polyphonic.chain.audit";
        SecTaskRef task = SecTaskCreateFromSelf(NULL);
        if (!task) return 1;
        id groups = CFBridgingRelease(SecTaskCopyValueForEntitlement(task, CFSTR("com.apple.security.application-groups"), NULL));
        CFRelease(task);
        if (![groups isKindOfClass:NSArray.class] || ![groups containsObject:group]) return 1;
#else
        NSString *group = @"group.io.polyphonic.chain.audit";
#endif
        NSURL *container = [fm containerURLForSecurityApplicationGroupIdentifier:group];
        if (!container) return 1;
        NSURL *expected = [container URLByAppendingPathComponent:@"KeePass Access"];
        if (![location.URLByResolvingSymlinksInPath.path isEqual:expected.URLByResolvingSymlinksInPath.path]) return 1;
        NSURL *base = [container URLByAppendingPathComponent:@"Library/Application Support/Chain/Audit"];
        NSURL *root = [base URLByAppendingPathComponent:[NSString stringWithUTF8String:scope]];
        if (![fm createDirectoryAtURL:root withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:nil] ||
            ![root setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:nil]) return 1;
        return [root getFileSystemRepresentation:output maxLength:capacity] ? 0 : 1;
    }
}

int32_t chain_kdbx_catalog_key(const char *account, uint8_t *state, bool write) {
    @autoreleasepool {
        NSMutableDictionary *query = [@{
            (__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrAccessGroup:@"492532F47M.io.polyphonic.chain",
            (__bridge id)kSecAttrService:@"io.polyphonic.chain.v1.audit-catalog-key.v1",
            (__bridge id)kSecAttrAccount:[NSString stringWithUTF8String:account],
            (__bridge id)kSecAttrSynchronizable:@NO, (__bridge id)kSecUseDataProtectionKeychain:@YES
        } mutableCopy];
        if (!write) {
            query[(__bridge id)kSecReturnData] = @YES;
            CFTypeRef result = NULL;
            OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
            NSData *data = CFBridgingRelease(result);
            if (status == errSecItemNotFound) return 3;
            if (status != errSecSuccess || data.length != 33) return 1;
            [data getBytes:state length:33];
            return 0;
        }
        NSData *data = [NSData dataWithBytesNoCopy:state length:33 freeWhenDone:NO];
        if (state[0] == 1) {
            NSDictionary *changes = @{(__bridge id)kSecValueData:data};
            return SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)changes) == errSecSuccess ? 0 : 1;
        }
        if (state[0] != 0) return 1;
        query[(__bridge id)kSecValueData] = data;
        query[(__bridge id)kSecAttrLabel] = @"Chain Access History (This Device)";
        query[(__bridge id)kSecAttrDescription] = @"Chain Audit Key";
        query[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
        return SecItemAdd((__bridge CFDictionaryRef)query, NULL) == errSecSuccess ? 0 : 1;
    }
}
