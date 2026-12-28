#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <TargetConditionals.h>
#include <string.h>

// Native clients require the shared catalog. The signed CLI may open the same
// history with its own catalog, but never accepts a caller-supplied history root.
int32_t chain_kdbx_history_root(const char *catalog, const char *scope, char *output, size_t capacity) {
    @autoreleasepool {
        NSFileManager *fm = NSFileManager.defaultManager;
        NSURL *location = [NSURL fileURLWithFileSystemRepresentation:catalog isDirectory:YES relativeToURL:nil];
        NSString *bundle = NSBundle.mainBundle.bundleIdentifier;
#if TARGET_OS_OSX
        BOOL app = [bundle isEqual:@"chain.mac"] || [bundle isEqual:@"chain.mac.autofill"];
#else
        BOOL app = [bundle isEqual:@"chain.ios"] || [bundle isEqual:@"chain.ios.autofill"];
#endif
        BOOL cli = [bundle isEqual:@"chain.cli"];
        if (!app && !cli && ![location.lastPathComponent isEqual:@"KeePass Access"]) return 3;
        NSString *group = @"group.chain.hub";
#if TARGET_OS_OSX
        SecTaskRef task = SecTaskCreateFromSelf(NULL);
        if (!task) return 1;
        id groups = CFBridgingRelease(SecTaskCopyValueForEntitlement(task, CFSTR("com.apple.security.application-groups"), NULL));
        CFRelease(task);
        if (![groups isKindOfClass:NSArray.class] || ![groups containsObject:group]) return 1;
#endif
        NSURL *container = [fm containerURLForSecurityApplicationGroupIdentifier:group];
        if (!container) return 1;
        NSURL *expected = [container URLByAppendingPathComponent:@"KeePass Access"];
        if (!cli && ![location.URLByResolvingSymlinksInPath.path isEqual:expected.URLByResolvingSymlinksInPath.path]) return 1;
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
            (__bridge id)kSecAttrAccessGroup:@"492532F47M.chain.key",
            (__bridge id)kSecAttrService:@"chain.v1.audit-key",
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
        query[(__bridge id)kSecAttrLabel] = @"Chain • This Device • Access History";
        query[(__bridge id)kSecAttrDescription] = @"Chain Audit Key";
        query[(__bridge id)kSecAttrComment] = @"category:audit-key";
        query[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
        return SecItemAdd((__bridge CFDictionaryRef)query, NULL) == errSecSuccess ? 0 : 1;
    }
}
