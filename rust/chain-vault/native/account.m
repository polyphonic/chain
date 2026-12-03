#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

// Same device-wide pause file as MacAgentAccess. Check at disclosure time,
// including for sharing windows opened before the owner paused access.
bool chain_apple_agent_access_enabled(const unsigned char *vault) {
    @autoreleasepool {
        NSURL *group = [NSFileManager.defaultManager containerURLForSecurityApplicationGroupIdentifier:@"492532F47M.io.polyphonic.chain.audit"];
        if (!group) return false;
        NSURL *file = [group URLByAppendingPathComponent:@"Agent Access Paused"];
        struct stat info;
        if (lstat(file.fileSystemRepresentation, &info) == 0 || errno != ENOENT || !vault) return false;
        NSUUID *identity = [[NSUUID alloc] initWithUUIDBytes:vault];
        NSString *name = [@"Agent Access keepass " stringByAppendingString:identity.UUIDString.lowercaseString];
        NSURL *permission = [group URLByAppendingPathComponent:name];
        return lstat(permission.fileSystemRepresentation, &info) == 0 && S_ISREG(info.st_mode) && info.st_uid == getuid();
    }
}

// Only a signed app with a sealed Info.plist and matching Keychain entitlement
// can carry its custody identity to a new filesystem path.
bool chain_apple_account(const char *executable, char *target, size_t capacity) {
    @autoreleasepool {
        NSURL *path = [NSURL fileURLWithFileSystemRepresentation:executable isDirectory:NO relativeToURL:nil];
        NSURL *app = [[[path URLByDeletingLastPathComponent] URLByDeletingLastPathComponent] URLByDeletingLastPathComponent];
        SecStaticCodeRef code = NULL;
        if (SecStaticCodeCreateWithPath((__bridge CFURLRef)app, kSecCSDefaultFlags, &code) != errSecSuccess) return false;
        SecRequirementRef requirement = NULL;
        OSStatus status = SecRequirementCreateWithString(CFSTR("anchor apple generic"), kSecCSDefaultFlags, &requirement);
        if (status == errSecSuccess) {
            status = SecStaticCodeCheckValidity(code, kSecCSStrictValidate, requirement);
            CFRelease(requirement);
        }
        CFDictionaryRef properties = NULL;
        if (status == errSecSuccess) status = SecCodeCopySigningInformation(code, kSecCSSigningInformation, &properties);
        CFRelease(code);
        if (status != errSecSuccess || !properties) return false;
        NSDictionary *signing = CFBridgingRelease(properties);
        // Use the validated bundle's main executable, even from a sibling in the
        // same app. Compare with the caller's realpath (/var can alias /private/var).
        NSURL *mainExecutable = signing[(__bridge NSString *)kSecCodeInfoMainExecutable];
        char mainPath[PATH_MAX];
        if (![mainExecutable isKindOfClass:NSURL.class] || !mainExecutable.isFileURL ||
            !realpath(mainExecutable.fileSystemRepresentation, mainPath) ||
            strcmp(mainPath, executable) != 0) return false;
        NSString *team = signing[(__bridge NSString *)kSecCodeInfoTeamIdentifier];
        NSString *identifier = signing[(__bridge NSString *)kSecCodeInfoIdentifier];
        NSDictionary *info = signing[(__bridge NSString *)kSecCodeInfoPList];
        NSDictionary *entitlements = signing[(__bridge NSString *)kSecCodeInfoEntitlementsDict];
        if (![info isKindOfClass:NSDictionary.class] || ![entitlements isKindOfClass:NSDictionary.class]) return false;
        NSString *group = info[@"ChainKeychainAccessGroup"], *space = info[@"ChainKeychainNamespace"];
        NSArray *groups = entitlements[@"keychain-access-groups"];
        if (![team isEqual:@"492532F47M"] || ![identifier isEqual:@"io.polyphonic.chain.cli"] ||
            ![space isEqual:@"io.polyphonic.chain.v1"] || ![group isEqual:@"492532F47M.io.polyphonic.chain"] ||
            ![groups isKindOfClass:NSArray.class] ||
            ![groups containsObject:group] || ![identifier isEqual:info[@"CFBundleIdentifier"]] ||
            ![team isEqual:entitlements[@"com.apple.developer.team-identifier"]]) return false;
        NSArray *components = @[team, identifier, group, space];
        return [[components componentsJoinedByString:@"/"] getCString:target maxLength:capacity encoding:NSASCIIStringEncoding];
    }
}
