#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// A signed terminal moved outside its bundle must fail closed.
int32_t chain_terminal_identity(void) {
    @autoreleasepool {
        SecCodeRef code = NULL;
        if (SecCodeCopySelf(kSecCSDefaultFlags, &code) != errSecSuccess) return -1;
        SecStaticCodeRef executable = NULL;
        OSStatus status = SecCodeCopyStaticCode(code, kSecCSDefaultFlags, &executable);
        CFRelease(code);
        if (status != errSecSuccess || !executable) return -1;
        CFDictionaryRef properties = NULL;
        status = SecCodeCopySigningInformation(executable, kSecCSSigningInformation, &properties);
        CFRelease(executable);
        if (status == errSecCSUnsigned) return 0;
        if (status != errSecSuccess || !properties) return -1;
        NSDictionary *info = CFBridgingRelease(properties);
        return [info[(__bridge NSString *)kSecCodeInfoIdentifier] isEqual:@"chain.tui"] ? 1 : 0;
    }
}

// Check the actual child as well as the bundle verified before spawn. The
// parent owns the unreaped child and its private pipes for the whole window.
bool chain_apple_policy_peer(pid_t pid) {
    @autoreleasepool {
        if (pid <= 1) return false;
        NSDictionary *attributes = @{(__bridge NSString *)kSecGuestAttributePid: @(pid)};
        SecCodeRef guest = NULL;
        if (SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attributes,
                                           kSecCSDefaultFlags, &guest) != errSecSuccess) return false;
        SecRequirementRef rule = NULL;
        OSStatus status = SecRequirementCreateWithString(
            CFSTR("anchor apple generic and identifier \"chain.cli\" and certificate leaf[subject.OU] = \"492532F47M\""),
            kSecCSDefaultFlags, &rule);
        if (status == errSecSuccess) {
            status = SecCodeCheckValidity(guest, kSecCSDefaultFlags, rule);
            CFRelease(rule);
        }
        CFRelease(guest);
        return status == errSecSuccess;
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
        if (![team isEqual:@"492532F47M"] || ![identifier isEqual:@"chain.cli"] ||
            ![space isEqual:@"chain.v1"] || ![group isEqual:@"492532F47M.chain.gui"] ||
            ![groups isKindOfClass:NSArray.class] ||
            ![groups containsObject:group] || ![identifier isEqual:info[@"CFBundleIdentifier"]] ||
            ![team isEqual:entitlements[@"com.apple.developer.team-identifier"]]) return false;
        NSArray *components = @[team, identifier, group, space];
        return [[components componentsJoinedByString:@"/"] getCString:target maxLength:capacity encoding:NSASCIIStringEncoding];
    }
}
