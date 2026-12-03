#import <Foundation/Foundation.h>
#include <stdbool.h>
#include <string.h>

// Foundation owns coordination with document providers. All record and
// replacement logic runs synchronously in the Rust accessor.
bool chain_coordinate_file(const char *path, bool writing, void *context, void (*access)(void *)) {
    @autoreleasepool {
        NSURL *url = [NSURL fileURLWithFileSystemRepresentation:path isDirectory:NO relativeToURL:nil];
        if (!url) return false;
        NSFileManager *manager = NSFileManager.defaultManager;
        if (![manager isUbiquitousItemAtURL:url] && ![manager isUbiquitousItemAtURL:url.URLByDeletingLastPathComponent]) {
            access(context);
            return true;
        }
        NSFileCoordinator *coordinator = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
        NSError *error = nil;
        __block bool called = false;
        void (^accessor)(NSURL *) = ^(NSURL *coordinated) {
            // The caller checked this exact location. A move must return to
            // the selector for explicit location reconciliation.
            if (!strcmp(coordinated.fileSystemRepresentation, path)) {
                called = true;
                access(context);
            }
        };
        if (writing) {
            [coordinator coordinateWritingItemAtURL:url options:NSFileCoordinatorWritingForReplacing error:&error byAccessor:accessor];
        } else {
            [coordinator coordinateReadingItemAtURL:url options:0 error:&error byAccessor:accessor];
        }
        return called && !error;
    }
}

// A fresh, one-shot provider observation outside the file coordinator accessor.
int chain_icloud_file_status(const char *path) {
    @autoreleasepool {
        NSURL *url = [NSURL fileURLWithFileSystemRepresentation:path isDirectory:NO relativeToURL:nil];
        if (!url || ![NSFileManager.defaultManager isUbiquitousItemAtURL:url]) return 0;
        id conflict = nil, uploadError = nil, uploaded = nil, uploading = nil;
        if (![url getResourceValue:&conflict forKey:NSURLUbiquitousItemHasUnresolvedConflictsKey error:nil]
            || ![conflict isKindOfClass:NSNumber.class]) return 0;
        if ([conflict boolValue]) return 4;
        if (![url getResourceValue:&uploadError forKey:NSURLUbiquitousItemUploadingErrorKey error:nil]) return 0;
        if ([uploadError isKindOfClass:NSError.class]) return 5;
        if ([url getResourceValue:&uploading forKey:NSURLUbiquitousItemIsUploadingKey error:nil]
            && [uploading isKindOfClass:NSNumber.class] && [uploading boolValue]) return 2;
        if (![url getResourceValue:&uploaded forKey:NSURLUbiquitousItemIsUploadedKey error:nil]
            || ![uploaded isKindOfClass:NSNumber.class]) return 0;
        return [uploaded boolValue] ? 3 : 1;
    }
}
