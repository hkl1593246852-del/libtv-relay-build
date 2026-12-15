// LibTVRelayHook.m
// Runtime host/header rewrite for the LibTV iOS client (arm64, iOS 15.6+).
// Build: xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=15.6
//        -dynamiclib -fobjc-arc -framework Foundation
//        -install_name @executable_path/Frameworks/liblibtvrelay.dylib
//        -o liblibtvrelay.dylib LibTVRelayHook.m
//
// Config: libtvrelay.json in the App Documents folder (checked first) or the app bundle.
//
// {
//   "log": true,
//   "force_scheme": "https",
//   "hosts": {
//     "api.liblib.tv": "relay.example.com",
//     "appapi.libtv.com": "relay.example.com",
//     "im.liblib.tv": "relay.example.com"
//   },
//   "headers": {
//     "authorization": "Bearer REPLACE_WITH_RELAY_KEY"
//   },
//   "remove_headers": []
// }

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <stdarg.h>

static NSDictionary<NSString *, NSString *> *gHostMap;
static NSDictionary<NSString *, NSString *> *gHeaderMap;
static NSSet<NSString *> *gRemoveHeaders;
static NSString *gForceScheme;
static BOOL gLog;

static void TVRelayLog(NSString *fmt, ...) {
    if (!gLog) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    NSString *message = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    NSLog(@"[libtvrelay] %@", message);
}

static void TVRelayLoadConfig(void) {
    NSMutableArray<NSString *> *paths = [NSMutableArray array];
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (docs.length) {
        [paths addObject:[docs stringByAppendingPathComponent:@"libtvrelay.json"]];
    }
    NSString *bundlePath = [[NSBundle mainBundle] pathForResource:@"libtvrelay" ofType:@"json"];
    if (bundlePath.length) {
        [paths addObject:bundlePath];
    }

    NSDictionary *cfg = nil;
    for (NSString *path in paths) {
        NSData *data = [NSData dataWithContentsOfFile:path];
        if (!data) {
            continue;
        }
        id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
        if ([obj isKindOfClass:[NSDictionary class]]) {
            cfg = obj;
            TVRelayLog(@"config: %@", path);
            break;
        }
    }
    if (!cfg) {
        return;
    }

    gLog = [cfg[@"log"] boolValue];
    if ([cfg[@"force_scheme"] isKindOfClass:[NSString class]]) {
        gForceScheme = cfg[@"force_scheme"];
    }

    NSMutableDictionary<NSString *, NSString *> *hosts = [NSMutableDictionary dictionary];
    id hostCfg = cfg[@"hosts"];
    if ([hostCfg isKindOfClass:[NSDictionary class]]) {
        for (id key in hostCfg) {
            id value = hostCfg[key];
            if ([key isKindOfClass:[NSString class]] && [value isKindOfClass:[NSString class]] &&
                [(NSString *)key length] && [(NSString *)value length]) {
                hosts[[(NSString *)key lowercaseString]] = value;
            }
        }
    }
    gHostMap = hosts;

    NSMutableDictionary<NSString *, NSString *> *headers = [NSMutableDictionary dictionary];
    id headerCfg = cfg[@"headers"];
    if ([headerCfg isKindOfClass:[NSDictionary class]]) {
        for (id key in headerCfg) {
            id value = headerCfg[key];
            if ([key isKindOfClass:[NSString class]] && [value isKindOfClass:[NSString class]]) {
                headers[[(NSString *)key lowercaseString]] = value;
            }
        }
    }
    gHeaderMap = headers;

    NSMutableSet<NSString *> *remove = [NSMutableSet set];
    id removeCfg = cfg[@"remove_headers"];
    if ([removeCfg isKindOfClass:[NSArray class]]) {
        for (id item in removeCfg) {
            if ([item isKindOfClass:[NSString class]]) {
                [remove addObject:[(NSString *)item lowercaseString]];
            }
        }
    }
    gRemoveHeaders = remove;

    TVRelayLog(@"loaded hosts=%@ headers=%@ remove=%@", gHostMap, gHeaderMap.allKeys, gRemoveHeaders);
}

static NSURL *TVRelayRewriteURL(NSURL *url) {
    if (!url || !url.host.length) {
        return url;
    }
    NSString *target = gHostMap[url.host.lowercaseString];
    if (!target) {
        return url;
    }
    NSURLComponents *parts = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    if (!parts) {
        return url;
    }

    if ([target containsString:@"://"]) {
        NSURLComponents *mapped = [NSURLComponents componentsWithString:target];
        if (!mapped) {
            return url;
        }
        if (mapped.scheme.length) {
            parts.scheme = mapped.scheme;
        }
        if (mapped.host.length) {
            parts.host = mapped.host;
        }
        parts.port = mapped.port;
        if (mapped.path.length) {
            parts.path = mapped.path;
        }
    } else {
        parts.host = target;
        if (gForceScheme.length) {
            NSString *scheme = parts.scheme.lowercaseString;
            if ([scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"]) {
                parts.scheme = gForceScheme;
            }
        }
    }

    NSURL *rewritten = parts.URL;
    if (rewritten) {
        TVRelayLog(@"url %@ -> %@", url, rewritten);
        return rewritten;
    }
    return url;
}

static NSURLRequest *TVRelayRewriteRequest(NSURLRequest *request) {
    if (!request.URL || !request.URL.host.length) {
        return request;
    }
    NSString *host = request.URL.host.lowercaseString;
    if (!gHostMap[host]) {
        return request;
    }

    NSMutableURLRequest *copy = [request mutableCopy];
    NSURL *rewritten = TVRelayRewriteURL(request.URL);
    if (rewritten) {
        copy.URL = rewritten;
        [copy setValue:nil forHTTPHeaderField:@"Host"];
    }
    for (NSString *name in gHeaderMap) {
        [copy setValue:gHeaderMap[name] forHTTPHeaderField:name];
    }
    for (NSString *name in gRemoveHeaders) {
        [copy setValue:nil forHTTPHeaderField:name];
    }
    return copy;
}

static void TVRelaySwizzle(Class cls, SEL original, SEL replacement) {
    Method a = class_getInstanceMethod(cls, original);
    Method b = class_getInstanceMethod(cls, replacement);
    if (a && b) {
        method_exchangeImplementations(a, b);
    } else {
        TVRelayLog(@"skip %@ %@", cls, NSStringFromSelector(original));
    }
}

@interface NSURLSession (LibTVRelay)
- (NSURLSessionDataTask *)relay_dataTaskWithRequest:(NSURLRequest *)request;
- (NSURLSessionDataTask *)relay_dataTaskWithRequest:(NSURLRequest *)request
                                   completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler;
- (NSURLSessionDataTask *)relay_dataTaskWithURL:(NSURL *)url;
- (NSURLSessionDataTask *)relay_dataTaskWithURL:(NSURL *)url
                               completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler;
- (NSURLSessionUploadTask *)relay_uploadTaskWithRequest:(NSURLRequest *)request fromData:(NSData *)bodyData;
- (NSURLSessionUploadTask *)relay_uploadTaskWithRequest:(NSURLRequest *)request
                                               fromData:(NSData *)bodyData
                                      completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler;
- (NSURLSessionUploadTask *)relay_uploadTaskWithRequest:(NSURLRequest *)request fromFile:(NSURL *)fileURL;
- (NSURLSessionUploadTask *)relay_uploadTaskWithRequest:(NSURLRequest *)request
                                               fromFile:(NSURL *)fileURL
                                      completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler;
- (NSURLSessionUploadTask *)relay_uploadTaskWithStreamedRequest:(NSURLRequest *)request;
- (NSURLSessionDownloadTask *)relay_downloadTaskWithRequest:(NSURLRequest *)request;
- (NSURLSessionDownloadTask *)relay_downloadTaskWithRequest:(NSURLRequest *)request
                                           completionHandler:(void (^)(NSURL *location, NSURLResponse *response, NSError *error))completionHandler;
- (NSURLSessionDownloadTask *)relay_downloadTaskWithURL:(NSURL *)url;
- (NSURLSessionDownloadTask *)relay_downloadTaskWithURL:(NSURL *)url
                                       completionHandler:(void (^)(NSURL *location, NSURLResponse *response, NSError *error))completionHandler;
- (NSURLSessionWebSocketTask *)relay_webSocketTaskWithRequest:(NSURLRequest *)request;
- (NSURLSessionWebSocketTask *)relay_webSocketTaskWithURL:(NSURL *)url;
- (NSURLSessionWebSocketTask *)relay_webSocketTaskWithURL:(NSURL *)url protocols:(NSArray<NSString *> *)protocols;
@end

@implementation NSURLSession (LibTVRelay)

- (NSURLSessionDataTask *)relay_dataTaskWithRequest:(NSURLRequest *)request {
    return [self relay_dataTaskWithRequest:TVRelayRewriteRequest(request)];
}

- (NSURLSessionDataTask *)relay_dataTaskWithRequest:(NSURLRequest *)request
                                   completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    return [self relay_dataTaskWithRequest:TVRelayRewriteRequest(request) completionHandler:completionHandler];
}

- (NSURLSessionDataTask *)relay_dataTaskWithURL:(NSURL *)url {
    return [self relay_dataTaskWithURL:TVRelayRewriteURL(url)];
}

- (NSURLSessionDataTask *)relay_dataTaskWithURL:(NSURL *)url
                               completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    return [self relay_dataTaskWithURL:TVRelayRewriteURL(url) completionHandler:completionHandler];
}

- (NSURLSessionUploadTask *)relay_uploadTaskWithRequest:(NSURLRequest *)request fromData:(NSData *)bodyData {
    return [self relay_uploadTaskWithRequest:TVRelayRewriteRequest(request) fromData:bodyData];
}

- (NSURLSessionUploadTask *)relay_uploadTaskWithRequest:(NSURLRequest *)request
                                               fromData:(NSData *)bodyData
                                      completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    return [self relay_uploadTaskWithRequest:TVRelayRewriteRequest(request) fromData:bodyData completionHandler:completionHandler];
}

- (NSURLSessionUploadTask *)relay_uploadTaskWithRequest:(NSURLRequest *)request fromFile:(NSURL *)fileURL {
    return [self relay_uploadTaskWithRequest:TVRelayRewriteRequest(request) fromFile:fileURL];
}

- (NSURLSessionUploadTask *)relay_uploadTaskWithRequest:(NSURLRequest *)request
                                               fromFile:(NSURL *)fileURL
                                      completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    return [self relay_uploadTaskWithRequest:TVRelayRewriteRequest(request) fromFile:fileURL completionHandler:completionHandler];
}

- (NSURLSessionUploadTask *)relay_uploadTaskWithStreamedRequest:(NSURLRequest *)request {
    return [self relay_uploadTaskWithStreamedRequest:TVRelayRewriteRequest(request)];
}

- (NSURLSessionDownloadTask *)relay_downloadTaskWithRequest:(NSURLRequest *)request {
    return [self relay_downloadTaskWithRequest:TVRelayRewriteRequest(request)];
}

- (NSURLSessionDownloadTask *)relay_downloadTaskWithRequest:(NSURLRequest *)request
                                           completionHandler:(void (^)(NSURL *, NSURLResponse *, NSError *))completionHandler {
    return [self relay_downloadTaskWithRequest:TVRelayRewriteRequest(request) completionHandler:completionHandler];
}

- (NSURLSessionDownloadTask *)relay_downloadTaskWithURL:(NSURL *)url {
    return [self relay_downloadTaskWithURL:TVRelayRewriteURL(url)];
}

- (NSURLSessionDownloadTask *)relay_downloadTaskWithURL:(NSURL *)url
                                       completionHandler:(void (^)(NSURL *, NSURLResponse *, NSError *))completionHandler {
    return [self relay_downloadTaskWithURL:TVRelayRewriteURL(url) completionHandler:completionHandler];
}

- (NSURLSessionWebSocketTask *)relay_webSocketTaskWithRequest:(NSURLRequest *)request {
    return [self relay_webSocketTaskWithRequest:TVRelayRewriteRequest(request)];
}

- (NSURLSessionWebSocketTask *)relay_webSocketTaskWithURL:(NSURL *)url {
    return [self relay_webSocketTaskWithURL:TVRelayRewriteURL(url)];
}

- (NSURLSessionWebSocketTask *)relay_webSocketTaskWithURL:(NSURL *)url protocols:(NSArray<NSString *> *)protocols {
    return [self relay_webSocketTaskWithURL:TVRelayRewriteURL(url) protocols:protocols];
}

@end

__attribute__((constructor))
static void TVRelayInit(void) {
    @autoreleasepool {
        TVRelayLoadConfig();
        if (gHostMap.count == 0) {
            return;
        }
        Class cls = objc_getClass("NSURLSession");
        if (!cls) {
            return;
        }
        TVRelaySwizzle(cls, @selector(dataTaskWithRequest:), @selector(relay_dataTaskWithRequest:));
        TVRelaySwizzle(cls,
                       @selector(dataTaskWithRequest:completionHandler:),
                       @selector(relay_dataTaskWithRequest:completionHandler:));
        TVRelaySwizzle(cls, @selector(dataTaskWithURL:), @selector(relay_dataTaskWithURL:));
        TVRelaySwizzle(cls,
                       @selector(dataTaskWithURL:completionHandler:),
                       @selector(relay_dataTaskWithURL:completionHandler:));
        TVRelaySwizzle(cls,
                       @selector(uploadTaskWithRequest:fromData:),
                       @selector(relay_uploadTaskWithRequest:fromData:));
        TVRelaySwizzle(cls,
                       @selector(uploadTaskWithRequest:fromData:completionHandler:),
                       @selector(relay_uploadTaskWithRequest:fromData:completionHandler:));
        TVRelaySwizzle(cls,
                       @selector(uploadTaskWithRequest:fromFile:),
                       @selector(relay_uploadTaskWithRequest:fromFile:));
        TVRelaySwizzle(cls,
                       @selector(uploadTaskWithRequest:fromFile:completionHandler:),
                       @selector(relay_uploadTaskWithRequest:fromFile:completionHandler:));
        TVRelaySwizzle(cls,
                       @selector(uploadTaskWithStreamedRequest:),
                       @selector(relay_uploadTaskWithStreamedRequest:));
        TVRelaySwizzle(cls, @selector(downloadTaskWithRequest:), @selector(relay_downloadTaskWithRequest:));
        TVRelaySwizzle(cls,
                       @selector(downloadTaskWithRequest:completionHandler:),
                       @selector(relay_downloadTaskWithRequest:completionHandler:));
        TVRelaySwizzle(cls, @selector(downloadTaskWithURL:), @selector(relay_downloadTaskWithURL:));
        TVRelaySwizzle(cls,
                       @selector(downloadTaskWithURL:completionHandler:),
                       @selector(relay_downloadTaskWithURL:completionHandler:));
        TVRelaySwizzle(cls,
                       @selector(webSocketTaskWithRequest:),
                       @selector(relay_webSocketTaskWithRequest:));
        TVRelaySwizzle(cls, @selector(webSocketTaskWithURL:), @selector(relay_webSocketTaskWithURL:));
        TVRelaySwizzle(cls,
                       @selector(webSocketTaskWithURL:protocols:),
                       @selector(relay_webSocketTaskWithURL:protocols:));
    }
}
