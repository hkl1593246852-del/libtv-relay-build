// LibTVRelayHook.m
// Runtime host/header rewrite for the LibTV iOS client (arm64, iOS 15.6+).
// Build: xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=15.6
//        -dynamiclib -fobjc-arc -framework Foundation -framework UIKit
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
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <stdarg.h>
#import <dispatch/dispatch.h>

static NSDictionary<NSString *, NSString *> *gHostMap;
static NSDictionary<NSString *, NSString *> *gHeaderMap;
static NSSet<NSString *> *gRemoveHeaders;
static NSString *gForceScheme;
static BOOL gLog;

static BOOL gConfigAlertVisible = NO;
static NSInteger gPresentRetries = 0;
static BOOL gSetupScheduled = NO;
static CFAbsoluteTime gRelayTouchStart = 0;
static BOOL gRelayGestureFired = NO;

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

static void TVRelayResetConfig(void) {
    gHostMap = @{};
    gHeaderMap = @{};
    gRemoveHeaders = [NSSet set];
    gForceScheme = nil;
    gLog = NO;
}

static void TVRelayLoadConfig(void) {
    TVRelayResetConfig();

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
    NSString *cfgPath = nil;
    for (NSString *path in paths) {
        NSData *data = [NSData dataWithContentsOfFile:path];
        if (!data) {
            continue;
        }
        id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
        if ([obj isKindOfClass:[NSDictionary class]]) {
            cfg = obj;
            cfgPath = path;
            break;
        }
    }
    if (!cfg) {
        return;
    }

    gLog = [cfg[@"log"] boolValue];
    TVRelayLog(@"config: %@", cfgPath);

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
    if ([target.lowercaseString containsString:@"relay.example.com"] || [target containsString:@"["]) {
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
        NSString *host = target;
        NSNumber *port = nil;
        NSRange colon = [target rangeOfString:@":" options:NSBackwardsSearch];
        if (colon.location != NSNotFound && [target rangeOfString:@"/"].location == NSNotFound) {
            host = [target substringToIndex:colon.location];
            NSString *portText = [target substringFromIndex:colon.location + 1];
            NSInteger value = portText.integerValue;
            if (value > 0 && value <= 65535) {
                port = @(value);
            }
        }
        parts.host = host;
        if (port) {
            parts.port = port;
        }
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

static NSString *TVRelayNormalizeHost(NSString *raw) {
    if (![raw isKindOfClass:[NSString class]]) {
        return nil;
    }
    NSString *text = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (!text.length) {
        return nil;
    }
    if ([text containsString:@"://"]) {
        NSURLComponents *components = [NSURLComponents componentsWithString:text];
        if (!components.host.length) {
            return nil;
        }
        if (components.port) {
            return [NSString stringWithFormat:@"%@:%@", components.host, components.port];
        }
        return components.host;
    }
    if ([text containsString:@"/"] || [text containsString:@" "]) {
        return nil;
    }
    NSArray<NSString *> *parts = [text componentsSeparatedByString:@":"];
    if (parts.count > 2) {
        return nil;
    }
    if (parts.count == 2) {
        NSString *portText = parts[1];
        if (!portText.length || portText.integerValue <= 0 || portText.integerValue > 65535) {
            return nil;
        }
    }
    return text;
}

static BOOL TVRelayConfigNeedsSetup(void) {
    if (gHostMap.count == 0) {
        return YES;
    }
    for (NSString *value in gHostMap.allValues) {
        if ([value.lowercaseString containsString:@"relay.example.com"] || [value containsString:@"["]) {
            return YES;
        }
    }
    return NO;
}

static UIViewController *TVRelayTopViewController(void) {
    UIApplication *app = [UIApplication sharedApplication];
    UIWindow *keyWindow = nil;
    for (UIWindow *window in app.windows) {
        if (window.isKeyWindow) {
            keyWindow = window;
            break;
        }
    }
    if (!keyWindow) {
        keyWindow = app.windows.firstObject;
    }
    UIViewController *controller = keyWindow.rootViewController;
    while (controller.presentedViewController) {
        controller = controller.presentedViewController;
    }
    return controller;
}

static void TVRelayShowMessage(NSString *title, NSString *text) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        UIViewController *top = TVRelayTopViewController();
        if (!top) {
            return;
        }
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:title
                                                                       message:text
                                                                preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
        [top presentViewController:alert animated:YES completion:nil];
    });
}

static void TVRelaySaveAndApply(NSString *hostInput, NSString *keyInput) {
    NSString *host = TVRelayNormalizeHost(hostInput);
    if (!host) {
        TVRelayShowMessage(@"地址格式", @"填 host 或 host:port，例如 relay.example.com");
        return;
    }
    NSString *key = [keyInput isKindOfClass:[NSString class]]
        ? [keyInput stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
        : @"";

    NSMutableDictionary *headers = [NSMutableDictionary dictionary];
    if (key.length) {
        headers[@"authorization"] = [@"Bearer " stringByAppendingString:key];
    }
    NSDictionary *json = @{
        @"log": @YES,
        @"force_scheme": @"https",
        @"hosts": @{
            @"api.liblib.tv": host,
            @"appapi.libtv.com": host,
            @"im.liblib.tv": host,
        },
        @"headers": headers,
        @"remove_headers": @[],
    };

    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (!docs.length) {
        TVRelayShowMessage(@"保存出错", @"Documents 目录缺失");
        return;
    }
    NSString *path = [docs stringByAppendingPathComponent:@"libtvrelay.json"];
    NSError *error = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:json options:NSJSONWritingPrettyPrinted error:&error];
    if (!data || ![data writeToFile:path options:NSDataWritingAtomic error:&error]) {
        TVRelayShowMessage(@"保存出错", error.localizedDescription ?: @"写入 Documents 出错");
        return;
    }
    TVRelayLoadConfig();
    TVRelayShowMessage(@"已保存", @"中转设置已生效。");
}

static void TVRelayPresentConfigAlert(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gConfigAlertVisible) {
            return;
        }
        UIViewController *top = TVRelayTopViewController();
        if (!top) {
            if (gPresentRetries < 6) {
                gPresentRetries += 1;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    TVRelayPresentConfigAlert();
                });
            }
            return;
        }
        gPresentRetries = 0;

        NSString *host = gHostMap[@"api.liblib.tv"] ?: gHostMap.allValues.firstObject ?: @"";
        NSString *auth = gHeaderMap[@"authorization"] ?: @"";
        if ([auth.lowercaseString hasPrefix:@"bearer "]) {
            auth = [auth substringFromIndex:7];
        }

        UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"LibTV 中转设置"
                                                                       message:@"填中转地址（host 或 host:port）；Key 留空时沿用 App 自带凭据。保存后立即生效。"
                                                                preferredStyle:UIAlertControllerStyleAlert];
        [alert addTextFieldWithConfigurationHandler:^(UITextField *field) {
            field.placeholder = @"relay.example.com 或 relay.example.com:8443";
            field.text = host;
            field.keyboardType = UIKeyboardTypeURL;
            field.autocapitalizationType = UITextAutocapitalizationTypeNone;
            field.autocorrectionType = UITextAutocorrectionTypeNo;
            field.clearButtonMode = UITextFieldViewModeWhileEditing;
        }];
        [alert addTextFieldWithConfigurationHandler:^(UITextField *field) {
            field.placeholder = @"API Key（选填）";
            field.text = auth;
            field.secureTextEntry = YES;
            field.autocapitalizationType = UITextAutocapitalizationTypeNone;
            field.autocorrectionType = UITextAutocorrectionTypeNo;
        }];

        gConfigAlertVisible = YES;
        [alert addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:^(UIAlertAction *action) {
            gConfigAlertVisible = NO;
        }]];
        [alert addAction:[UIAlertAction actionWithTitle:@"保存" style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
            NSString *hostText = alert.textFields[0].text;
            NSString *keyText = alert.textFields[1].text;
            gConfigAlertVisible = NO;
            TVRelaySaveAndApply(hostText, keyText);
        }]];
        [top presentViewController:alert animated:YES completion:nil];
    });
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

@interface UIApplication (LibTVRelay)
- (void)relay_sendEvent:(UIEvent *)event;
@end

@implementation UIApplication (LibTVRelay)

- (void)relay_sendEvent:(UIEvent *)event {
    NSSet<UITouch *> *touches = event.allTouches;
    NSInteger active = 0;
    for (UITouch *touch in touches) {
        if (touch.phase == UITouchPhaseBegan || touch.phase == UITouchPhaseMoved || touch.phase == UITouchPhaseStationary) {
            active += 1;
        }
    }
    if (active >= 3) {
        if (gRelayTouchStart == 0 && !gRelayGestureFired) {
            gRelayTouchStart = CFAbsoluteTimeGetCurrent();
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                if (gRelayTouchStart != 0 && !gRelayGestureFired &&
                    CFAbsoluteTimeGetCurrent() - gRelayTouchStart >= 0.9) {
                    gRelayGestureFired = YES;
                    gRelayTouchStart = 0;
                    TVRelayPresentConfigAlert();
                }
            });
        }
    } else {
        gRelayTouchStart = 0;
        gRelayGestureFired = NO;
    }
    [self relay_sendEvent:event];
}

@end

__attribute__((constructor))
static void TVRelayInit(void) {
    @autoreleasepool {
        TVRelayLoadConfig();

        Class sessionClass = objc_getClass("NSURLSession");
        if (sessionClass) {
            TVRelaySwizzle(sessionClass, @selector(dataTaskWithRequest:), @selector(relay_dataTaskWithRequest:));
            TVRelaySwizzle(sessionClass,
                           @selector(dataTaskWithRequest:completionHandler:),
                           @selector(relay_dataTaskWithRequest:completionHandler:));
            TVRelaySwizzle(sessionClass, @selector(dataTaskWithURL:), @selector(relay_dataTaskWithURL:));
            TVRelaySwizzle(sessionClass,
                           @selector(dataTaskWithURL:completionHandler:),
                           @selector(relay_dataTaskWithURL:completionHandler:));
            TVRelaySwizzle(sessionClass,
                           @selector(uploadTaskWithRequest:fromData:),
                           @selector(relay_uploadTaskWithRequest:fromData:));
            TVRelaySwizzle(sessionClass,
                           @selector(uploadTaskWithRequest:fromData:completionHandler:),
                           @selector(relay_uploadTaskWithRequest:fromData:completionHandler:));
            TVRelaySwizzle(sessionClass,
                           @selector(uploadTaskWithRequest:fromFile:),
                           @selector(relay_uploadTaskWithRequest:fromFile:));
            TVRelaySwizzle(sessionClass,
                           @selector(uploadTaskWithRequest:fromFile:completionHandler:),
                           @selector(relay_uploadTaskWithRequest:fromFile:completionHandler:));
            TVRelaySwizzle(sessionClass,
                           @selector(uploadTaskWithStreamedRequest:),
                           @selector(relay_uploadTaskWithStreamedRequest:));
            TVRelaySwizzle(sessionClass, @selector(downloadTaskWithRequest:), @selector(relay_downloadTaskWithRequest:));
            TVRelaySwizzle(sessionClass,
                           @selector(downloadTaskWithRequest:completionHandler:),
                           @selector(relay_downloadTaskWithRequest:completionHandler:));
            TVRelaySwizzle(sessionClass, @selector(downloadTaskWithURL:), @selector(relay_downloadTaskWithURL:));
            TVRelaySwizzle(sessionClass,
                           @selector(downloadTaskWithURL:completionHandler:),
                           @selector(relay_downloadTaskWithURL:completionHandler:));
            TVRelaySwizzle(sessionClass,
                           @selector(webSocketTaskWithRequest:),
                           @selector(relay_webSocketTaskWithRequest:));
            TVRelaySwizzle(sessionClass, @selector(webSocketTaskWithURL:), @selector(relay_webSocketTaskWithURL:));
            TVRelaySwizzle(sessionClass,
                           @selector(webSocketTaskWithURL:protocols:),
                           @selector(relay_webSocketTaskWithURL:protocols:));
        }

        Class appClass = objc_getClass("UIApplication");
        if (appClass) {
            TVRelaySwizzle(appClass, @selector(sendEvent:), @selector(relay_sendEvent:));
            [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                              object:nil
                                                               queue:[NSOperationQueue mainQueue]
                                                          usingBlock:^(NSNotification *note) {
                if (gSetupScheduled) {
                    return;
                }
                gSetupScheduled = YES;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    if (TVRelayConfigNeedsSetup()) {
                        TVRelayPresentConfigAlert();
                    }
                });
            }];
        }
    }
}
