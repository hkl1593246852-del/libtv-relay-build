// LibTVRelayHook.m
// Host/header rewrite + anti-detection for the LibTV iOS client (arm64, iOS 15.6+).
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
//   "anti_detect": true,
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
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <mach-o/dyld.h>
#import <mach-o/dyld_images.h>
#import <mach-o/loader.h>
#import <sys/sysctl.h>
#import <sys/proc.h>
#import <sys/stat.h>
#import <fcntl.h>
#import <unistd.h>
#import <stdio.h>
#import <dirent.h>
#import <errno.h>
#import <dlfcn.h>
#import <stdarg.h>
#import <string.h>
#import <stdlib.h>
#import <ctype.h>
#import <dispatch/dispatch.h>
#import <signal.h>
#import <execinfo.h>
#import <sys/time.h>
#import <time.h>

#ifndef P_TRACED
#define P_TRACED 0x00080000
#endif

static NSDictionary<NSString *, NSString *> *gHostMap;
static NSDictionary<NSString *, NSString *> *gHeaderMap;
static NSSet<NSString *> *gRemoveHeaders;
static NSString *gForceScheme;
static BOOL gLog;
static BOOL gAntiDetect = YES;
static BOOL gStripDeviceRisk = YES;
static BOOL gDisableDeviceRiskSDK = NO;
static NSString *gDeviceRiskTokenOverride = nil;

static BOOL gConfigAlertVisible = NO;
static NSInteger gPresentRetries = 0;
static BOOL gSetupScheduled = NO;
static CFAbsoluteTime gRelayTouchStart = 0;
static BOOL gRelayGestureFired = NO;
#define TVRELAY_MAX_IMAGES 2048
static BOOL gHiddenImage[TVRELAY_MAX_IMAGES];
static int gScannedImageCount = -1;
static int gVisibleImageCount = 0;
static const char *gSelfImagePath = NULL;
static intptr_t gMainSlide = 0;

static BOOL gAutoPrompt = NO;
static int gTraceFD = -1;
static char gTracePath[1024];
static char gCrashPath[1024];
static char gCrashSeenPath[1024];
static volatile sig_atomic_t gCrashHandling = 0;
static char gCrashAltStack[65536];
static BOOL gOverlayBusy = NO;
static UIWindow *gOverlayWindow = nil;
static UIViewController *gOverlayRoot = nil;
static UIWindow *gPreviousKeyWindow = nil;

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

static void TVRelayTrace(const char *fmt, ...) {
    if (gTraceFD < 0) {
        return;
    }
    char buffer[2048];
    struct timeval tv;
    gettimeofday(&tv, NULL);
    int prefix = snprintf(buffer, sizeof(buffer), "[%ld.%03ld] ",
                          (long)tv.tv_sec, (long)(tv.tv_usec / 1000));
    if (prefix < 0) {
        return;
    }
    if ((size_t)prefix >= sizeof(buffer)) {
        prefix = (int)sizeof(buffer) - 1;
    }
    va_list args;
    va_start(args, fmt);
    int body = vsnprintf(buffer + prefix, sizeof(buffer) - (size_t)prefix, fmt, args);
    va_end(args);
    if (body < 0) {
        body = 0;
    }
    size_t length = (size_t)prefix + (size_t)body;
    if (length >= sizeof(buffer) - 1) {
        length = sizeof(buffer) - 1;
    }
    if (length == 0 || buffer[length - 1] != '\n') {
        if (length < sizeof(buffer) - 1) {
            buffer[length++] = '\n';
        }
    }
    write(gTraceFD, buffer, length);
}

static void TVRelayWriteAll(int fd, const char *text, size_t length) {
    while (length > 0) {
        ssize_t written = write(fd, text, length);
        if (written <= 0) {
            break;
        }
        text += written;
        length -= (size_t)written;
    }
}

static void TVRelayInitDiagnostics(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (!docs.length) {
        return;
    }
    NSString *trace = [docs stringByAppendingPathComponent:@"ltvdiag.log"];
    NSString *crash = [docs stringByAppendingPathComponent:@"ltvcrash.log"];
    NSString *seen = [docs stringByAppendingPathComponent:@"ltvcrash.seen"];
    snprintf(gTracePath, sizeof(gTracePath), "%s", trace.UTF8String ?: "");
    snprintf(gCrashPath, sizeof(gCrashPath), "%s", crash.UTF8String ?: "");
    snprintf(gCrashSeenPath, sizeof(gCrashSeenPath), "%s", seen.UTF8String ?: "");

    struct stat st;
    if (gTracePath[0] && stat(gTracePath, &st) == 0 && st.st_size > 512 * 1024) {
        int trunc = open(gTracePath, O_WRONLY | O_TRUNC, 0644);
        if (trunc >= 0) {
            close(trunc);
        }
    }
    if (gTracePath[0]) {
        gTraceFD = open(gTracePath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    TVRelayTrace("diagnostics start");
}

static void TVRelayCrashSignalHandler(int signalNumber, siginfo_t *info, void *context) {
    (void)context;
    int savedErrno = errno;
    if (gCrashHandling) {
        signal(signalNumber, SIG_DFL);
        raise(signalNumber);
        return;
    }
    gCrashHandling = 1;

    int fd = gCrashPath[0] ? open(gCrashPath, O_WRONLY | O_CREAT | O_APPEND, 0644) : -1;
    if (fd >= 0) {
        char line[1024];
        int length = snprintf(line, sizeof(line),
                              "\n==== LibTV crash %ld ====\nsignal=%d\nfault=%p\n",
                              (long)time(NULL), signalNumber,
                              info ? info->si_addr : NULL);
        if (length > 0) {
            TVRelayWriteAll(fd, line, (size_t)length);
        }

        void *frames[64];
        int count = backtrace(frames, 64);
        for (int i = 0; i < count; i++) {
            Dl_info symbol;
            if (dladdr(frames[i], &symbol) && symbol.dli_fname) {
                const char *base = strrchr(symbol.dli_fname, '/');
                base = base ? base + 1 : symbol.dli_fname;
                uintptr_t offset = (uintptr_t)frames[i] - (uintptr_t)symbol.dli_fbase;
                length = snprintf(line, sizeof(line), "#%02d %p %s%s+0x%lx\n",
                                  i, frames[i], base,
                                  symbol.dli_sname ? " " : "",
                                  (unsigned long)offset);
            } else {
                length = snprintf(line, sizeof(line), "#%02d %p\n", i, frames[i]);
            }
            if (length > 0) {
                TVRelayWriteAll(fd, line, (size_t)length);
            }
        }

        int trace = gTracePath[0] ? open(gTracePath, O_RDONLY) : -1;
        if (trace >= 0) {
            off_t size = lseek(trace, 0, SEEK_END);
            off_t start = size > 8192 ? size - 8192 : 0;
            lseek(trace, start, SEEK_SET);
            char chunk[1024];
            ssize_t got;
            while ((got = read(trace, chunk, sizeof(chunk))) > 0) {
                TVRelayWriteAll(fd, chunk, (size_t)got);
            }
            close(trace);
        }
        close(fd);
    }

    signal(signalNumber, SIG_DFL);
    raise(signalNumber);
    errno = savedErrno;
}

static void TVRelayExceptionHandler(NSException *exception) {
    if (!gCrashPath[0]) {
        return;
    }
    NSArray<NSString *> *stack = exception.callStackSymbols;
    NSString *text = [NSString stringWithFormat:
        @"\n==== ObjC exception %ld ====\nname=%@\nreason=%@\n%@\n",
        (long)time(NULL), exception.name ?: @"?",
        exception.reason ?: @"?",
        stack ? [stack componentsJoinedByString:@"\n"] : @"(no stack)"];
    NSData *data = [text dataUsingEncoding:NSUTF8StringEncoding];
    int fd = open(gCrashPath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0 && data) {
        TVRelayWriteAll(fd, data.bytes, data.length);
    }
    if (fd >= 0) {
        close(fd);
    }
}

static void TVRelayInstallCrashHandlers(void) {
    NSSetUncaughtExceptionHandler(&TVRelayExceptionHandler);

    stack_t alternate;
    memset(&alternate, 0, sizeof(alternate));
    alternate.ss_sp = gCrashAltStack;
    alternate.ss_size = sizeof(gCrashAltStack);
    alternate.ss_flags = 0;
    sigaltstack(&alternate, NULL);

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = TVRelayCrashSignalHandler;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&action.sa_mask);
    const int signals[] = {SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE};
    for (size_t i = 0; i < sizeof(signals) / sizeof(signals[0]); i++) {
        sigaction(signals[i], &action, NULL);
    }
    TVRelayTrace("crash handlers installed");
}

static void TVRelayResetConfig(void) {
    gHostMap = @{};
    gHeaderMap = @{};
    gRemoveHeaders = [NSSet set];
    gForceScheme = nil;
    gLog = NO;
    gAntiDetect = YES;
    gStripDeviceRisk = YES;
    gDisableDeviceRiskSDK = NO;
    gDeviceRiskTokenOverride = nil;
    gAutoPrompt = NO;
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
        TVRelayTrace("no config file");
        return;
    }

    gLog = [cfg[@"log"] boolValue];
    TVRelayLog(@"config: %@", cfgPath);
    if ([cfg[@"anti_detect"] respondsToSelector:@selector(boolValue)]) {
        gAntiDetect = [cfg[@"anti_detect"] boolValue];
    }
    if ([cfg[@"strip_device_risk"] respondsToSelector:@selector(boolValue)]) {
        gStripDeviceRisk = [cfg[@"strip_device_risk"] boolValue];
    }
    if ([cfg[@"force_disable_device_risk_sdk"] respondsToSelector:@selector(boolValue)]) {
        gDisableDeviceRiskSDK = [cfg[@"force_disable_device_risk_sdk"] boolValue];
    }
    if ([cfg[@"auto_prompt"] respondsToSelector:@selector(boolValue)]) {
        gAutoPrompt = [cfg[@"auto_prompt"] boolValue];
    }
    if ([cfg[@"device_risk_token_override"] isKindOfClass:[NSString class]]) {
        NSString *override = cfg[@"device_risk_token_override"];
        if (override.length) {
            gDeviceRiskTokenOverride = override;
        }
    }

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

    TVRelayLog(@"loaded hosts=%@ headers=%@ remove=%@ anti_detect=%d",
               gHostMap, gHeaderMap.allKeys, gRemoveHeaders, gAntiDetect ? 1 : 0);
    TVRelayTrace("config loaded path=%s hosts=%lu headerKeys=%lu anti_detect=%d auto_prompt=%d",
                 cfgPath.UTF8String ?: "?", (unsigned long)gHostMap.count,
                 (unsigned long)gHeaderMap.count, gAntiDetect ? 1 : 0, gAutoPrompt ? 1 : 0);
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
        TVRelayTrace("rewrite %s%s -> %s%s",
                     url.host.UTF8String ?: "?", url.path.UTF8String ?: "",
                     rewritten.host.UTF8String ?: "?", rewritten.path.UTF8String ?: "");
        return rewritten;
    }
    return url;
}

static BOOL TVRelayIsRiskTokenName(NSString *name) {
    if (![name isKindOfClass:[NSString class]] || !name.length) {
        return NO;
    }
    NSString *normalized = name.lowercaseString;
    normalized = [normalized stringByReplacingOccurrencesOfString:@"-" withString:@""];
    normalized = [normalized stringByReplacingOccurrencesOfString:@"_" withString:@""];
    return [normalized containsString:@"devicetoken"] ||
           [normalized containsString:@"risktoken"] ||
           [normalized containsString:@"devicerisk"];
}

static id TVRelayRewriteJSONValue(id value, BOOL *changed) {
    if ([value isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:[value count]];
        for (id key in value) {
            if ([key isKindOfClass:[NSString class]] && TVRelayIsRiskTokenName(key)) {
                if (gDeviceRiskTokenOverride.length) {
                    out[key] = gDeviceRiskTokenOverride;
                    *changed = YES;
                    continue;
                }
                if (gStripDeviceRisk) {
                    out[key] = @"";
                    *changed = YES;
                    continue;
                }
            }
            BOOL childChanged = NO;
            id child = TVRelayRewriteJSONValue(value[key], &childChanged);
            if (childChanged) {
                *changed = YES;
            }
            out[key] = child;
        }
        return out;
    }
    if ([value isKindOfClass:[NSArray class]]) {
        NSMutableArray *out = [NSMutableArray arrayWithCapacity:[value count]];
        for (id item in value) {
            BOOL childChanged = NO;
            id child = TVRelayRewriteJSONValue(item, &childChanged);
            if (childChanged) {
                *changed = YES;
            }
            [out addObject:child];
        }
        return out;
    }
    return value;
}

static NSData *TVRelayRewriteBodyData(NSData *data) {
    if (!gStripDeviceRisk && !gDeviceRiskTokenOverride.length) {
        return nil;
    }
    if (!data || data.length < 2) {
        return nil;
    }
    const unsigned char *bytes = data.bytes;
    if (bytes[0] != '{' && bytes[0] != '[') {
        return nil;
    }
    id object = [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingAllowFragments error:NULL];
    if (![object isKindOfClass:[NSDictionary class]] && ![object isKindOfClass:[NSArray class]]) {
        return nil;
    }
    BOOL changed = NO;
    id stripped = TVRelayRewriteJSONValue(object, &changed);
    if (!changed) {
        return nil;
    }
    return [NSJSONSerialization dataWithJSONObject:stripped options:0 error:NULL];
}

static NSURLRequest *TVRelayRewriteRequest(NSURLRequest *request) {
    if (!request.URL || !request.URL.host.length) {
        return request;
    }
    NSString *host = request.URL.host.lowercaseString;
    BOOL mapped = gHostMap[host] != nil;
    BOOL appHost = [host isEqualToString:@"api.liblib.tv"] ||
                   [host isEqualToString:@"appapi.libtv.com"] ||
                   [host isEqualToString:@"im.liblib.tv"] ||
                   [host hasSuffix:@".liblib.tv"];
    if (!mapped && !appHost) {
        return request;
    }

    {
        char line[512];
        snprintf(line, sizeof(line), "req %.12s %s%s%s mapped=%d strip=%d",
                 request.HTTPMethod.UTF8String ?: "?",
                 host.UTF8String ?: "?",
                 request.URL.path.UTF8String ?: "",
                 request.URL.query.length ? "?..." : "",
                 mapped ? 1 : 0, gStripDeviceRisk ? 1 : 0);
        TVRelayTrace("%s", line);
    }

    NSMutableURLRequest *copy = [request mutableCopy];
    if (mapped) {
        NSURL *rewritten = TVRelayRewriteURL(request.URL);
        if (rewritten) {
            copy.URL = rewritten;
            [copy setValue:nil forHTTPHeaderField:@"Host"];
        }
    }

    for (NSString *name in gHeaderMap) {
        [copy setValue:gHeaderMap[name] forHTTPHeaderField:name];
    }
    for (NSString *name in gRemoveHeaders) {
        [copy setValue:nil forHTTPHeaderField:name];
    }

    if (gStripDeviceRisk || gDeviceRiskTokenOverride.length) {
        for (NSString *name in copy.allHTTPHeaderFields.allKeys) {
            if (TVRelayIsRiskTokenName(name)) {
                if (gDeviceRiskTokenOverride.length) {
                    [copy setValue:gDeviceRiskTokenOverride forHTTPHeaderField:name];
                } else if (gStripDeviceRisk) {
                    [copy setValue:nil forHTTPHeaderField:name];
                }
            }
        }
        if (copy.URL.query.length) {
            NSURLComponents *components = [NSURLComponents componentsWithURL:copy.URL resolvingAgainstBaseURL:NO];
            if (components) {
                NSMutableArray<NSURLQueryItem *> *items = [NSMutableArray array];
                BOOL changed = NO;
                for (NSURLQueryItem *item in components.queryItems) {
                    if (item.name.length && TVRelayIsRiskTokenName(item.name)) {
                        if (gDeviceRiskTokenOverride.length) {
                            [items addObject:[NSURLQueryItem queryItemWithName:item.name value:gDeviceRiskTokenOverride]];
                        } else {
                            [items addObject:[NSURLQueryItem queryItemWithName:item.name value:@""]];
                        }
                        changed = YES;
                    } else {
                        [items addObject:item];
                    }
                }
                if (changed) {
                    components.queryItems = items;
                    copy.URL = components.URL;
                }
            }
        }
        if (copy.HTTPBody.length) {
            NSData *newBody = TVRelayRewriteBodyData(copy.HTTPBody);
            if (newBody) {
                copy.HTTPBody = newBody;
                [copy setValue:nil forHTTPHeaderField:@"Content-Length"];
                [copy setValue:nil forHTTPHeaderField:@"Content-MD5"];
            }
        }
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

static void TVRelayReplaceIMP(Class cls, SEL selector, IMP replacement, IMP *original) {
    Method method = class_getInstanceMethod(cls, selector);
    if (!method) {
        TVRelayLog(@"missing method %@ %@", cls, NSStringFromSelector(selector));
        return;
    }
    IMP old = method_getImplementation(method);
    if (original) {
        *original = old;
    }
    method_setImplementation(method, replacement);
}

static void TVRelayReplaceClassIMP(Class cls, SEL selector, IMP replacement, IMP *original) {
    Method method = class_getClassMethod(cls, selector);
    if (!method) {
        TVRelayLog(@"missing class method %@ %@", cls, NSStringFromSelector(selector));
        return;
    }
    IMP old = method_getImplementation(method);
    if (original) {
        *original = old;
    }
    method_setImplementation(method, replacement);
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

static UIWindowScene *TVRelayForegroundWindowScene(void) {
    UIApplication *app = [UIApplication sharedApplication];
    UIWindowScene *fallback = nil;
    for (UIScene *scene in app.connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) {
            continue;
        }
        if (scene.activationState == UISceneActivationStateForegroundActive) {
            return (UIWindowScene *)scene;
        }
        if (!fallback) {
            fallback = (UIWindowScene *)scene;
        }
    }
    return fallback;
}

static UIWindow *TVRelayCurrentKeyWindow(void) {
    UIApplication *app = [UIApplication sharedApplication];
    for (UIWindow *window in app.windows) {
        if (window.isKeyWindow) {
            return window;
        }
    }
    return nil;
}

static void TVRelayOverlayFinish(void) {
    UIWindow *window = gOverlayWindow;
    UIViewController *root = gOverlayRoot;
    UIWindow *previous = gPreviousKeyWindow;
    gOverlayWindow = nil;
    gOverlayRoot = nil;
    gPreviousKeyWindow = nil;
    gOverlayBusy = NO;
    if (root.presentedViewController) {
        [root dismissViewControllerAnimated:NO completion:nil];
    }
    window.hidden = YES;
    if (previous) {
        [previous makeKeyWindow];
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        window.hidden = YES;
    });
}

static BOOL TVRelayPresentOverlayAlert(UIAlertController *alert) {
    if (gOverlayBusy) {
        TVRelayTrace("overlay busy, alert skipped");
        return NO;
    }
    UIWindowScene *scene = TVRelayForegroundWindowScene();
    if (!scene) {
        TVRelayTrace("no window scene");
        return NO;
    }
    gOverlayBusy = YES;
    if (!gOverlayWindow) {
        gPreviousKeyWindow = TVRelayCurrentKeyWindow();
        UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
        window.windowLevel = UIWindowLevelAlert + 100;
        window.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.35];
        UIViewController *root = [[UIViewController alloc] init];
        root.view.backgroundColor = [UIColor clearColor];
        window.rootViewController = root;
        gOverlayWindow = window;
        gOverlayRoot = root;
        [window makeKeyAndVisible];
    }
    if (!gOverlayRoot.presentedViewController) {
        [gOverlayRoot presentViewController:alert animated:YES completion:nil];
    }
    return YES;
}

static void TVRelayShowMessage(NSString *title, NSString *text) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:title
                                                                       message:text
                                                                preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
            TVRelayOverlayFinish();
        }]];
        if (!TVRelayPresentOverlayAlert(alert)) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                if (!TVRelayPresentOverlayAlert(alert)) {
                    TVRelayLog(@"skip message presentation: %@", title);
                }
            });
        }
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
        @"anti_detect": @YES,
        @"strip_device_risk": @YES,
        @"force_disable_device_risk_sdk": @NO,
        @"auto_prompt": @NO,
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
    TVRelayTrace("config saved host=%s", host.UTF8String ?: "?");
    TVRelayLoadConfig();
    TVRelayShowMessage(@"已保存", @"中转设置已生效。");
}

static void TVRelayPresentCrashReport(void) {
    if (!gCrashPath[0] || gOverlayBusy) {
        return;
    }
    struct stat st;
    if (stat(gCrashPath, &st) != 0 || st.st_size <= 0) {
        return;
    }
    time_t seen = 0;
    if (gCrashSeenPath[0]) {
        int fd = open(gCrashSeenPath, O_RDONLY);
        if (fd >= 0) {
            char buffer[32];
            ssize_t got = read(fd, buffer, sizeof(buffer) - 1);
            close(fd);
            if (got > 0) {
                buffer[got] = '\0';
                seen = (time_t)strtoll(buffer, NULL, 10);
            }
        }
    }
    if (st.st_mtime <= seen) {
        return;
    }

    NSError *error = nil;
    NSString *full = [NSString stringWithContentsOfFile:[NSString stringWithUTF8String:gCrashPath]
                                               encoding:NSUTF8StringEncoding
                                                  error:&error];
    if (!full.length) {
        return;
    }
    NSRange start = [full rangeOfString:@"==== LibTV crash" options:NSBackwardsSearch];
    NSString *tail = start.location == NSNotFound ? full : [full substringFromIndex:start.location];
    NSString *preview = tail.length > 2600 ? [tail substringToIndex:2600] : tail;

    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"LibTV 闪退诊断"
                                                                   message:preview
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"复制日志" style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
        [UIPasteboard generalPasteboard].string = full;
        int mark = open(gCrashSeenPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (mark >= 0) {
            char buffer[32];
            int length = snprintf(buffer, sizeof(buffer), "%ld", (long)st.st_mtime);
            if (length > 0) {
                TVRelayWriteAll(mark, buffer, (size_t)length);
            }
            close(mark);
        }
        TVRelayTrace("crash log copied");
        TVRelayOverlayFinish();
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:@"关闭" style:UIAlertActionStyleCancel handler:^(UIAlertAction *action) {
        int mark = open(gCrashSeenPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (mark >= 0) {
            char buffer[32];
            int length = snprintf(buffer, sizeof(buffer), "%ld", (long)st.st_mtime);
            if (length > 0) {
                TVRelayWriteAll(mark, buffer, (size_t)length);
            }
            close(mark);
        }
        TVRelayOverlayFinish();
    }]];
    if (!TVRelayPresentOverlayAlert(alert)) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            TVRelayPresentCrashReport();
        });
    }
}

static void TVRelayPresentConfigAlert(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gConfigAlertVisible) {
            return;
        }
        if (gOverlayBusy) {
            return;
        }
        gConfigAlertVisible = YES;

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

        __weak UIAlertController *weakAlert = alert;
        [alert addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:^(UIAlertAction *action) {
            gConfigAlertVisible = NO;
            TVRelayOverlayFinish();
        }]];
        [alert addAction:[UIAlertAction actionWithTitle:@"保存" style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
            UIAlertController *strongAlert = weakAlert;
            NSString *hostText = strongAlert.textFields.firstObject.text;
            NSString *keyText = strongAlert.textFields.lastObject.text;
            gConfigAlertVisible = NO;
            TVRelayOverlayFinish();
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                TVRelaySaveAndApply(hostText, keyText);
            });
        }]];
        if (!TVRelayPresentOverlayAlert(alert)) {
            gConfigAlertVisible = NO;
        }
    });
}

/* ------------------------------------------------------------------ */
/* Anti-detection                                                      */
/* ------------------------------------------------------------------ */

static BOOL TVRelayCStringHidden(const char *path) {
    if (!path) {
        return NO;
    }
    static const char *kHidden[] = {
        "frida", "cydia", "sileo", "zebra", "substrate", "substitute",
        "ellekit", "libhooker", "tweakinject", "var/jb", "/usr/sbin/sshd",
        "/bin/bash", "/etc/apt", "/var/lib/apt", "/var/lib/dpkg", "/etc/dpkg",
        "jailbreak", "liblibtvrelay", "libtvrelay.json", "libtvrelay",
        "mobileguardiand", "amfid", "jailbreakd", "unc0ver", "checkra1n",
        "palera1n", "dopamine", "trollstore", "trollstorehelper",
        "preferenceloader", "rocketbootstrap", "appsync", "libprefs", "libmis",
        "tweakloader", "substitute-inserter", "taurine", "odyssey", "xina",
    };
    char buffer[1024];
    size_t len = strlen(path);
    if (len >= sizeof(buffer)) {
        len = sizeof(buffer) - 1;
    }
    for (size_t i = 0; i < len; i++) {
        buffer[i] = (char)tolower((unsigned char)path[i]);
    }
    buffer[len] = '\0';
    for (size_t i = 0; i < sizeof(kHidden) / sizeof(kHidden[0]); i++) {
        if (strstr(buffer, kHidden[i]) != NULL) {
            return YES;
        }
    }
    return NO;
}

static BOOL TVRelayNSStringHidden(NSString *path) {
    if (![path isKindOfClass:[NSString class]] || !path.length) {
        return NO;
    }
    return TVRelayCStringHidden(path.UTF8String);
}

static void TVRelayWritePointer(uintptr_t address, void *value) {
    vm_size_t pageSize = vm_page_size ? vm_page_size : 4096;
    vm_address_t page = (vm_address_t)address & ~(vm_address_t)(pageSize - 1);

    vm_region_basic_info_data_64_t info;
    vm_size_t regionSize = 0;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t objectName = MACH_PORT_NULL;
    vm_address_t region = page;
    vm_prot_t original = VM_PROT_READ | VM_PROT_WRITE;

    if (vm_region_64(mach_task_self(), &region, &regionSize, VM_REGION_BASIC_INFO_64,
                     (vm_region_info_t)&info, &count, &objectName) == KERN_SUCCESS) {
        original = info.protection;
    }

    kern_return_t kr = vm_protect(mach_task_self(), page, pageSize, false,
                                  original | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        kr = vm_protect(mach_task_self(), page, pageSize, false,
                        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    }
    if (kr != KERN_SUCCESS) {
        TVRelayLog(@"vm_protect failed at %p (kr=%d)", (void *)address, kr);
        return;
    }

    *(void * volatile *)address = value;
    vm_protect(mach_task_self(), page, pageSize, false, original);
}

static void TVRelayPatchSlotArray(const uintptr_t *slots, size_t count, intptr_t slide,
                                  void *expected, void *replacement) {
    for (size_t i = 0; i < count; i++) {
        uintptr_t address = slots[i] + (uintptr_t)slide;
        void *current = *(void * volatile *)address;
        if (current == expected) {
            TVRelayWritePointer(address, replacement);
            TVRelayLog(@"patched slot %p -> %p", (void *)address, replacement);
        } else if (current != replacement) {
            TVRelayLog(@"slot %p has unexpected value %p, skipped", (void *)address, current);
        }
    }
}

static BOOL TVRelayImageNameSuspicious(const char *name) {
    if (!name) {
        return NO;
    }
    static const char *kTerms[] = {
        "liblibtvrelay", "substrate", "substitute", "ellekit", "libhooker",
        "tweakinject", "tweakloader", "frida", "cycript", "sslkillswitch",
        "libjailbreak", "jailbreakd", "mobileguardiand", "libkrw", "libjbclient",
        "rocketbootstrap", "appsync", "libprefs", "preferenceloader", "libmis",
        "trollstore", "dopamine", "palera1n", "checkra1n", "unc0ver",
        "cydia", "sileo", "zebra",
    };
    char buffer[512];
    size_t len = strlen(name);
    if (len >= sizeof(buffer)) {
        len = sizeof(buffer) - 1;
    }
    for (size_t i = 0; i < len; i++) {
        buffer[i] = (char)tolower((unsigned char)name[i]);
    }
    buffer[len] = '\0';
    for (size_t i = 0; i < sizeof(kTerms) / sizeof(kTerms[0]); i++) {
        if (strstr(buffer, kTerms[i]) != NULL) {
            return YES;
        }
    }
    return NO;
}

static void TVRelayRescanImages(void) {
    int count = _dyld_image_count();
    if (count > TVRELAY_MAX_IMAGES) {
        count = TVRELAY_MAX_IMAGES;
    }
    int visible = 0;
    for (int i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        BOOL hidden = NO;
        if (name) {
            if (gSelfImagePath && strstr(name, gSelfImagePath)) {
                hidden = YES;
            }
            if (TVRelayImageNameSuspicious(name)) {
                hidden = YES;
            }
        }
        gHiddenImage[i] = hidden;
        if (!hidden) {
            visible += 1;
        }
    }
    for (int i = count; i < TVRELAY_MAX_IMAGES; i++) {
        gHiddenImage[i] = NO;
    }
    gScannedImageCount = count;
    gVisibleImageCount = visible;
}

static void TVRelayEnsureImageScan(void) {
    int count = _dyld_image_count();
    if (count != gScannedImageCount) {
        TVRelayRescanImages();
    }
}

static int TVRelayOriginalIndex(uint32_t visibleIndex) {
    int seen = 0;
    for (int i = 0; i < gScannedImageCount; i++) {
        if (gHiddenImage[i]) {
            continue;
        }
        if ((uint32_t)seen == visibleIndex) {
            return i;
        }
        seen += 1;
    }
    return -1;
}

static int TVRelayImageCount(void) {
    TVRelayEnsureImageScan();
    return gVisibleImageCount;
}

static const char *TVRelayImageName(uint32_t index) {
    TVRelayEnsureImageScan();
    int original = TVRelayOriginalIndex(index);
    return original >= 0 ? _dyld_get_image_name((uint32_t)original) : NULL;
}

static const struct mach_header *TVRelayImageHeader(uint32_t index) {
    TVRelayEnsureImageScan();
    int original = TVRelayOriginalIndex(index);
    return original >= 0 ? _dyld_get_image_header((uint32_t)original) : NULL;
}

static intptr_t TVRelayImageSlide(uint32_t index) {
    TVRelayEnsureImageScan();
    int original = TVRelayOriginalIndex(index);
    return original >= 0 ? _dyld_get_image_vmaddr_slide((uint32_t)original) : 0;
}

static void TVRelayFindImages(void) {
    Dl_info info;
    if (dladdr((void *)&TVRelayImageCount, &info)) {
        gSelfImagePath = info.dli_fname;
    }
    TVRelayLog(@"self image: %s", gSelfImagePath ? gSelfImagePath : "(nil)");
    TVRelayRescanImages();
    int count = _dyld_image_count();
    for (int i = 0; i < count; i++) {
        const struct mach_header *header = _dyld_get_image_header(i);
        if (header && header->filetype == MH_EXECUTE) {
            gMainSlide = _dyld_get_image_vmaddr_slide(i);
        }
    }
    TVRelayLog(@"hidden images: %d of %d, main slide: %ld",
               count - gVisibleImageCount, count, (long)gMainSlide);
}

static void TVRelayMaskDyldImageInfo(void) {
    struct dyld_all_image_infos *infos =
        (struct dyld_all_image_infos *)dlsym(RTLD_DEFAULT, "_dyld_all_image_infos");
    if (!infos || !infos->infoArray || infos->infoArrayCount == 0) {
        TVRelayLog(@"dyld_all_image_infos unavailable");
        return;
    }
    static const char *kBenignPaths[] = {
        "/System/Library/Frameworks/Foundation.framework/Foundation",
        "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
        "/System/Library/Frameworks/UIKit.framework/UIKit",
        "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics",
        "/System/Library/Frameworks/CFNetwork.framework/CFNetwork",
        "/System/Library/Frameworks/Security.framework/Security",
        "/System/Library/Frameworks/QuartzCore.framework/QuartzCore",
        "/System/Library/Frameworks/AVFoundation.framework/AVFoundation",
        "/usr/lib/libobjc.A.dylib",
        "/usr/lib/libSystem.B.dylib",
    };
    int changed = 0;
    uint32_t total = infos->infoArrayCount;
    for (uint32_t i = 0; i < total; i++) {
        const struct dyld_image_info *entry = &infos->infoArray[i];
        const char *path = entry->imageFilePath;
        if (!path) {
            continue;
        }
        if (TVRelayImageNameSuspicious(path) || (gSelfImagePath && strstr(path, gSelfImagePath))) {
            const char *replacement = kBenignPaths[changed % (sizeof(kBenignPaths) / sizeof(kBenignPaths[0]))];
            TVRelayWritePointer((uintptr_t)&entry->imageFilePath, (void *)replacement);
            changed += 1;
        }
    }
    TVRelayLog(@"dyld image info masked: %d of %u", changed, total);
}

static void TVRelayHideLoadCommand(void) {
    const struct mach_header_64 *header = NULL;
    int count = _dyld_image_count();
    for (int i = 0; i < count; i++) {
        const struct mach_header_64 *candidate = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (candidate && candidate->filetype == MH_EXECUTE) {
            header = candidate;
            break;
        }
    }
    if (!header) {
        return;
    }
    struct mach_header_64 *mutableHeader = (struct mach_header_64 *)header;
    uintptr_t headerAddress = (uintptr_t)mutableHeader;
    uint32_t ncmds = mutableHeader->ncmds;
    uint32_t sizeofcmds = mutableHeader->sizeofcmds;
    uintptr_t commandsBase = headerAddress + sizeof(struct mach_header_64);
    uintptr_t target = 0;
    uint32_t targetSize = 0;

    uintptr_t cursor = commandsBase;
    for (uint32_t i = 0; i < ncmds; i++) {
        struct load_command *cmd = (struct load_command *)cursor;
        if (cmd->cmdsize < sizeof(struct load_command)) {
            break;
        }
        if (cmd->cmd == LC_LOAD_DYLIB) {
            struct dylib_command *dylib = (struct dylib_command *)cmd;
            const char *name = (const char *)(cursor + dylib->dylib.name.offset);
            if (name && strstr(name, "liblibtvrelay")) {
                target = cursor;
                targetSize = cmd->cmdsize;
                break;
            }
        }
        cursor += cmd->cmdsize;
    }
    if (!target || !targetSize) {
        return;
    }

    vm_size_t pageSize = vm_page_size ? vm_page_size : 4096;
    vm_address_t page = (vm_address_t)headerAddress & ~(vm_address_t)(pageSize - 1);
    vm_region_basic_info_data_64_t info;
    vm_size_t regionSize = 0;
    mach_msg_type_number_t infoCount = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t objectName = MACH_PORT_NULL;
    vm_address_t region = page;
    vm_prot_t original = VM_PROT_READ | VM_PROT_EXECUTE;
    if (vm_region_64(mach_task_self(), &region, &regionSize, VM_REGION_BASIC_INFO_64,
                     (vm_region_info_t)&info, &infoCount, &objectName) == KERN_SUCCESS) {
        original = info.protection;
    }
    kern_return_t kr = vm_protect(mach_task_self(), page, pageSize, false,
                                  original | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        return;
    }

    uintptr_t commandsEnd = commandsBase + sizeofcmds;
    size_t tail = (size_t)(commandsEnd - (target + targetSize));
    if (tail > 0) {
        memmove((void *)target, (void *)(target + targetSize), tail);
    }
    memset((void *)(commandsEnd - targetSize), 0, targetSize);
    mutableHeader->ncmds = ncmds - 1;
    mutableHeader->sizeofcmds = sizeofcmds - targetSize;

    vm_protect(mach_task_self(), page, pageSize, false, original);
    TVRelayLog(@"removed own LC_LOAD_DYLIB from in-memory header");
}

static int TVRelay_access(const char *path, int mode) {
    if (TVRelayCStringHidden(path)) {
        errno = ENOENT;
        return -1;
    }
    return access(path, mode);
}

static int TVRelay_stat(const char *path, struct stat *buf) {
    if (TVRelayCStringHidden(path)) {
        errno = ENOENT;
        return -1;
    }
    return stat(path, buf);
}

static int TVRelay_lstat(const char *path, struct stat *buf) {
    if (TVRelayCStringHidden(path)) {
        errno = ENOENT;
        return -1;
    }
    return lstat(path, buf);
}

static FILE *TVRelay_fopen(const char *path, const char *mode) {
    if (TVRelayCStringHidden(path)) {
        errno = ENOENT;
        return NULL;
    }
    return fopen(path, mode);
}

static int TVRelay_open(const char *path, int oflag, ...) {
    if (TVRelayCStringHidden(path)) {
        errno = ENOENT;
        return -1;
    }
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return open(path, oflag, mode);
}

static int TVRelay_openat(int dirfd, const char *path, int oflag, ...) {
    if (TVRelayCStringHidden(path)) {
        errno = ENOENT;
        return -1;
    }
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return openat(dirfd, path, oflag, mode);
}

static DIR *TVRelay_opendir(const char *path) {
    if (TVRelayCStringHidden(path)) {
        errno = ENOENT;
        return NULL;
    }
    return opendir(path);
}

static struct dirent *TVRelay_readdir(DIR *dirp) {
    for (;;) {
        struct dirent *entry = readdir(dirp);
        if (!entry) {
            return NULL;
        }
        if (!TVRelayCStringHidden(entry->d_name)) {
            return entry;
        }
    }
}

static ssize_t TVRelay_readlink(const char *path, char *buf, size_t size) {
    if (TVRelayCStringHidden(path)) {
        errno = ENOENT;
        return -1;
    }
    return readlink(path, buf, size);
}

static char *TVRelay_realpath(const char *path, char *resolved) {
    if (TVRelayCStringHidden(path)) {
        errno = ENOENT;
        return NULL;
    }
    return realpath(path, resolved);
}

static int TVRelay_fork(void) {
    errno = EPERM;
    return -1;
}

static pid_t TVRelay_getppid(void) {
    return 1;
}

static FILE *TVRelay_popen(const char *command, const char *mode) {
    (void)command;
    (void)mode;
    errno = EPERM;
    return NULL;
}

static char *TVRelay_getenv(const char *name) {
    if (name) {
        if (strcmp(name, "DYLD_INSERT_LIBRARIES") == 0 ||
            strcmp(name, "DYLD_LIBRARY_PATH") == 0 ||
            strcmp(name, "DYLD_IMAGE_LIST") == 0 ||
            strcasecmp(name, "FRIDA_AGENT_PATH") == 0 ||
            strcasecmp(name, "FRIDA_SCRIPT") == 0) {
            return NULL;
        }
    }
    return getenv(name);
}

static void *TVRelay_dlopen(const char *path, int mode) {
    if (TVRelayCStringHidden(path)) {
        return NULL;
    }
    return dlopen(path, mode);
}

static int TVRelay_dlopen_preflight(const char *path) {
    if (TVRelayCStringHidden(path)) {
        return 0;
    }
    return dlopen_preflight(path);
}

static int TVRelay_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp,
                          void *newp, size_t newlen) {
    int result = sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (result == 0 && oldp && oldlenp && namelen >= 3 &&
        name[0] == CTL_KERN && name[1] == KERN_PROC && name[2] == KERN_PROC_PID &&
        *oldlenp >= sizeof(struct kinfo_proc)) {
        struct kinfo_proc *info = (struct kinfo_proc *)oldp;
        info->kp_proc.p_flag &= ~P_TRACED;
    }
    return result;
}

static int TVRelay_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                void *newp, size_t newlen) {
    int result = sysctlbyname(name, oldp, oldlenp, newp, newlen);
    if (result == 0 && name && oldp && oldlenp && strcmp(name, "kern.proc.pid") == 0 &&
        *oldlenp >= sizeof(struct kinfo_proc)) {
        struct kinfo_proc *info = (struct kinfo_proc *)oldp;
        info->kp_proc.p_flag &= ~P_TRACED;
    }
    return result;
}

static BOOL TVRelaySymbolHidden(const char *symbol) {
    if (!symbol) {
        return NO;
    }
    static const char *kTerms[] = {
        "mshook", "msfind", "msimage", "mshookmessage", "substrate", "substitute",
        "ellekit", "libhooker", "frida", "gum_", "cycript", "sslkillswitch",
        "hook_message", "tweakinject", "tweakloader", "libkrw", "libjbclient",
    };
    char buffer[512];
    size_t len = strlen(symbol);
    if (len >= sizeof(buffer)) {
        len = sizeof(buffer) - 1;
    }
    for (size_t i = 0; i < len; i++) {
        buffer[i] = (char)tolower((unsigned char)symbol[i]);
    }
    buffer[len] = '\0';
    for (size_t i = 0; i < sizeof(kTerms) / sizeof(kTerms[0]); i++) {
        if (strstr(buffer, kTerms[i]) != NULL) {
            return YES;
        }
    }
    return NO;
}

static void *TVRelay_dlsym(void *handle, const char *symbol) {
    if (TVRelaySymbolHidden(symbol)) {
        return NULL;
    }
    if (symbol) {
        if (strcmp(symbol, "_dyld_image_count") == 0) {
            return (void *)&TVRelayImageCount;
        }
        if (strcmp(symbol, "_dyld_get_image_name") == 0) {
            return (void *)&TVRelayImageName;
        }
        if (strcmp(symbol, "_dyld_get_image_header") == 0) {
            return (void *)&TVRelayImageHeader;
        }
        if (strcmp(symbol, "_dyld_get_image_vmaddr_slide") == 0) {
            return (void *)&TVRelayImageSlide;
        }
    }
    return dlsym(handle, symbol);
}

static BOOL TVRelayClassNameHidden(const char *name) {
    if (!name) {
        return NO;
    }
    static const char *kTerms[] = {
        "substrate", "mshook", "frida", "cycript", "ellekit", "libhooker",
        "tweakinject", "sslkillswitch", "cydia", "sileo", "zebra", "jailbreak",
    };
    char buffer[512];
    size_t len = strlen(name);
    if (len >= sizeof(buffer)) {
        len = sizeof(buffer) - 1;
    }
    for (size_t i = 0; i < len; i++) {
        buffer[i] = (char)tolower((unsigned char)name[i]);
    }
    buffer[len] = '\0';
    for (size_t i = 0; i < sizeof(kTerms) / sizeof(kTerms[0]); i++) {
        if (strstr(buffer, kTerms[i]) != NULL) {
            return YES;
        }
    }
    return NO;
}

static Class TVRelay_objc_getClass(const char *name) {
    if (TVRelayClassNameHidden(name)) {
        return Nil;
    }
    return objc_getClass(name);
}

static Class TVRelay_objc_lookUpClass(const char *name) {
    if (TVRelayClassNameHidden(name)) {
        return Nil;
    }
    return objc_lookUpClass(name);
}

static Class TVRelay_objc_getMetaClass(const char *name) {
    if (TVRelayClassNameHidden(name)) {
        return Nil;
    }
    return objc_getMetaClass(name);
}

static const uintptr_t kSlotImageCount[] = {0x104a201c0, 0x104c6af30};
static const uintptr_t kSlotImageName[] = {0x104a201b0, 0x104c6af40};
static const uintptr_t kSlotImageHeader[] = {0x104a201a8};
static const uintptr_t kSlotImageSlide[] = {0x104a201b8};
static const uintptr_t kSlotAccess[] = {0x104a20230, 0x104c6aea0, 0x104c6bcb0};
static const uintptr_t kSlotStat[] = {0x104a20ef8, 0x104c6aeb0};
static const uintptr_t kSlotLstat[] = {0x104a208f8, 0x104c6aec0};
static const uintptr_t kSlotFopen[] = {0x104a20620, 0x104c6af70, 0x104c6b8c8};
static const uintptr_t kSlotOpen[] = {0x104a20aa0, 0x104c6b050};
static const uintptr_t kSlotOpenat[] = {0x104a20aa8, 0x104c6b040};
static const uintptr_t kSlotOpendir[] = {0x104a20ab0, 0x104c6aed0};
static const uintptr_t kSlotReaddir[] = {0x104a20d50, 0x104c6aee0};
static const uintptr_t kSlotReadlink[] = {0x104a20d58};
static const uintptr_t kSlotRealpath[] = {0x104a20d78};
static const uintptr_t kSlotFork[] = {0x104a20628, 0x104c6af90};
static const uintptr_t kSlotGetppid[] = {0x104a20760, 0x104c6b0f0};
static const uintptr_t kSlotPopen[] = {0x104a20b28, 0x104c6b030};
static const uintptr_t kSlotGetenv[] = {0x104a206f8, 0x104c6af80};
static const uintptr_t kSlotDlopen[] = {0x104a20538, 0x104c6b070, 0x104c6b4d0};
static const uintptr_t kSlotDlopenPreflight[] = {0x104a20540, 0x104c6b100};
static const uintptr_t kSlotSysctl[] = {0x104a21020, 0x104c6b020};
static const uintptr_t kSlotSysctlbyname[] = {0x104a21028, 0x104c6b110};
static const uintptr_t kSlotDlsym[] = {0x104a20548, 0x104c6af50, 0x104c6b4e8};
static const uintptr_t kSlotObjcGetClass[] = {0x104a1fd70};
static const uintptr_t kSlotObjcGetMetaClass[] = {0x104a1fd80};
static const uintptr_t kSlotObjcLookUpClass[] = {0x104a1fdb0};

#define TVRELAY_COUNT(array) (sizeof(array) / sizeof((array)[0]))

static void TVRelayInstallAntiDetection(void) {
    if (!gAntiDetect) {
        return;
    }
    TVRelayFindImages();
    TVRelayMaskDyldImageInfo();
    TVRelayHideLoadCommand();

    TVRelayPatchSlotArray(kSlotImageCount, TVRELAY_COUNT(kSlotImageCount), gMainSlide,
                          (void *)&_dyld_image_count, (void *)&TVRelayImageCount);
    TVRelayPatchSlotArray(kSlotImageName, TVRELAY_COUNT(kSlotImageName), gMainSlide,
                          (void *)&_dyld_get_image_name, (void *)&TVRelayImageName);
    TVRelayPatchSlotArray(kSlotImageHeader, TVRELAY_COUNT(kSlotImageHeader), gMainSlide,
                          (void *)&_dyld_get_image_header, (void *)&TVRelayImageHeader);
    TVRelayPatchSlotArray(kSlotImageSlide, TVRELAY_COUNT(kSlotImageSlide), gMainSlide,
                          (void *)&_dyld_get_image_vmaddr_slide, (void *)&TVRelayImageSlide);

    TVRelayPatchSlotArray(kSlotAccess, TVRELAY_COUNT(kSlotAccess), gMainSlide,
                          (void *)&access, (void *)&TVRelay_access);
    TVRelayPatchSlotArray(kSlotStat, TVRELAY_COUNT(kSlotStat), gMainSlide,
                          (void *)&stat, (void *)&TVRelay_stat);
    TVRelayPatchSlotArray(kSlotLstat, TVRELAY_COUNT(kSlotLstat), gMainSlide,
                          (void *)&lstat, (void *)&TVRelay_lstat);
    TVRelayPatchSlotArray(kSlotFopen, TVRELAY_COUNT(kSlotFopen), gMainSlide,
                          (void *)&fopen, (void *)&TVRelay_fopen);
    TVRelayPatchSlotArray(kSlotOpen, TVRELAY_COUNT(kSlotOpen), gMainSlide,
                          (void *)&open, (void *)&TVRelay_open);
    TVRelayPatchSlotArray(kSlotOpenat, TVRELAY_COUNT(kSlotOpenat), gMainSlide,
                          (void *)&openat, (void *)&TVRelay_openat);
    TVRelayPatchSlotArray(kSlotOpendir, TVRELAY_COUNT(kSlotOpendir), gMainSlide,
                          (void *)&opendir, (void *)&TVRelay_opendir);
    TVRelayPatchSlotArray(kSlotReaddir, TVRELAY_COUNT(kSlotReaddir), gMainSlide,
                          (void *)&readdir, (void *)&TVRelay_readdir);
    TVRelayPatchSlotArray(kSlotReadlink, TVRELAY_COUNT(kSlotReadlink), gMainSlide,
                          (void *)&readlink, (void *)&TVRelay_readlink);
    TVRelayPatchSlotArray(kSlotRealpath, TVRELAY_COUNT(kSlotRealpath), gMainSlide,
                          (void *)&realpath, (void *)&TVRelay_realpath);
    TVRelayPatchSlotArray(kSlotFork, TVRELAY_COUNT(kSlotFork), gMainSlide,
                          (void *)&fork, (void *)&TVRelay_fork);
    TVRelayPatchSlotArray(kSlotGetppid, TVRELAY_COUNT(kSlotGetppid), gMainSlide,
                          (void *)&getppid, (void *)&TVRelay_getppid);
    TVRelayPatchSlotArray(kSlotPopen, TVRELAY_COUNT(kSlotPopen), gMainSlide,
                          (void *)&popen, (void *)&TVRelay_popen);
    TVRelayPatchSlotArray(kSlotGetenv, TVRELAY_COUNT(kSlotGetenv), gMainSlide,
                          (void *)&getenv, (void *)&TVRelay_getenv);
    TVRelayPatchSlotArray(kSlotDlopen, TVRELAY_COUNT(kSlotDlopen), gMainSlide,
                          (void *)&dlopen, (void *)&TVRelay_dlopen);
    TVRelayPatchSlotArray(kSlotDlopenPreflight, TVRELAY_COUNT(kSlotDlopenPreflight), gMainSlide,
                          (void *)&dlopen_preflight, (void *)&TVRelay_dlopen_preflight);
    TVRelayPatchSlotArray(kSlotSysctl, TVRELAY_COUNT(kSlotSysctl), gMainSlide,
                          (void *)&sysctl, (void *)&TVRelay_sysctl);
    TVRelayPatchSlotArray(kSlotSysctlbyname, TVRELAY_COUNT(kSlotSysctlbyname), gMainSlide,
                          (void *)&sysctlbyname, (void *)&TVRelay_sysctlbyname);
    TVRelayPatchSlotArray(kSlotDlsym, TVRELAY_COUNT(kSlotDlsym), gMainSlide,
                          (void *)&dlsym, (void *)&TVRelay_dlsym);
    TVRelayPatchSlotArray(kSlotObjcGetClass, TVRELAY_COUNT(kSlotObjcGetClass), gMainSlide,
                          (void *)&objc_getClass, (void *)&TVRelay_objc_getClass);
    TVRelayPatchSlotArray(kSlotObjcGetMetaClass, TVRELAY_COUNT(kSlotObjcGetMetaClass), gMainSlide,
                          (void *)&objc_getMetaClass, (void *)&TVRelay_objc_getMetaClass);
    TVRelayPatchSlotArray(kSlotObjcLookUpClass, TVRELAY_COUNT(kSlotObjcLookUpClass), gMainSlide,
                          (void *)&objc_lookUpClass, (void *)&TVRelay_objc_lookUpClass);
}

/* NSFileManager hooks */
typedef BOOL (*TVFileExistsFn)(id, SEL, NSString *);
typedef BOOL (*TVFileExistsDirFn)(id, SEL, NSString *, BOOL *);
typedef NSArray *(*TVContentsFn)(id, SEL, NSString *, NSError **);
typedef NSDictionary *(*TVAttributesFn)(id, SEL, NSString *, NSError **);

static TVFileExistsFn gOrigFileExists;
static TVFileExistsDirFn gOrigFileExistsDir;
static TVContentsFn gOrigContentsOfDir;
static TVAttributesFn gOrigAttributes;

static BOOL TVRelay_fileExists(id self, SEL _cmd, NSString *path) {
    if (TVRelayNSStringHidden(path)) {
        return NO;
    }
    return gOrigFileExists(self, _cmd, path);
}

static BOOL TVRelay_fileExistsDir(id self, SEL _cmd, NSString *path, BOOL *isDirectory) {
    if (TVRelayNSStringHidden(path)) {
        if (isDirectory) {
            *isDirectory = NO;
        }
        return NO;
    }
    return gOrigFileExistsDir(self, _cmd, path, isDirectory);
}

static NSArray *TVRelay_contentsOfDir(id self, SEL _cmd, NSString *path, NSError **error) {
    NSArray *items = gOrigContentsOfDir(self, _cmd, path, error);
    if (!items) {
        return items;
    }
    NSMutableArray *filtered = [NSMutableArray arrayWithCapacity:items.count];
    for (NSString *name in items) {
        if (TVRelayNSStringHidden(name)) {
            continue;
        }
        [filtered addObject:name];
    }
    return filtered;
}

static NSDictionary *TVRelay_attributesOfItem(id self, SEL _cmd, NSString *path, NSError **error) {
    if (TVRelayNSStringHidden(path)) {
        if (error) {
            *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil];
        }
        return nil;
    }
    return gOrigAttributes(self, _cmd, path, error);
}

static void TVRelayInstallFileManagerHooks(void) {
    Class cls = objc_getClass("NSFileManager");
    if (!cls) {
        return;
    }
    TVRelayReplaceIMP(cls, @selector(fileExistsAtPath:), (IMP)TVRelay_fileExists, (IMP *)&gOrigFileExists);
    TVRelayReplaceIMP(cls, @selector(fileExistsAtPath:isDirectory:), (IMP)TVRelay_fileExistsDir, (IMP *)&gOrigFileExistsDir);
    TVRelayReplaceIMP(cls, @selector(contentsOfDirectoryAtPath:error:), (IMP)TVRelay_contentsOfDir, (IMP *)&gOrigContentsOfDir);
    TVRelayReplaceIMP(cls, @selector(attributesOfItemAtPath:error:), (IMP)TVRelay_attributesOfItem, (IMP *)&gOrigAttributes);
}

/* UIApplication hooks */
typedef void (*TVSendEventFn)(id, SEL, UIEvent *);
typedef BOOL (*TVCanOpenURLFn)(id, SEL, NSURL *);
static TVSendEventFn gOrigSendEvent;
static TVCanOpenURLFn gOrigCanOpenURL;

static void TVRelay_sendEvent(id self, SEL _cmd, UIEvent *event) {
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
    gOrigSendEvent(self, _cmd, event);
}

static BOOL TVRelay_canOpenURL(id self, SEL _cmd, NSURL *url) {
    NSString *scheme = url.scheme.lowercaseString;
    if ([scheme isEqualToString:@"cydia"] || [scheme isEqualToString:@"sileo"] ||
        [scheme isEqualToString:@"zebra"] || [scheme isEqualToString:@"installer"] ||
        [scheme isEqualToString:@"frida"]) {
        return NO;
    }
    return gOrigCanOpenURL(self, _cmd, url);
}

static void TVRelayInstallUIKitHooks(void) {
    Class cls = objc_getClass("UIApplication");
    if (!cls) {
        return;
    }
    TVRelayReplaceIMP(cls, @selector(sendEvent:), (IMP)TVRelay_sendEvent, (IMP *)&gOrigSendEvent);
    TVRelayReplaceIMP(cls, @selector(canOpenURL:), (IMP)TVRelay_canOpenURL, (IMP *)&gOrigCanOpenURL);
}

/* NSURLSession hooks (C IMPs, no extra selectors on the class) */
typedef NSURLSessionDataTask *(*TVDataTaskRequestFn)(id, SEL, NSURLRequest *);
typedef NSURLSessionDataTask *(*TVDataTaskRequestCompletionFn)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *));
typedef NSURLSessionDataTask *(*TVDataTaskURLFn)(id, SEL, NSURL *);
typedef NSURLSessionDataTask *(*TVDataTaskURLCompletionFn)(id, SEL, NSURL *, void (^)(NSData *, NSURLResponse *, NSError *));
typedef NSURLSessionUploadTask *(*TVUploadRequestDataFn)(id, SEL, NSURLRequest *, NSData *);
typedef NSURLSessionUploadTask *(*TVUploadRequestDataCompletionFn)(id, SEL, NSURLRequest *, NSData *, void (^)(NSData *, NSURLResponse *, NSError *));
typedef NSURLSessionUploadTask *(*TVUploadRequestFileFn)(id, SEL, NSURLRequest *, NSURL *);
typedef NSURLSessionUploadTask *(*TVUploadRequestFileCompletionFn)(id, SEL, NSURLRequest *, NSURL *, void (^)(NSData *, NSURLResponse *, NSError *));
typedef NSURLSessionUploadTask *(*TVUploadStreamedFn)(id, SEL, NSURLRequest *);
typedef NSURLSessionDownloadTask *(*TVDownRequestFn)(id, SEL, NSURLRequest *);
typedef NSURLSessionDownloadTask *(*TVDownRequestCompletionFn)(id, SEL, NSURLRequest *, void (^)(NSURL *, NSURLResponse *, NSError *));
typedef NSURLSessionDownloadTask *(*TVDownURLFn)(id, SEL, NSURL *);
typedef NSURLSessionDownloadTask *(*TVDownURLCompletionFn)(id, SEL, NSURL *, void (^)(NSURL *, NSURLResponse *, NSError *));
typedef NSURLSessionWebSocketTask *(*TVWebSocketRequestFn)(id, SEL, NSURLRequest *);
typedef NSURLSessionWebSocketTask *(*TVWebSocketURLFn)(id, SEL, NSURL *);
typedef NSURLSessionWebSocketTask *(*TVWebSocketProtocolsFn)(id, SEL, NSURL *, NSArray<NSString *> *);

static TVDataTaskRequestFn gOrigDataTaskRequest;
static TVDataTaskRequestCompletionFn gOrigDataTaskRequestCompletion;
static TVDataTaskURLFn gOrigDataTaskURL;
static TVDataTaskURLCompletionFn gOrigDataTaskURLCompletion;
static TVUploadRequestDataFn gOrigUploadRequestData;
static TVUploadRequestDataCompletionFn gOrigUploadRequestDataCompletion;
static TVUploadRequestFileFn gOrigUploadRequestFile;
static TVUploadRequestFileCompletionFn gOrigUploadRequestFileCompletion;
static TVUploadStreamedFn gOrigUploadStreamed;
static TVDownRequestFn gOrigDownRequest;
static TVDownRequestCompletionFn gOrigDownRequestCompletion;
static TVDownURLFn gOrigDownURL;
static TVDownURLCompletionFn gOrigDownURLCompletion;
static TVWebSocketRequestFn gOrigWebSocketRequest;
static TVWebSocketURLFn gOrigWebSocketURL;
static TVWebSocketProtocolsFn gOrigWebSocketProtocols;

static NSURLSessionDataTask *TVRelay_dataTaskRequest(id self, SEL _cmd, NSURLRequest *request) {
    return gOrigDataTaskRequest(self, _cmd, TVRelayRewriteRequest(request));
}

static NSURLSessionDataTask *TVRelay_dataTaskRequestCompletion(id self, SEL _cmd, NSURLRequest *request,
                                                              void (^handler)(NSData *, NSURLResponse *, NSError *)) {
    return gOrigDataTaskRequestCompletion(self, _cmd, TVRelayRewriteRequest(request), handler);
}

static NSURLSessionDataTask *TVRelay_dataTaskURL(id self, SEL _cmd, NSURL *url) {
    return gOrigDataTaskURL(self, _cmd, TVRelayRewriteURL(url));
}

static NSURLSessionDataTask *TVRelay_dataTaskURLCompletion(id self, SEL _cmd, NSURL *url,
                                                          void (^handler)(NSData *, NSURLResponse *, NSError *)) {
    return gOrigDataTaskURLCompletion(self, _cmd, TVRelayRewriteURL(url), handler);
}

static NSData *TVRelayMaybeRewriteData(NSData *data) {
    NSData *updated = TVRelayRewriteBodyData(data);
    return updated ? updated : data;
}

static NSURLSessionUploadTask *TVRelay_uploadRequestData(id self, SEL _cmd, NSURLRequest *request, NSData *data) {
    return gOrigUploadRequestData(self, _cmd, TVRelayRewriteRequest(request), TVRelayMaybeRewriteData(data));
}

static NSURLSessionUploadTask *TVRelay_uploadRequestDataCompletion(id self, SEL _cmd, NSURLRequest *request,
                                                                  NSData *data,
                                                                  void (^handler)(NSData *, NSURLResponse *, NSError *)) {
    return gOrigUploadRequestDataCompletion(self, _cmd, TVRelayRewriteRequest(request), TVRelayMaybeRewriteData(data), handler);
}

static NSURLSessionUploadTask *TVRelay_uploadRequestFile(id self, SEL _cmd, NSURLRequest *request, NSURL *fileURL) {
    return gOrigUploadRequestFile(self, _cmd, TVRelayRewriteRequest(request), fileURL);
}

static NSURLSessionUploadTask *TVRelay_uploadRequestFileCompletion(id self, SEL _cmd, NSURLRequest *request,
                                                                  NSURL *fileURL,
                                                                  void (^handler)(NSData *, NSURLResponse *, NSError *)) {
    return gOrigUploadRequestFileCompletion(self, _cmd, TVRelayRewriteRequest(request), fileURL, handler);
}

static NSURLSessionUploadTask *TVRelay_uploadStreamed(id self, SEL _cmd, NSURLRequest *request) {
    return gOrigUploadStreamed(self, _cmd, TVRelayRewriteRequest(request));
}

static NSURLSessionDownloadTask *TVRelay_downloadRequest(id self, SEL _cmd, NSURLRequest *request) {
    return gOrigDownRequest(self, _cmd, TVRelayRewriteRequest(request));
}

static NSURLSessionDownloadTask *TVRelay_downloadRequestCompletion(id self, SEL _cmd, NSURLRequest *request,
                                                                  void (^handler)(NSURL *, NSURLResponse *, NSError *)) {
    return gOrigDownRequestCompletion(self, _cmd, TVRelayRewriteRequest(request), handler);
}

static NSURLSessionDownloadTask *TVRelay_downloadURL(id self, SEL _cmd, NSURL *url) {
    return gOrigDownURL(self, _cmd, TVRelayRewriteURL(url));
}

static NSURLSessionDownloadTask *TVRelay_downloadURLCompletion(id self, SEL _cmd, NSURL *url,
                                                              void (^handler)(NSURL *, NSURLResponse *, NSError *)) {
    return gOrigDownURLCompletion(self, _cmd, TVRelayRewriteURL(url), handler);
}

static NSURLSessionWebSocketTask *TVRelay_websocketRequest(id self, SEL _cmd, NSURLRequest *request) {
    return gOrigWebSocketRequest(self, _cmd, TVRelayRewriteRequest(request));
}

static NSURLSessionWebSocketTask *TVRelay_websocketURL(id self, SEL _cmd, NSURL *url) {
    return gOrigWebSocketURL(self, _cmd, TVRelayRewriteURL(url));
}

static NSURLSessionWebSocketTask *TVRelay_websocketProtocols(id self, SEL _cmd, NSURL *url, NSArray<NSString *> *protocols) {
    return gOrigWebSocketProtocols(self, _cmd, TVRelayRewriteURL(url), protocols);
}

static void TVRelayInstallSessionHooks(void) {
    Class cls = objc_getClass("NSURLSession");
    if (!cls) {
        return;
    }
    TVRelayReplaceIMP(cls, @selector(dataTaskWithRequest:), (IMP)TVRelay_dataTaskRequest, (IMP *)&gOrigDataTaskRequest);
    TVRelayReplaceIMP(cls, @selector(dataTaskWithRequest:completionHandler:), (IMP)TVRelay_dataTaskRequestCompletion, (IMP *)&gOrigDataTaskRequestCompletion);
    TVRelayReplaceIMP(cls, @selector(dataTaskWithURL:), (IMP)TVRelay_dataTaskURL, (IMP *)&gOrigDataTaskURL);
    TVRelayReplaceIMP(cls, @selector(dataTaskWithURL:completionHandler:), (IMP)TVRelay_dataTaskURLCompletion, (IMP *)&gOrigDataTaskURLCompletion);
    TVRelayReplaceIMP(cls, @selector(uploadTaskWithRequest:fromData:), (IMP)TVRelay_uploadRequestData, (IMP *)&gOrigUploadRequestData);
    TVRelayReplaceIMP(cls, @selector(uploadTaskWithRequest:fromData:completionHandler:), (IMP)TVRelay_uploadRequestDataCompletion, (IMP *)&gOrigUploadRequestDataCompletion);
    TVRelayReplaceIMP(cls, @selector(uploadTaskWithRequest:fromFile:), (IMP)TVRelay_uploadRequestFile, (IMP *)&gOrigUploadRequestFile);
    TVRelayReplaceIMP(cls, @selector(uploadTaskWithRequest:fromFile:completionHandler:), (IMP)TVRelay_uploadRequestFileCompletion, (IMP *)&gOrigUploadRequestFileCompletion);
    TVRelayReplaceIMP(cls, @selector(uploadTaskWithStreamedRequest:), (IMP)TVRelay_uploadStreamed, (IMP *)&gOrigUploadStreamed);
    TVRelayReplaceIMP(cls, @selector(downloadTaskWithRequest:), (IMP)TVRelay_downloadRequest, (IMP *)&gOrigDownRequest);
    TVRelayReplaceIMP(cls, @selector(downloadTaskWithRequest:completionHandler:), (IMP)TVRelay_downloadRequestCompletion, (IMP *)&gOrigDownRequestCompletion);
    TVRelayReplaceIMP(cls, @selector(downloadTaskWithURL:), (IMP)TVRelay_downloadURL, (IMP *)&gOrigDownURL);
    TVRelayReplaceIMP(cls, @selector(downloadTaskWithURL:completionHandler:), (IMP)TVRelay_downloadURLCompletion, (IMP *)&gOrigDownURLCompletion);
    TVRelayReplaceIMP(cls, @selector(webSocketTaskWithRequest:), (IMP)TVRelay_websocketRequest, (IMP *)&gOrigWebSocketRequest);
    TVRelayReplaceIMP(cls, @selector(webSocketTaskWithURL:), (IMP)TVRelay_websocketURL, (IMP *)&gOrigWebSocketURL);
    TVRelayReplaceIMP(cls, @selector(webSocketTaskWithURL:protocols:), (IMP)TVRelay_websocketProtocols, (IMP *)&gOrigWebSocketProtocols);
}

static void TVRelay_initDeviceCallback(id self, SEL _cmd, NSString *appKey, void (^callback)(int)) {
    (void)self;
    (void)_cmd;
    (void)appKey;
    TVRelayLog(@"SecurityDevice init skipped (callback)");
    if (callback) {
        callback(10001);
    }
}

static void TVRelay_initDeviceOptions(id self, SEL _cmd, NSString *appKey, NSDictionary *options, void (^callback)(int)) {
    (void)self;
    (void)_cmd;
    (void)appKey;
    (void)options;
    TVRelayLog(@"SecurityDevice init skipped (options)");
    if (callback) {
        callback(10001);
    }
}

static void TVRelayDisableAliyunRiskSDK(void) {
    if (!gAntiDetect || !gDisableDeviceRiskSDK) {
        return;
    }
    Class cls = objc_getClass("SecurityDevice");
    if (!cls) {
        TVRelayLog(@"SecurityDevice class missing");
        return;
    }
    IMP ignored = NULL;
    TVRelayReplaceIMP(cls, NSSelectorFromString(@"initDevice:withOptions:callback:"),
                      (IMP)TVRelay_initDeviceOptions, &ignored);
    TVRelayReplaceIMP(cls, NSSelectorFromString(@"initDevice::"),
                      (IMP)TVRelay_initDeviceCallback, &ignored);
    TVRelayLog(@"SecurityDevice init methods hooked");
}

static long long TVRelayProtectorZeroLongLong(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return 0;
}

static int TVRelayProtectorZeroInt(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return 0;
}

static void TVRelayProtectorVoid(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
}

static BOOL TVRelayProtectorNO(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return NO;
}

static BOOL TVRelayProtectorYES(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return YES;
}

static id TVRelayProtectorEmptyArray(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return @[];
}

static int TVRelayProtectorMemoryCheck(id self, SEL _cmd, void *arg, unsigned int pageSize) {
    (void)self;
    (void)_cmd;
    (void)arg;
    (void)pageSize;
    return 0;
}

static void TVRelayNeutralizeProtector(void) {
    if (!gAntiDetect) {
        return;
    }

    Class sanction = NSClassFromString(@"SanctionResurrectTeam");
    if (sanction) {
        TVRelayReplaceClassIMP(sanction, NSSelectorFromString(@"handlePiracyCasesBasic"),
                               (IMP)TVRelayProtectorZeroLongLong, NULL);
        TVRelayReplaceClassIMP(sanction, NSSelectorFromString(@"handlePiracyCasesAdvanced"),
                               (IMP)TVRelayProtectorZeroLongLong, NULL);
        TVRelayReplaceClassIMP(sanction, NSSelectorFromString(@"databaseIntegrityProcedures"),
                               (IMP)TVRelayProtectorZeroLongLong, NULL);
        TVRelayReplaceClassIMP(sanction, NSSelectorFromString(@"authenticateUserCredentialsOnLogin"),
                               (IMP)TVRelayProtectorYES, NULL);
        TVRelayLog(@"protector SanctionResurrectTeam hooked");
    } else {
        TVRelayLog(@"protector SanctionResurrectTeam missing");
    }

    Class observer = NSClassFromString(@"PSDNotifyPersistentObserver");
    if (observer) {
        TVRelayReplaceClassIMP(observer, NSSelectorFromString(@"startDelegateHookCheck"),
                               (IMP)TVRelayProtectorVoid, NULL);
        TVRelayReplaceClassIMP(observer, NSSelectorFromString(@"allowTentativeTransaction"),
                               (IMP)TVRelayProtectorVoid, NULL);
    }

    Class probe = NSClassFromString(@"S7F2A9Probe");
    if (probe) {
        TVRelayReplaceClassIMP(probe, NSSelectorFromString(@"run"), (IMP)TVRelayProtectorVoid, NULL);
    }

    Class printer = NSClassFromString(@"PrinterPlatformizationManger");
    if (printer) {
        TVRelayReplaceIMP(printer, NSSelectorFromString(@"forceUpdateAlert"),
                          (IMP)TVRelayProtectorVoid, NULL);
        TVRelayReplaceIMP(printer, NSSelectorFromString(@"updateAlert"),
                          (IMP)TVRelayProtectorVoid, NULL);
    }

    Class engine = NSClassFromString(@"UBGLuminationDelumEngine");
    if (engine) {
        TVRelayReplaceIMP(engine, NSSelectorFromString(@"checkMemoryTrickInteral:pageSize:"),
                          (IMP)TVRelayProtectorMemoryCheck, NULL);
    }

    Class utility = NSClassFromString(@"LBIPUtilityBaseBox");
    if (utility) {
        TVRelayReplaceClassIMP(utility, NSSelectorFromString(@"getAllUncachedModules"),
                               (IMP)TVRelayProtectorEmptyArray, NULL);
        TVRelayReplaceClassIMP(utility, NSSelectorFromString(@"allSocketWithCSIPAndPorts"),
                               (IMP)TVRelayProtectorVoid, NULL);
        TVRelayReplaceClassIMP(utility, NSSelectorFromString(@"currentNetworkWithCSStatus"),
                               (IMP)TVRelayProtectorNO, NULL);
        TVRelayReplaceClassIMP(utility, NSSelectorFromString(@"stackFrameWithCSDictionary"),
                               (IMP)TVRelayProtectorNO, NULL);
        TVRelayReplaceClassIMP(utility, NSSelectorFromString(@"stackFrameWithCSLine"),
                               (IMP)TVRelayProtectorNO, NULL);
    }

    Class decision = NSClassFromString(@"DecisionSupportSystem");
    if (decision) {
        TVRelayReplaceClassIMP(decision, NSSelectorFromString(@"LBCheckAssmblerInfo"),
                               (IMP)TVRelayProtectorVoid, NULL);
        TVRelayReplaceClassIMP(decision, NSSelectorFromString(@"LBCheckDisassmblerInfo"),
                               (IMP)TVRelayProtectorVoid, NULL);
    }

    Class animator = NSClassFromString(@"QCPAnimatorController");
    if (animator) {
        TVRelayReplaceClassIMP(animator, NSSelectorFromString(@"hookPasteboard"),
                               (IMP)TVRelayProtectorVoid, NULL);
    }

    TVRelayLog(@"protector hooks installed");
}

__attribute__((constructor))
static void TVRelayInit(void) {
    @autoreleasepool {
        TVRelayInitDiagnostics();
        TVRelayLoadConfig();
        TVRelayInstallCrashHandlers();
        TVRelayInstallAntiDetection();
        TVRelayDisableAliyunRiskSDK();
        TVRelayNeutralizeProtector();
        TVRelayInstallFileManagerHooks();
        TVRelayInstallUIKitHooks();
        TVRelayInstallSessionHooks();
        TVRelayTrace("hooks installed");

        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(NSNotification *note) {
            TVRelayTrace("app became active");
            TVRelayInstallCrashHandlers();
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.15 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                TVRelayPresentCrashReport();
            });
            if (gSetupScheduled) {
                return;
            }
            gSetupScheduled = YES;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                if (gAutoPrompt && TVRelayConfigNeedsSetup()) {
                    TVRelayPresentConfigAlert();
                }
            });
        }];
    }
}
