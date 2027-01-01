#import <Foundation/Foundation.h>
#import <CFNetwork/CFNetwork.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <string.h>
#import "fishhook.h"

static int (*orig_getifaddrs)(struct ifaddrs **);

static BOOL isVPNInterface(const char *name) {
    if (!name) return NO;
    const char *prefixes[] = {"utun", "ipsec", "ppp", "tun", "tap", "wg", "zt"};
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        if (strncmp(name, prefixes[i], strlen(prefixes[i])) == 0) return YES;
    }
    return NO;
}

// 原地摘除节点：整条链表是一块内存，不能复制后释放原链表
static int hooked_getifaddrs(struct ifaddrs **ifap) {
    int result = orig_getifaddrs(ifap);
    if (result != 0 || *ifap == NULL) return result;

    struct ifaddrs *head = *ifap;
    // 头节点指针要留给 freeifaddrs，所以只覆盖内容
    while (head->ifa_next && isVPNInterface(head->ifa_name)) {
        *head = *head->ifa_next;
    }
    for (struct ifaddrs *p = head; p->ifa_next; ) {
        if (isVPNInterface(p->ifa_next->ifa_name)) {
            p->ifa_next = p->ifa_next->ifa_next;
        } else {
            p = p->ifa_next;
        }
    }
    return result;
}

static struct if_nameindex *(*orig_if_nameindex)(void);

static struct if_nameindex *hooked_if_nameindex(void) {
    struct if_nameindex *list = orig_if_nameindex();
    if (!list) return list;
    size_t out = 0, i = 0;
    for (; list[i].if_index != 0; i++) {
        if (!isVPNInterface(list[i].if_name)) list[out++] = list[i];
    }
    list[out] = list[i];  // 结束标记
    return list;
}

static CFDictionaryRef (*orig_proxySettings)(void);

static CFDictionaryRef hooked_proxySettings(void) {
    CFDictionaryRef settings = orig_proxySettings();
    if (!settings) return settings;
    CFDictionaryRef scoped = CFDictionaryGetValue(settings, CFSTR("__SCOPED__"));
    if (!scoped) return settings;

    CFMutableDictionaryRef newScoped = CFDictionaryCreateMutableCopy(NULL, 0, scoped);
    for (NSString *key in [(__bridge NSDictionary *)scoped allKeys]) {
        if (isVPNInterface(key.UTF8String)) {
            CFDictionaryRemoveValue(newScoped, (__bridge CFStringRef)key);
        }
    }
    CFMutableDictionaryRef result = CFDictionaryCreateMutableCopy(NULL, 0, settings);
    CFDictionarySetValue(result, CFSTR("__SCOPED__"), newScoped);
    CFRelease(newScoped);
    CFRelease(settings);
    return result;
}

__attribute__((constructor))
static void initialize(void) {
    struct rebinding hooks[] = {
        {"getifaddrs", (void *)hooked_getifaddrs, (void **)&orig_getifaddrs},
        {"if_nameindex", (void *)hooked_if_nameindex, (void **)&orig_if_nameindex},
        {"CFNetworkCopySystemProxySettings", (void *)hooked_proxySettings, (void **)&orig_proxySettings},
    };
    rebind_symbols(hooks, sizeof(hooks) / sizeof(hooks[0]));
}
