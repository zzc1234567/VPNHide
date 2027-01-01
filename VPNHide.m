#import <Foundation/Foundation.h>
#import <ifaddrs.h>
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

__attribute__((constructor))
static void initialize(void) {
    struct rebinding r = {"getifaddrs", (void *)hooked_getifaddrs, (void **)&orig_getifaddrs};
    rebind_symbols(&r, 1);
}
