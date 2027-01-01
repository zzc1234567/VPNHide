{\rtf1\ansi\ansicpg936\cocoartf2761
\cocoatextscaling0\cocoaplatform0{\fonttbl\f0\fswiss\fcharset0 Helvetica;}
{\colortbl;\red255\green255\blue255;}
{\*\expandedcolortbl;;}
\paperw11900\paperh16840\margl1440\margr1440\vieww11520\viewh8400\viewkind0
\pard\tx720\tx1440\tx2160\tx2880\tx3600\tx4320\tx5040\tx5760\tx6480\tx7200\tx7920\tx8640\pardirnatural\partightenfactor0

\f0\fs24 \cf0 #import <Foundation/Foundation.h>\
#import <ifaddrs.h>\
#import <net/if.h>\
#import <string.h>\
#import <stdlib.h>\
#import <substrate.h>\
\
static int (*orig_getifaddrs)(struct ifaddrs **);\
\
static BOOL isVPNInterface(const char *name) \{\
    if (!name) return NO;\
\
    if (strncmp(name, "utun", 4) == 0) return YES;\
    if (strncmp(name, "ipsec", 5) == 0) return YES;\
    if (strncmp(name, "ppp", 3) == 0) return YES;\
    if (strncmp(name, "tun", 3) == 0) return YES;\
    if (strncmp(name, "tap", 3) == 0) return YES;\
    if (strncmp(name, "wg", 2) == 0) return YES;   // WireGuard\
    if (strncmp(name, "zt", 2) == 0) return YES;   // ZeroTier\
\
    return NO;\
\}\
\
static int hooked_getifaddrs(struct ifaddrs **ifap) \{\
    struct ifaddrs *original = NULL;\
    int result = orig_getifaddrs(&original);\
\
    if (result != 0 || original == NULL) \{\
        *ifap = original;\
        return result;\
    \}\
\
    struct ifaddrs *filtered_head = NULL;\
    struct ifaddrs *filtered_tail = NULL;\
\
    for (struct ifaddrs *ifa = original; ifa != NULL; ifa = ifa->ifa_next) \{\
        if (isVPNInterface(ifa->ifa_name)) \{\
            continue; // \uc0\u36339 \u36807  VPN \u25509 \u21475 \
        \}\
\
        struct ifaddrs *new_node = (struct ifaddrs *)calloc(1, sizeof(struct ifaddrs));\
        if (!new_node) continue;\
\
        new_node->ifa_flags   = ifa->ifa_flags;\
        new_node->ifa_addr    = ifa->ifa_addr;\
        new_node->ifa_netmask = ifa->ifa_netmask;\
        new_node->ifa_dstaddr = ifa->ifa_dstaddr;\
        new_node->ifa_data    = ifa->ifa_data;\
\
        if (ifa->ifa_name) \{\
            new_node->ifa_name = strdup(ifa->ifa_name);\
        \}\
\
        new_node->ifa_next = NULL;\
\
        if (filtered_head == NULL) \{\
            filtered_head = new_node;\
            filtered_tail = new_node;\
        \} else \{\
            filtered_tail->ifa_next = new_node;\
            filtered_tail = new_node;\
        \}\
    \}\
\
    freeifaddrs(original);\
    *ifap = filtered_head;\
    return 0;\
\}\
\
__attribute__((constructor))\
static void initialize(void) \{\
    MSHookFunction((void *)getifaddrs, (void *)hooked_getifaddrs, (void **)&orig_getifaddrs);\
\}}