#ifndef MQVPN_LWIP_ARCH_CC_H
#define MQVPN_LWIP_ARCH_CC_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>

/* lwIP integer typedefs — map directly onto stdint.h, no custom sizes. */
typedef uint8_t u8_t;
typedef int8_t s8_t;
typedef uint16_t u16_t;
typedef int16_t s16_t;
typedef uint32_t u32_t;
typedef int32_t s32_t;
typedef uintptr_t mem_ptr_t;

#define U16_F "hu"
#define S16_F "hd"
#define X16_F "hx"
#define U32_F PRIu32
#define S32_F PRId32
#define X32_F PRIx32

/* Only for compilers without __BYTE_ORDER__ (MSVC); every supported target
 * there is little-endian. */
#ifndef BYTE_ORDER
#  define BYTE_ORDER LITTLE_ENDIAN
#endif

/* lwIP's PACK_STRUCT_* defaults do not pack on MSVC; use pragmas so
 * wire-format structs stay byte-exact. */
#if defined(_MSC_VER) && !defined(__clang__)
#  define PACK_STRUCT_BEGIN __pragma(pack(push, 1))
#  define PACK_STRUCT_END   __pragma(pack(pop))
#  define PACK_STRUCT_STRUCT
/* lwip/arch.h typedefs a 32-bit ssize_t when SSIZE_MAX is undefined, which
 * clashes (C2371) with the __int64 ssize_t of xquic and tcp_lane.h. Defining
 * SSIZE_MAX skips it; LWIP_NO_UNISTD_H avoids the missing <unistd.h>. */
#  include <limits.h>
#  ifndef SSIZE_MAX
#    define SSIZE_MAX _I64_MAX
#  endif
#  ifndef LWIP_NO_UNISTD_H
#    define LWIP_NO_UNISTD_H 1
#  endif
#endif

/* LWIP_PLATFORM_DIAG goes to mqvpn's logger; defined in lwip_glue.c so lwIP
 * TUs need not include src/log.h. */
#if defined(__GNUC__)
__attribute__((format(printf, 1, 2)))
#endif
void
mqvpn_lwip_platform_diag(const char *fmt, ...);
#define LWIP_PLATFORM_DIAG(x) mqvpn_lwip_platform_diag x

#define LWIP_PLATFORM_ASSERT(x)                                                          \
    do {                                                                                 \
        mqvpn_lwip_platform_diag("lwIP assertion \"%s\" failed at %s:%d\n", x, __FILE__, \
                                 __LINE__);                                              \
        abort();                                                                         \
    } while (0)

#endif /* MQVPN_LWIP_ARCH_CC_H */
