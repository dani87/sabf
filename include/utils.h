#include <string.h>

void *memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen) {
    if (!needlelen) return (void*)haystack; // trivially match empty needle

    const char *last = (const char *)haystack + haystacklen - needlelen;
    for (const char *p = (const char *)haystack; p <= last; ++p) {
        if (memcmp(p, needle, needlelen) == 0)
            return (void*)p;
    }
    return NULL;
}