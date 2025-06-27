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

void list_append(List *lst, Value item) {
    // Check if the current list is full and needs resizing
    if (lst->count == lst->capacity) {
        lst->capacity = lst->capacity ? lst->capacity * 2 : 4;  // Ensure initial capacity
        lst->items = realloc(lst->items, sizeof(Value) * lst->capacity);
        if (!lst->items) {
            fprintf(stderr, "Memory allocation failed during list append\n");
            exit(1);
        }
    }

    // Add the new item to the list and increase the count
    lst->items[lst->count++] = item;
}