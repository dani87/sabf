// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// The time namespace and the Time type: an exact instant (seconds since 1970 in UTC, plus
// nanoseconds) and the zone it's shown in. Zones are UTC, a fixed offset (from parsed text like
// "+01:00"), or a zone file read by our own TZif reader: the local zone (TZ, or /etc/localtime)
// and named ones from /usr/share/zoneinfo. musl's localtime code would cost about 28 KB, and
// couldn't give several zones at once. Formatting and parsing use strftime's % codes, written
// here, in English only, as Python's do in the C locale.

#define _XOPEN_SOURCE 700  // readlink, clock_gettime

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include "lang.h"
#include "lexer.h"
#include "utils.h"

#define MIN_SECS (-62135596800LL)  // 0001-01-01T00:00:00Z
#define MAX_SECS 253402300799LL     // 9999-12-31T23:59:59Z
#define ZONE_FILE_MAX (256 * 1024)
#define ZONE_DIR "/usr/share/zoneinfo"

// ---- calendar ----

static int64_t floor_div(int64_t a, int64_t b) {
    return a / b - (a % b != 0 && (a < 0) != (b < 0));
}

// Days since 1970-01-01 of a date in the proleptic Gregorian calendar (Howard Hinnant's algorithms)
static int64_t days_from_civil(int64_t y, int m, int d) {
    y -= m <= 2;
    int64_t era = floor_div(y, 400);
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

void civil_from_days(int64_t days, int *year, int *month, int *day) {
    days += 719468;
    int64_t era = floor_div(days, 146097);
    int64_t doe = days - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    *day = (int)(doy - (153 * mp + 2) / 5 + 1);
    *month = (int)(mp < 10 ? mp + 3 : mp - 9);
    *year = (int)(yoe + era * 400 + (*month <= 2));
}

static bool is_leap(int64_t y) {
    return y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
}

static int days_in_month(int64_t y, int m) {
    static const int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    return m == 2 && is_leap(y) ? 29 : days[m - 1];
}

static int weekday_sunday(int64_t days) {  // 0 = Sunday; 1970-01-01 was a Thursday
    return (int)floor_div(days + 4, 7) * -7 + (int)(days + 4);
}

static const char *const month_names[] = {"January", "February", "March", "April", "May", "June", "July",
                                          "August", "September", "October", "November", "December"};
static const char *const day_names[] = {"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday",
                                        "Saturday"};

// ---- zones ----

// A POSIX TZ rule, like "CET-1CEST,M3.5.0,M10.5.0/3": what a zone file's footer says about times
// after its last transition (and what TZ can hold instead of a zone name)
typedef struct {
    char    kind;  // 'J' (day 1-365, no Feb 29), 'N' (day 0-365) or 'M' (month.week.weekday)
    int     m, w, d;
    int32_t time;  // seconds after local midnight
} RuleDate;

typedef struct {
    int32_t  std_off, dst_off;  // seconds east of UTC
    char     std_abbr[16], dst_abbr[16];
    bool     has_dst;
    RuleDate start, end;
} Rule;

typedef struct {
    int32_t off;
    bool    dst;
    int     abbr;  // offset into chars
} ZoneType;

struct Zone {
    struct Zone *next;
    char        *name;
    int64_t     *times;  // transitions (UTC), ascending
    uint8_t     *types;  // the type in effect from each transition on
    int          count;
    ZoneType    *type;
    int          type_count;
    char        *chars;  // abbreviations
    bool         has_rule;
    Rule         rule;
};

static const char *parse_rule_name(const char *p, char *out, size_t size) {
    size_t n = 0;
    if (*p == '<') {
        for (++p; *p && *p != '>'; ++p)
            if (n + 1 < size) out[n++] = *p;
        if (*p != '>') return NULL;
        ++p;
    } else {
        for (; (*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z'); ++p)
            if (n + 1 < size) out[n++] = *p;
    }
    out[n] = 0;
    return n >= 3 ? p : NULL;
}

// [+-]hh[:mm[:ss]], hours up to 167 (RFC 8536 rule times)
static const char *parse_rule_time(const char *p, int32_t *out) {
    int sign = 1;
    if (*p == '+' || *p == '-') sign = *p++ == '-' ? -1 : 1;
    if (*p < '0' || *p > '9') return NULL;
    int32_t parts[3] = {0, 0, 0};
    for (int i = 0; i < 3; ++i) {
        if (i > 0) {
            if (*p != ':') break;
            ++p;
        }
        if (*p < '0' || *p > '9') return NULL;
        int v = 0;
        while (*p >= '0' && *p <= '9' && v < 1000) v = v * 10 + (*p++ - '0');
        parts[i] = v;
    }
    if (parts[0] > 167 || parts[1] > 59 || parts[2] > 59) return NULL;
    *out = sign * (parts[0] * 3600 + parts[1] * 60 + parts[2]);
    return p;
}

static const char *parse_int(const char *p, int *out, int max) {
    if (*p < '0' || *p > '9') return NULL;
    int v = 0;
    while (*p >= '0' && *p <= '9') {
        v = v * 10 + (*p++ - '0');
        if (v > max) return NULL;
    }
    *out = v;
    return p;
}

static const char *parse_rule_date(const char *p, RuleDate *d) {
    d->time = 7200;
    if (*p == 'M') {
        d->kind = 'M';
        if (!(p = parse_int(p + 1, &d->m, 12)) || *p++ != '.' || !(p = parse_int(p, &d->w, 5)) || *p++ != '.' ||
            !(p = parse_int(p, &d->d, 6)) || d->m < 1 || d->w < 1)
            return NULL;
    } else if (*p == 'J') {
        d->kind = 'J';
        if (!(p = parse_int(p + 1, &d->d, 365)) || d->d < 1) return NULL;
    } else {
        d->kind = 'N';
        if (!(p = parse_int(p, &d->d, 365))) return NULL;
    }
    if (*p == '/' && !(p = parse_rule_time(p + 1, &d->time))) return NULL;
    return p;
}

static bool parse_rule(const char *p, Rule *r) {
    memset(r, 0, sizeof(*r));
    int32_t off;
    if (!(p = parse_rule_name(p, r->std_abbr, sizeof(r->std_abbr))) || !(p = parse_rule_time(p, &off))) return false;
    r->std_off = -off;  // POSIX offsets count west
    if (!*p) return true;
    if (!(p = parse_rule_name(p, r->dst_abbr, sizeof(r->dst_abbr)))) return false;
    r->has_dst = true;
    r->dst_off = r->std_off + 3600;
    if (*p && *p != ',') {
        if (!(p = parse_rule_time(p, &off))) return false;
        r->dst_off = -off;
    }
    if (!*p) p = ",M3.2.0,M11.1.0";  // the US rule, as glibc assumes
    if (*p++ != ',' || !(p = parse_rule_date(p, &r->start)) || *p++ != ',' || !(p = parse_rule_date(p, &r->end)))
        return false;
    return *p == 0;
}

// Local seconds (since 1970) at which a rule date happens in year y
static int64_t rule_date_local(const RuleDate *d, int64_t y) {
    int64_t days;
    if (d->kind == 'J') {
        days = days_from_civil(y, 1, 1) + d->d - 1 + (is_leap(y) && d->d >= 60);
    } else if (d->kind == 'N') {
        days = days_from_civil(y, 1, 1) + d->d;
    } else {
        int64_t first = days_from_civil(y, d->m, 1);
        int day = 1 + (d->d - weekday_sunday(first) + 7) % 7 + (d->w - 1) * 7;
        while (day > days_in_month(y, d->m)) day -= 7;
        days = first + day - 1;
    }
    return days * 86400 + d->time;
}

static const ZoneType *rule_type(const Rule *r, int64_t t, ZoneType *out, const char **abbr) {
    out->off = r->std_off;
    out->dst = false;
    *abbr = r->std_abbr;
    if (!r->has_dst) return out;
    int year, month, day;
    civil_from_days(floor_div(t + r->std_off, 86400), &year, &month, &day);
    int64_t start = rule_date_local(&r->start, year) - r->std_off;  // starts in standard time
    int64_t end = rule_date_local(&r->end, year) - r->dst_off;      // ends in daylight time
    bool dst = start < end ? t >= start && t < end : !(t >= end && t < start);
    if (dst) {
        out->off = r->dst_off;
        out->dst = true;
        *abbr = r->dst_abbr;
    }
    return out;
}

// The UTC offset in zone z (NULL: the fixed offset) at UTC time t, and its abbreviation (for a
// fixed offset, "UTC+01:00", written into buf)
static int32_t zone_offset(const Zone *z, int32_t fixed, int64_t t, const char **abbr, char buf[16]) {
    if (!z) {
        if (abbr) {
            int a = fixed < 0 ? -fixed : fixed;
            if (fixed == 0) snprintf(buf, 16, "UTC");
            else snprintf(buf, 16, "UTC%c%02d:%02d", fixed < 0 ? '-' : '+', a / 3600 % 100, a / 60 % 60);
            *abbr = buf;
        }
        return fixed;
    }
    const char *a;
    ZoneType tmp;
    const ZoneType *type;
    if (z->has_rule && (z->count == 0 || t >= z->times[z->count - 1])) {
        type = rule_type(&z->rule, t, &tmp, &a);
    } else if (z->count == 0 || t < z->times[0]) {
        type = &z->type[0];
        a = z->chars + type->abbr;
    } else {
        int lo = 0, hi = z->count - 1;  // the last transition at or before t
        while (lo < hi) {
            int mid = (lo + hi + 1) / 2;
            if (z->times[mid] <= t) lo = mid;
            else hi = mid - 1;
        }
        type = &z->type[z->types[lo]];
        a = z->chars + type->abbr;
    }
    if (abbr) *abbr = a;
    return type->off;
}

// The UTC time of a local time. As Python does (fold=0), an ambiguous time (when clocks go back)
// is the earlier one, and a time skipped when clocks go forward uses the offset from before.
static int64_t local_to_utc(const Zone *z, int32_t fixed, int64_t local) {
    if (!z) return local - fixed;
    int32_t candidates[3] = {zone_offset(z, 0, local - 86400, NULL, NULL), zone_offset(z, 0, local, NULL, NULL),
                             zone_offset(z, 0, local + 86400, NULL, NULL)};
    bool found = false;
    int64_t best = 0;
    for (int i = 0; i < 3; ++i) {
        int64_t u = local - candidates[i];
        if (zone_offset(z, 0, u, NULL, NULL) == candidates[i] && (!found || u < best)) {
            best = u;
            found = true;
        }
    }
    return found ? best : local - candidates[0];
}

static uint32_t be32(const unsigned char *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static int64_t be64(const unsigned char *p) {
    return (int64_t)((uint64_t)be32(p) << 32 | be32(p + 4));
}

// Reads a TZif file (RFC 8536) into a new zone, or returns NULL if it can't be read or isn't one
static Zone *read_zone_file(SabfState *S, const char *path, const char *name, int line) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    unsigned char *data = malloc(ZONE_FILE_MAX);
    if (!data) {
        close(fd);
        sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    }
    size_t len = 0;
    ssize_t n;
    while (len < ZONE_FILE_MAX && (n = read(fd, data + len, ZONE_FILE_MAX - len)) != 0) {
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        len += (size_t)n;
    }
    close(fd);

    Zone *z = NULL;
    const unsigned char *p = data, *end = data + len;
    if (len < 44 || memcmp(p, "TZif", 4) != 0) goto done;
    int width = 4;
    uint32_t c[6];
    for (int i = 0; i < 6; ++i) c[i] = be32(p + 20 + 4 * i);  // isut isstd leap time type char counts
    if (p[4] >= '2') {  // skip the 32-bit data to the 64-bit header
        size_t skip = (size_t)c[3] * 5 + (size_t)c[4] * 6 + c[5] + (size_t)c[2] * 8 + c[1] + c[0];
        if (c[3] > 1000000 || c[4] > 256 || skip > (size_t)(end - p) - 44) goto done;
        p += 44 + skip;
        if (end - p < 44 || memcmp(p, "TZif", 4) != 0) goto done;
        for (int i = 0; i < 6; ++i) c[i] = be32(p + 20 + 4 * i);
        width = 8;
    }
    uint32_t times = c[3], types = c[4], chars = c[5];
    if (times > 1000000 || types == 0 || types > 256 || chars > 4096) goto done;
    size_t body = (size_t)times * (width + 1) + types * 6 + chars + (size_t)c[2] * (width + 4) + c[1] + c[0];
    if ((size_t)(end - p) - 44 < body) goto done;
    p += 44;

    size_t name_len = strlen(name);
    size_t size = sizeof(Zone) + sizeof(int64_t) * times + times + sizeof(ZoneType) * types + chars + 1 + name_len + 1;
    z = calloc(1, size);
    if (!z) {
        free(data);
        sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    }
    z->times = (int64_t *)(z + 1);
    z->type = (ZoneType *)(z->times + times);
    z->types = (uint8_t *)(z->type + types);
    z->chars = (char *)(z->types + times);
    z->name = z->chars + chars + 1;
    memcpy(z->name, name, name_len + 1);
    z->count = (int)times;
    z->type_count = (int)types;
    for (uint32_t i = 0; i < times; ++i, p += width) z->times[i] = width == 8 ? be64(p) : (int32_t)be32(p);
    for (uint32_t i = 0; i < times; ++i) {
        z->types[i] = *p++;
        if (z->types[i] >= types || (i > 0 && z->times[i] <= z->times[i - 1])) goto bad;
    }
    for (uint32_t i = 0; i < types; ++i, p += 6) {
        z->type[i].off = (int32_t)be32(p);
        z->type[i].dst = p[4] != 0;
        z->type[i].abbr = p[5];
        if (chars ? p[5] >= chars : p[5] != 0) goto bad;  // no abbreviations: only the empty one at 0
        if (z->type[i].off < -25 * 3600 || z->type[i].off > 26 * 3600) goto bad;
    }
    memcpy(z->chars, p, chars);
    z->chars[chars] = 0;
    p += chars + (size_t)c[2] * (width + 4) + c[1] + c[0];
    if (width == 8 && p < end && *p == '\n') {  // the footer: a TZ rule for times after the last transition
        const unsigned char *nl = memchr(p + 1, '\n', (size_t)(end - p - 1));
        char rule[128];
        if (nl && nl > p + 1 && (size_t)(nl - p - 1) < sizeof(rule)) {
            memcpy(rule, p + 1, (size_t)(nl - p - 1));
            rule[nl - p - 1] = 0;
            z->has_rule = parse_rule(rule, &z->rule);
        }
    }
    goto done;
bad:
    free(z);
    z = NULL;
done:
    free(data);
    if (z) {
        z->next = S->zones;
        S->zones = z;
    }
    return z;
}

static Zone *rule_zone(SabfState *S, const char *text, int line) {
    Rule r;
    if (!parse_rule(text, &r)) return NULL;
    size_t name_len = strlen(text);
    Zone *z = calloc(1, sizeof(Zone) + sizeof(ZoneType) + name_len + 1);
    if (!z) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    z->type = (ZoneType *)(z + 1);
    z->type[0].off = r.std_off;
    z->chars = r.std_abbr;
    z->name = (char *)(z->type + 1);
    memcpy(z->name, text, name_len + 1);
    z->type_count = 1;
    z->has_rule = true;
    z->rule = r;
    z->chars = z->rule.std_abbr;
    z->next = S->zones;
    S->zones = z;
    return z;
}

static bool is_utc_name(const char *name) {
    static const char *const names[] = {"UTC", "Etc/UTC", "GMT", "Etc/GMT", "Z", "Zulu", "UCT", "Universal"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
        if (strcmp(name, names[i]) == 0) return true;
    return false;
}

// A zone by IANA name, from TZDIR or /usr/share/zoneinfo (loaded once). *utc is set for UTC, which
// works without zone files. Returns NULL with *utc false if there's no such zone.
static Zone *find_zone(SabfState *S, const char *name, bool *utc, int line) {
    *utc = is_utc_name(name);
    if (*utc) return NULL;
    for (Zone *z = S->zones; z; z = z->next)
        if (strcmp(z->name, name) == 0) return z;
    // Only names that stay inside the zone directory
    bool ok = name[0] && name[0] != '/' && strlen(name) < 200;
    for (const char *p = name; *p && ok; ++p)
        ok = (*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || strchr("/_+-.", *p);
    if (ok && (strstr(name, "..") || strstr(name, "//"))) ok = false;
    if (ok) {
        const char *dir = getenv("TZDIR");
        char path[512];
        snprintf(path, sizeof(path), "%s/%s", dir && *dir ? dir : ZONE_DIR, name);
        Zone *z = read_zone_file(S, path, name, line);
        if (z) return z;
    }
    return NULL;
}

// The local zone: TZ (a zone name, a path, or a POSIX rule), else /etc/localtime, else UTC (NULL)
static Zone *local_zone(SabfState *S, int line) {
    if (S->local_zone_loaded) return S->local_zone;
    S->local_zone_loaded = true;  // set first: a failure below leaves UTC
    const char *tz = getenv("TZ");
    Zone *z = NULL;
    if (!tz) {
        char target[256];
        ssize_t n = readlink("/etc/localtime", target, sizeof(target) - 1);
        const char *name = "localtime";
        if (n > 0) {
            target[n] = 0;
            const char *zi = strstr(target, "zoneinfo/");
            if (zi) name = zi + 9;
        }
        z = read_zone_file(S, "/etc/localtime", name, line);
    } else if (*tz) {
        if (*tz == ':') tz++;
        bool utc;
        if (*tz == '/') z = read_zone_file(S, tz, tz, line);
        else if (!(z = find_zone(S, tz, &utc, line)) && !utc) z = rule_zone(S, tz, line);
    }
    S->local_zone = z;
    return z;
}

// ---- Time values ----

static Value new_time(SabfState *S, int64_t sec, int64_t nsec, Zone *zone, int32_t fixed, int line) {
    sec += floor_div(nsec, 1000000000);
    nsec -= floor_div(nsec, 1000000000) * 1000000000;
    if (sec < MIN_SECS || sec > MAX_SECS) sabf_raise(S, ERR_OVERFLOW, line, "Time out of range (years 1 to 9999)");
    // The local time must be in range too, as Python's: offsets stay under 7 days (POSIX rules allow 167 hours),
    // so only times that close to either end can leave it
    if (!FAST(sec > MIN_SECS + 7 * 86400 && sec < MAX_SECS - 7 * 86400)) {
        int64_t local = sec + zone_offset(zone, fixed, sec, NULL, NULL);
        if (local < MIN_SECS || local > MAX_SECS)
            sabf_raise(S, ERR_OVERFLOW, line, "Time out of range (years 1 to 9999)");
    }
    ObjTime *t = (ObjTime *)alloc_obj(S, sizeof(ObjTime), VAL_TIME);
    t->sec = sec;
    t->nsec = (int32_t)nsec;
    t->zone = zone;
    t->fixed = fixed;
    Value v;
    v.type = VAL_TIME;
    v.as.obj = &t->obj;
    return v;
}

// For parallel(): a worker sends its zone by name (a zone it loaded itself isn't in this process), plus the
// offset at that moment in *fixed, used if the zone can't be found by its name again
void time_parts(SabfState *S, Value v, int64_t *sec, int32_t *nsec, int32_t *fixed, const char **zone, bool *local) {
    ObjTime *t = AS_TIME(v);
    char buf[16];
    *sec = t->sec;
    *nsec = t->nsec;
    *fixed = zone_offset(t->zone, t->fixed, t->sec, NULL, buf);
    *zone = t->zone ? t->zone->name : NULL;
    *local = t->zone && S->local_zone_loaded && t->zone == S->local_zone;
}

Value time_from_parts(SabfState *S, int64_t sec, int32_t nsec, int32_t fixed, const char *zone, bool local, int line) {
    Zone *z = NULL;
    bool utc = false;
    if (local) z = local_zone(S, line);
    else if (zone && !(z = find_zone(S, zone, &utc, line)) && !utc) z = rule_zone(S, zone, line);
    return new_time(S, sec, nsec, z, z || utc ? 0 : fixed, line);
}

Value time_from_unix(SabfState *S, int64_t sec, int64_t nsec, int line) {
    return new_time(S, sec, nsec, local_zone(S, line), 0, line);
}

typedef struct {
    int64_t     days;  // local date, as days since 1970
    int         year, month, day, hour, minute, second, nsec;
    int         wday;  // 0 = Sunday
    int         yday;  // 0-based
    int32_t     offset;
    const char *abbr;
    char        buf[16];  // abbr for a fixed offset
} Civil;

static void breakdown(const ObjTime *t, Civil *c) {
    c->offset = zone_offset(t->zone, t->fixed, t->sec, &c->abbr, c->buf);
    int64_t local = t->sec + c->offset;
    c->days = floor_div(local, 86400);
    int rest = (int)(local - c->days * 86400);
    civil_from_days(c->days, &c->year, &c->month, &c->day);
    c->hour = rest / 3600;
    c->minute = rest / 60 % 60;
    c->second = rest % 60;
    c->nsec = t->nsec;
    c->wday = weekday_sunday(c->days);
    c->yday = (int)(c->days - days_from_civil(c->year, 1, 1));
}

static void put(SabfState *S, const char *fmt, ...) SABF_PRINTF(2, 3);
static void put(SabfState *S, const char *fmt, ...) {
    char buf[64];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) scratch_append(S, buf, (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1);
}

static void put_offset(SabfState *S, int32_t off, bool colon) {
    int a = off < 0 ? -off : off;
    put(S, colon ? "%c%02d:%02d" : "%c%02d%02d", off < 0 ? '-' : '+', a / 3600, a / 60 % 60);
    if (a % 60) put(S, colon ? ":%02d" : "%02d", a % 60);
}

// ISO 8601 / RFC 3339: 2026-11-04T09:30:00+01:00, with .123, .123456 or .123456789 when there are
// fractions of a second, and Z for UTC
void format_time(SabfState *S, Value v) {
    ObjTime *t = AS_TIME(v);
    Civil c;
    breakdown(t, &c);
    put(S, "%04d-%02d-%02dT%02d:%02d:%02d", c.year, c.month, c.day, c.hour, c.minute, c.second);
    if (c.nsec) {
        if (c.nsec % 1000000 == 0) put(S, ".%03d", c.nsec / 1000000);
        else if (c.nsec % 1000 == 0) put(S, ".%06d", c.nsec / 1000);
        else put(S, ".%09d", c.nsec);
    }
    if (!t->zone && t->fixed == 0) scratch_append(S, "Z", 1);
    else put_offset(S, c.offset, true);
}

static void iso_week(const Civil *c, int *year, int *week) {
    int wday = (c->wday + 6) % 7 + 1;  // Monday 1 .. Sunday 7
    int w = (c->yday + 1 - wday + 10) / 7;
    int y = c->year;
    if (w < 1) {
        y--;
        int jan1 = (wday - c->yday - 1 + 7 * 60) % 7;  // weekday (0 = Monday) of Jan 1 this year
        int prev_jan1 = (jan1 - (is_leap(y) ? 366 : 365) % 7 + 7) % 7;
        w = prev_jan1 == 3 || (prev_jan1 == 2 && is_leap(y)) ? 53 : 52;
    } else if (w == 53) {
        int jan1 = (wday - c->yday - 1 + 7 * 60) % 7;
        if (!(jan1 == 3 || (jan1 == 2 && is_leap(y)))) {
            w = 1;
            y++;
        }
    }
    *year = y;
    *week = w;
}

// Checks a strftime format without a time; returns NULL or what's wrong
static const char *const valid_codes = "aAbBcdDefFGHIjmMpRsSTuUVwWxXyYzZ%";

const char *time_format_error(const char *fmt, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (fmt[i] != '%') continue;
        if (++i == len) return "it ends with a lone '%'";
        if (fmt[i] == ':' && i + 1 < len && fmt[i + 1] == 'z') {
            i++;
            continue;
        }
        if (!strchr(valid_codes, fmt[i]) || !fmt[i]) return "unknown % code";
    }
    return NULL;
}

static void format_codes(SabfState *S, const Civil *c, const ObjTime *t, const char *fmt, size_t len, int line) {
    for (size_t i = 0; i < len; ++i) {
        if (fmt[i] != '%') {
            scratch_append(S, fmt + i, 1);
            continue;
        }
        if (++i == len) sabf_raise(S, ERR_VALUE, line, "Time format ends with a lone '%%'");
        int hour12 = c->hour % 12 ? c->hour % 12 : 12;
        switch (fmt[i]) {
            case 'a': put(S, "%.3s", day_names[c->wday]); break;
            case 'A': put(S, "%s", day_names[c->wday]); break;
            case 'b': put(S, "%.3s", month_names[c->month - 1]); break;
            case 'B': put(S, "%s", month_names[c->month - 1]); break;
            case 'c': format_codes(S, c, t, "%a %b %e %H:%M:%S %Y", 20, line); break;
            case 'd': put(S, "%02d", c->day); break;
            case 'D': format_codes(S, c, t, "%m/%d/%y", 8, line); break;
            case 'e': put(S, "%2d", c->day); break;
            case 'f': put(S, "%06d", c->nsec / 1000); break;
            case 'F': put(S, "%04d-%02d-%02d", c->year, c->month, c->day); break;
            case 'G':
            case 'V': {
                int y, w;
                iso_week(c, &y, &w);
                if (fmt[i] == 'G') put(S, "%04d", y);
                else put(S, "%02d", w);
                break;
            }
            case 'H': put(S, "%02d", c->hour); break;
            case 'I': put(S, "%02d", hour12); break;
            case 'j': put(S, "%03d", c->yday + 1); break;
            case 'm': put(S, "%02d", c->month); break;
            case 'M': put(S, "%02d", c->minute); break;
            case 'p': put(S, "%s", c->hour < 12 ? "AM" : "PM"); break;
            case 'R': put(S, "%02d:%02d", c->hour, c->minute); break;
            case 's': put(S, "%lld", (long long)t->sec); break;
            case 'S': put(S, "%02d", c->second); break;
            case 'T': put(S, "%02d:%02d:%02d", c->hour, c->minute, c->second); break;
            case 'u': put(S, "%d", c->wday ? c->wday : 7); break;
            case 'U': put(S, "%02d", (c->yday + 7 - c->wday) / 7); break;
            case 'w': put(S, "%d", c->wday); break;
            case 'W': put(S, "%02d", (c->yday + 7 - (c->wday + 6) % 7) / 7); break;
            case 'x': format_codes(S, c, t, "%m/%d/%y", 8, line); break;
            case 'X': format_codes(S, c, t, "%H:%M:%S", 8, line); break;
            case 'y': put(S, "%02d", c->year % 100); break;
            case 'Y': put(S, "%04d", c->year); break;
            case 'z': put_offset(S, c->offset, false); break;
            case ':':
                if (i + 1 < len && fmt[i + 1] == 'z') {
                    put_offset(S, c->offset, true);
                    i++;
                    break;
                }
                sabf_raise(S, ERR_VALUE, line, "Unknown time format code '%%:'");
            case 'Z': scratch_append(S, c->abbr, strlen(c->abbr)); break;  // a TZif one may be longer than put's buf
            case '%': scratch_append(S, "%", 1); break;
            default:
                sabf_raise(S, ERR_VALUE, line, "Unknown time format code '%%%c'", fmt[i]);
        }
    }
}

// t.format(fmt) and f"{t:fmt}": appends to the scratch buffer
void time_strftime(SabfState *S, Value v, const char *fmt, size_t len, int line) {
    Civil c;
    breakdown(AS_TIME(v), &c);
    format_codes(S, &c, AS_TIME(v), fmt, len, line);
}

// ---- parsing ----

typedef struct {
    int     year, month, day, hour, minute, second, nsec, yday;  // yday 0 if not given
    int     pm;  // -1 if no %p, else 0 / 1
    bool    twelve;  // the hour came from %I: %p decides AM / PM (AM without one), as Python
    bool    has_offset;
    int32_t offset;
    bool    keep_offset;  // replace(): keep this offset if it's still valid (the second 01:30 when clocks go back)
    int32_t old_offset;
} Fields;

static bool digits(const char **p, int min, int max, int *out) {
    int n = 0, v = 0;
    while (n < max && **p >= '0' && **p <= '9') {
        v = v * 10 + (*(*p)++ - '0');
        n++;
    }
    *out = v;
    return n >= min;
}

// %d, %H and %I: one or two digits, or a space and one digit (" 7"), as Python
static bool digits_or_space(const char **p, int *out) {
    if (**p == ' ' && (*p)[1] >= '0' && (*p)[1] <= '9') {
        *out = (*p)[1] - '0';
        *p += 2;
        return true;
    }
    return digits(p, 1, 2, out);
}

static bool parse_offset(const char **p, int32_t *out) {
    if (**p == 'Z' || **p == 'z') {
        (*p)++;
        *out = 0;
        return true;
    }
    if (**p != '+' && **p != '-') return false;
    int sign = *(*p)++ == '-' ? -1 : 1, h, m = 0, s = 0;
    if (!digits(p, 2, 2, &h)) return false;
    bool colon = **p == ':';
    if (colon) (*p)++;
    if (**p >= '0' && **p <= '9') {
        if (!digits(p, 2, 2, &m)) return false;
        if ((colon ? **p == ':' : (**p >= '0' && **p <= '9'))) {
            if (colon) (*p)++;
            if (!digits(p, 2, 2, &s)) return false;
        }
    } else if (colon) {
        return false;
    }
    if (h > 23 || m > 59 || s > 59) return false;
    *out = sign * (h * 3600 + m * 60 + s);
    return true;
}

static bool fraction(const char **p, int *nsec) {
    int n = 0, v = 0;
    while (**p >= '0' && **p <= '9') {
        if (n < 9) {
            v = v * 10 + (**p - '0');
            n++;
        }
        (*p)++;
    }
    if (n == 0) return false;
    while (n++ < 9) v *= 10;
    *nsec = v;
    return true;
}

// Matches one of names (full, or its first three letters), ignoring case; returns its index or -1
static int match_name(const char **p, const char *const *names, int count) {
    for (int i = 0; i < count; ++i) {
        size_t full = strlen(names[i]);
        if (strncasecmp(*p, names[i], full) == 0) {
            *p += full;
            return i;
        }
    }
    for (int i = 0; i < count; ++i) {
        if (strncasecmp(*p, names[i], 3) == 0) {
            *p += 3;
            return i;
        }
    }
    return -1;
}

static bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

// strptime: Python's rules (whitespace in the format matches one or more spaces, letters match
// ignoring case, the whole text must be used)
// end: the text's end; a NUL in the format matches only a NUL in the text, not the one after it
static bool parse_codes(const char **pp, const char *end, const char *fmt, size_t len, Fields *f,
                        const char **unsupported) {
    const char *p = *pp;
    for (size_t i = 0; i < len; ++i) {
        char ch = fmt[i];
        if (is_space(ch)) {  // a run of whitespace matches one or more spaces
            while (i + 1 < len && is_space(fmt[i + 1])) i++;
            if (!is_space(*p)) return false;
            while (is_space(*p)) p++;
            continue;
        }
        if (ch != '%') {
            if (p == end || tolower((unsigned char)*p) != tolower((unsigned char)ch)) return false;
            p++;
            continue;
        }
        if (++i == len) return false;
        int v;
        switch (fmt[i]) {
            case 'd':
            case 'e':  // fields out of range don't match, as Python (%j would otherwise hide a day 0)
                if (!digits_or_space(&p, &f->day) || f->day < 1 || f->day > 31) return false;
                break;
            case 'm':
                if (!digits(&p, 1, 2, &f->month) || f->month < 1 || f->month > 12) return false;
                break;
            case 'Y': if (!digits(&p, 4, 4, &f->year)) return false; break;
            case 'y':
                if (!digits(&p, 2, 2, &v)) return false;
                f->year = v < 69 ? 2000 + v : 1900 + v;  // as POSIX and Python
                break;
            case 'H':  // the later of %H and %I counts, as Python
            case 'I':
                if (!digits_or_space(&p, &f->hour) || f->hour > (fmt[i] == 'I' ? 12 : 23) ||
                    (fmt[i] == 'I' && f->hour < 1))
                    return false;
                f->twelve = fmt[i] == 'I';
                break;
            case 'M': if (!digits(&p, 1, 2, &f->minute) || f->minute > 59) return false; break;
            case 'S': if (!digits(&p, 1, 2, &f->second) || f->second > 61) return false; break;
            case 'f': if (!fraction(&p, &f->nsec)) return false; break;
            case 'j':
                if (!digits(&p, 1, 3, &f->yday) || f->yday < 1) return false;
                break;
            case 'b':
            case 'B':
                if ((v = match_name(&p, month_names, 12)) < 0) return false;
                f->month = v + 1;
                break;
            case 'a':
            case 'A':
                if (match_name(&p, day_names, 7) < 0) return false;
                break;
            case 'w':
            case 'u':
                if (!digits(&p, 1, 1, &v)) return false;
                break;
            case 'p':
                if (strncasecmp(p, "AM", 2) == 0) f->pm = 0;
                else if (strncasecmp(p, "PM", 2) == 0) f->pm = 1;
                else return false;
                p += 2;
                break;
            case 'z':
                if (!parse_offset(&p, &f->offset)) return false;
                f->has_offset = true;
                break;
            case ':':
                if (i + 1 >= len || fmt[i + 1] != 'z' || !parse_offset(&p, &f->offset)) return false;
                f->has_offset = true;
                i++;
                break;
            case 'Z':
                if (strncasecmp(p, "UTC", 3) == 0 || strncasecmp(p, "GMT", 3) == 0) p += 3;
                else if (*p == 'Z' || *p == 'z') p++;
                else return false;
                f->has_offset = true;
                f->offset = 0;
                break;
            case 'T': if (!parse_codes(&p, end, "%H:%M:%S", 8, f, unsupported)) return false; break;
            case 'R': if (!parse_codes(&p, end, "%H:%M", 5, f, unsupported)) return false; break;
            case 'F': if (!parse_codes(&p, end, "%Y-%m-%d", 8, f, unsupported)) return false; break;
            case 'D':
            case 'x': if (!parse_codes(&p, end, "%m/%d/%y", 8, f, unsupported)) return false; break;
            case 'X': if (!parse_codes(&p, end, "%H:%M:%S", 8, f, unsupported)) return false; break;
            case 'c': if (!parse_codes(&p, end, "%a %b %d %H:%M:%S %Y", 20, f, unsupported)) return false; break;
            case '%':
                if (*p++ != '%') return false;
                break;
            default:
                *unsupported = fmt + i;
                return false;
        }
    }
    *pp = p;
    return true;
}

// ISO 8601 / RFC 3339: 2026-11-04, 2026-11-04T09:30, 2026-11-04 09:30:00.5+01:00, ...Z
static bool parse_iso(const char *p, Fields *f) {
    if (!digits(&p, 4, 4, &f->year) || *p++ != '-' || !digits(&p, 2, 2, &f->month) || *p++ != '-' ||
        !digits(&p, 2, 2, &f->day))
        return false;
    if (!*p) return true;
    if (*p != 'T' && *p != 't' && *p != ' ') return false;
    p++;
    if (!digits(&p, 2, 2, &f->hour) || *p++ != ':' || !digits(&p, 2, 2, &f->minute)) return false;
    if (*p == ':') {
        p++;
        if (!digits(&p, 2, 2, &f->second)) return false;
        if ((*p == '.' || *p == ',') && (p++, !fraction(&p, &f->nsec))) return false;
    }
    if (*p) {
        if (!parse_offset(&p, &f->offset)) return false;
        f->has_offset = true;
    }
    return *p == 0;
}

static Zone *zone_arg(SabfState *S, const char *fname, Value v, int32_t *fixed, int line);

// A Time from local fields in a zone (or the fixed offset)
static Value make_local(SabfState *S, const Fields *f, Zone *zone, int32_t fixed, int line) {
    if (f->month < 1 || f->month > 12) sabf_raise(S, ERR_VALUE, line, "Month must be 1 to 12, not %d", f->month);
    if (f->year < 1 || f->year > 9999) sabf_raise(S, ERR_VALUE, line, "Year must be 1 to 9999, not %d", f->year);
    int dim = days_in_month(f->year, f->month);
    if (f->day < 1 || f->day > dim)
        sabf_raise(S, ERR_VALUE, line, "Day must be 1 to %d for %04d-%02d, not %d", dim, f->year, f->month, f->day);
    if (f->hour < 0 || f->hour > 23) sabf_raise(S, ERR_VALUE, line, "Hour must be 0 to 23, not %d", f->hour);
    if (f->minute < 0 || f->minute > 59) sabf_raise(S, ERR_VALUE, line, "Minute must be 0 to 59, not %d", f->minute);
    if (f->second < 0 || f->second > 59) sabf_raise(S, ERR_VALUE, line, "Second must be 0 to 59, not %d", f->second);
    int64_t local = days_from_civil(f->year, f->month, f->day) * 86400 + f->hour * 3600 + f->minute * 60 + f->second;
    int64_t utc = local_to_utc(zone, fixed, local);
    if (f->keep_offset && zone && zone_offset(zone, 0, local - f->old_offset, NULL, NULL) == f->old_offset)
        utc = local - f->old_offset;
    return new_time(S, utc, f->nsec, zone, fixed, line);
}

// ---- the time namespace ----

static Value time_now(SabfState *S, int argc, Value *args, int line) {
    (void)args;
    expect_argc(S, "time.now", argc, 0, 0, line);
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return new_time(S, ts.tv_sec, ts.tv_nsec, local_zone(S, line), 0, line);
}

static Value time_utcnow(SabfState *S, int argc, Value *args, int line) {
    (void)args;
    expect_argc(S, "time.utcnow", argc, 0, 0, line);
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return new_time(S, ts.tv_sec, ts.tv_nsec, NULL, 0, line);
}

double monotonic_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
}

static Value time_monotonic(SabfState *S, int argc, Value *args, int line) {
    (void)args;
    expect_argc(S, "time.monotonic", argc, 0, 0, line);
    return make_float(monotonic_seconds());
}

// seconds (int or float) as whole seconds and nanoseconds
static void split_seconds(SabfState *S, const char *fname, Value v, int64_t *sec, int64_t *nsec, int line) {
    if (v.type == VAL_INT || v.type == VAL_BOOL) {
        *sec = v.as.i;
        *nsec = 0;
        return;
    }
    if (v.type != VAL_FLOAT) sabf_raise(S, ERR_TYPE, line, "%s needs a number of seconds, not %s", fname,
                                        value_type_to_string(v.type));
    double x = v.as.f;
    if (!(x > -4e11 && x < 4e11)) sabf_raise(S, ERR_OVERFLOW, line, "Time out of range (years 1 to 9999)");
    double whole = floor(x);
    *sec = (int64_t)whole;
    *nsec = (int64_t)llround((x - whole) * 1e9);
}

// time.unix(seconds, zone=nil): the time that many seconds after 1970-01-01T00:00:00Z
static Value time_unix(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "time.unix", argc, 1, 2, line);
    int64_t sec, nsec;
    split_seconds(S, "time.unix()", args[0], &sec, &nsec, line);
    int32_t fixed = 0;
    Zone *zone = zone_arg(S, "time.unix", argc > 1 ? args[1] : make_nil(), &fixed, line);
    return new_time(S, sec, nsec, zone, fixed, line);
}

static int int_field(SabfState *S, const char *fname, const char *what, Value v, int fallback, int line) {
    if (v.type == VAL_NIL) return fallback;
    if (v.type != VAL_INT && v.type != VAL_BOOL)
        sabf_raise(S, ERR_TYPE, line, "%s() %s must be an int, not %s", fname, what, value_type_to_string(v.type));
    if (v.as.i < -100000 || v.as.i > 100000)
        sabf_raise(S, ERR_VALUE, line, "%s() %s is out of range: %lld", fname, what, (long long)v.as.i);
    return (int)v.as.i;
}

// zone= arguments: nil for local, a name ("UTC", "Europe/Berlin"), or a POSIX TZ rule
static Zone *zone_arg(SabfState *S, const char *fname, Value v, int32_t *fixed, int line) {
    *fixed = 0;
    if (v.type == VAL_NIL) return local_zone(S, line);
    if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s() zone must be a string, not %s", fname, value_type_to_string(v.type));
    const char *name = c_text(S, v, fname, "zone", line);
    bool utc;
    Zone *z = find_zone(S, name, &utc, line);
    if (z || utc || (z = rule_zone(S, name, line))) return z;
    const char *dir = getenv("TZDIR");
    sabf_raise(S, ERR_VALUE, line, "Unknown time zone \"%.100s\" (no such file in %s)", name,
               dir && *dir ? dir : ZONE_DIR);
}

// time.at(year, month, day, hour=0, minute=0, second=0, zone=nil): second may be a float
static Value time_at(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "time.at", argc, 3, 7, line);
    Fields f;
    memset(&f, 0, sizeof(f));
    f.year = int_field(S, "time.at", "year", args[0], 0, line);
    f.month = int_field(S, "time.at", "month", args[1], 0, line);
    f.day = int_field(S, "time.at", "day", args[2], 0, line);
    f.hour = int_field(S, "time.at", "hour", argc > 3 ? args[3] : make_nil(), 0, line);
    f.minute = int_field(S, "time.at", "minute", argc > 4 ? args[4] : make_nil(), 0, line);
    if (argc > 5 && args[5].type == VAL_FLOAT) {
        int64_t sec, nsec;
        split_seconds(S, "time.at()", args[5], &sec, &nsec, line);
        if (sec < 0 || sec > 59 || nsec >= 1000000000) sabf_raise(S, ERR_VALUE, line, "Second must be 0 to 59");
        f.second = (int)sec;
        f.nsec = (int)nsec;
    } else {
        f.second = int_field(S, "time.at", "second", argc > 5 ? args[5] : make_nil(), 0, line);
    }
    int32_t fixed;
    Zone *zone = zone_arg(S, "time.at", argc > 6 ? args[6] : make_nil(), &fixed, line);
    return make_local(S, &f, zone, fixed, line);
}

// time.parse(text, format=nil, zone=nil): ISO 8601 without a format; zone is used when the text
// has no offset (nil: local)
static Value time_parse(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "time.parse", argc, 1, 3, line);
    if (args[0].type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "time.parse() needs a string, not %s", value_type_to_string(args[0].type));
    Value fmt = argc > 1 ? args[1] : make_nil();
    if (fmt.type != VAL_NIL && fmt.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "time.parse() format must be a string, not %s", value_type_to_string(fmt.type));
    ObjString *text = AS_STRING(args[0]);
    Fields f;
    memset(&f, 0, sizeof(f));
    f.pm = -1;
    if (fmt.type == VAL_NIL) {
        if (strlen(text->chars) != text->len || !parse_iso(text->chars, &f))
            sabf_raise(S, ERR_VALUE, line, "time.parse(): \"%.100s\" isn't an ISO 8601 time (give a format)", text->chars);
    } else {
        f.year = 1900;
        f.month = f.day = 1;
        ObjString *format = AS_STRING(fmt);
        const char *p = text->chars, *unsupported = NULL;
        bool ok = parse_codes(&p, text->chars + text->len, format->chars, format->len, &f, &unsupported);
        if (unsupported)
            sabf_raise(S, ERR_VALUE, line, "time.parse() can't parse '%%%c'", *unsupported ? *unsupported : ' ');
        if (!ok)
            sabf_raise(S, ERR_VALUE, line, "time.parse(): \"%.100s\" doesn't match the format \"%.100s\"", text->chars,
                       format->chars);
        if ((size_t)(p - text->chars) != text->len)
            sabf_raise(S, ERR_VALUE, line, "time.parse(): text left over after the format: \"%.100s\"", p);
        if (f.twelve) f.hour = f.hour % 12 + (f.pm == 1 ? 12 : 0);  // %p without %I is ignored, as Python
        if (f.yday) {
            int max = is_leap(f.year) ? 366 : 365;
            if (f.yday > max) sabf_raise(S, ERR_VALUE, line, "Day of the year must be 1 to %d", max);
            civil_from_days(days_from_civil(f.year, 1, 1) + f.yday - 1, &f.year, &f.month, &f.day);
        }
    }
    if (f.has_offset) return make_local(S, &f, NULL, f.offset, line);
    int32_t fixed;
    Zone *zone = zone_arg(S, "time.parse", argc > 2 ? args[2] : make_nil(), &fixed, line);
    return make_local(S, &f, zone, fixed, line);
}

void define_time(SabfState *S) {
    static const char *const unix_params[] = {NULL, "zone"};
    static const char *const at_params[] = {"year", "month", "day", "hour", "minute", "second", "zone"};
    static const char *const parse_params[] = {NULL, "format", "zone"};
    static const BuiltinSpec specs[] = {
        {"now", time_now, NULL, 0, false},
        {"utcnow", time_utcnow, NULL, 0, false},
        {"unix", time_unix, unix_params, 2, false},
        {"at", time_at, at_params, 7, false},
        {"parse", time_parse, parse_params, 3, false},
        {"monotonic", time_monotonic, NULL, 0, false},
    };
    define_namespace(S, "time", specs, (int)(sizeof(specs) / sizeof(specs[0])), NULL, 0);
}

void time_free(SabfState *S) {
    while (S->zones) {
        Zone *next = S->zones->next;
        free(S->zones);
        S->zones = next;
    }
    S->local_zone = NULL;
}

// ---- attributes, methods, operators ----

bool time_attribute(SabfState *S, Value v, const char *name, Value *out) {
    ObjTime *t = AS_TIME(v);
    if (strcmp(name, "unix") == 0) {
        *out = make_float((double)t->sec + t->nsec / 1e9);
        return true;
    }
    if (strcmp(name, "zone") == 0) {
        const char *z = t->zone ? t->zone->name : NULL;
        char buf[16];
        if (!z) zone_offset(NULL, t->fixed, t->sec, &z, buf);
        *out = make_string(S, z, strlen(z));
        return true;
    }
    Civil c;
    breakdown(t, &c);
    int64_t n;
    if (strcmp(name, "year") == 0) n = c.year;
    else if (strcmp(name, "month") == 0) n = c.month;
    else if (strcmp(name, "day") == 0) n = c.day;
    else if (strcmp(name, "hour") == 0) n = c.hour;
    else if (strcmp(name, "minute") == 0) n = c.minute;
    else if (strcmp(name, "second") == 0) n = c.second;
    else if (strcmp(name, "nanosecond") == 0) n = c.nsec;
    else if (strcmp(name, "weekday") == 0) n = (c.wday + 6) % 7;  // Monday 0, as in Python
    else if (strcmp(name, "yearday") == 0) n = c.yday + 1;
    else if (strcmp(name, "offset") == 0) n = c.offset;
    else return false;
    *out = make_int(n);
    return true;
}

static Value with_zone(SabfState *S, ObjTime *t, Zone *zone, int32_t fixed, int line) {
    return new_time(S, t->sec, t->nsec, zone, fixed, line);
}

Value call_time_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                       const char *const *kwnames, int kwcount, int line) {
    ObjTime *t = AS_TIME(target);
    if (strcmp(name, "replace") == 0) {
        static const char *const names[] = {"year", "month", "day", "hour", "minute", "second", "nanosecond"};
        bind_keywords(S, name, names, 7, true, args, argc, kwnames, kwcount, line);
        expect_argc(S, "replace", argc, 0, 0, line);
        Civil c;
        breakdown(t, &c);
        Fields f;
        memset(&f, 0, sizeof(f));
        f.keep_offset = true;
        f.old_offset = c.offset;
        f.year = int_field(S, "replace", "year", args[0], c.year, line);
        f.month = int_field(S, "replace", "month", args[1], c.month, line);
        f.day = int_field(S, "replace", "day", args[2], c.day, line);
        f.hour = int_field(S, "replace", "hour", args[3], c.hour, line);
        f.minute = int_field(S, "replace", "minute", args[4], c.minute, line);
        f.second = int_field(S, "replace", "second", args[5], c.second, line);
        if (args[6].type == VAL_NIL) {
            f.nsec = c.nsec;
        } else {
            if (!int_like(args[6]) || args[6].as.i < 0 || args[6].as.i > 999999999)
                sabf_raise(S, ERR_VALUE, line, "replace() nanosecond must be an int from 0 to 999999999");
            f.nsec = (int)args[6].as.i;
        }
        return make_local(S, &f, t->zone, t->fixed, line);
    }
    if (kwcount > 0 && strcmp(name, "format") != 0)
        sabf_raise(S, ERR_TYPE, line, "%s() takes no keyword arguments", name);
    if (strcmp(name, "format") == 0) {
        static const char *const names[] = {"format"};
        argc = bind_keywords(S, name, names, 1, false, args, argc, kwnames, kwcount, line);
        expect_argc(S, "format", argc, 0, 1, line);
        scratch_reset(S);
        if (argc == 0 || args[0].type == VAL_NIL) {
            format_time(S, target);
        } else {
            if (args[0].type != VAL_STRING)
                sabf_raise(S, ERR_TYPE, line, "format() needs a string, not %s", value_type_to_string(args[0].type));
            time_strftime(S, target, AS_STRING(args[0])->chars, AS_STRING(args[0])->len, line);
        }
        return make_string(S, S->scratch, S->scratch_len);
    }
    if (strcmp(name, "utc") == 0) {
        expect_argc(S, "utc", argc, 0, 0, line);
        return with_zone(S, t, NULL, 0, line);
    }
    if (strcmp(name, "local") == 0) {
        expect_argc(S, "local", argc, 0, 0, line);
        return with_zone(S, t, local_zone(S, line), 0, line);
    }
    if (strcmp(name, "in_zone") == 0) {
        expect_argc(S, "in_zone", argc, 1, 1, line);
        if (args[0].type == VAL_NIL) sabf_raise(S, ERR_TYPE, line, "in_zone() needs a zone name, like \"Europe/Berlin\"");
        int32_t fixed;
        Zone *zone = zone_arg(S, "in_zone", args[0], &fixed, line);
        return with_zone(S, t, zone, fixed, line);
    }
    sabf_raise(S, ERR_ATTRIBUTE, line, "A time has no method '%s'", name);
}

// time + seconds, seconds + time, time - seconds, time - time (seconds, a float). Returns false
// for anything else.
bool time_binary(SabfState *S, int op, Value a, Value b, Value *out, int line) {
    if (a.type != VAL_TIME && b.type != VAL_TIME) return false;
    if (op == TOK_MINUS && a.type == VAL_TIME && b.type == VAL_TIME) {
        ObjTime *x = AS_TIME(a), *y = AS_TIME(b);
        *out = make_float((double)(x->sec - y->sec) + (x->nsec - y->nsec) / 1e9);
        return true;
    }
    bool add = op == TOK_PLUS;
    if ((op != TOK_PLUS && op != TOK_MINUS) || (op == TOK_MINUS && b.type == VAL_TIME) ||
        (a.type == VAL_TIME ? !is_number(b) : !is_number(a)))
        return false;  // the caller reports it
    ObjTime *t = AS_TIME(a.type == VAL_TIME ? a : b);
    int64_t sec, nsec;
    split_seconds(S, "time arithmetic", a.type == VAL_TIME ? b : a, &sec, &nsec, line);
    if (sec > 400000000000LL || sec < -400000000000LL)
        sabf_raise(S, ERR_OVERFLOW, line, "Time out of range (years 1 to 9999)");
    if (!add) {
        sec = -sec;
        nsec = -nsec;
    }
    *out = new_time(S, t->sec + sec, t->nsec + nsec, t->zone, t->fixed, line);
    return true;
}

int time_compare(Value a, Value b) {
    ObjTime *x = AS_TIME(a), *y = AS_TIME(b);
    if (x->sec != y->sec) return x->sec < y->sec ? -1 : 1;
    return (x->nsec > y->nsec) - (x->nsec < y->nsec);
}
