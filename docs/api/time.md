# time: dates, times and zones

The `time` namespace makes Time values: a moment in time together with the zone it's shown in. A Time prints in ISO
8601, with its offset from UTC, or `Z` for UTC itself. Times compare by the moment they stand for, whatever their
zones, and adding a number of seconds gives a new Time. Durations are plain numbers of seconds, so the
[units](../language/numbers.md#units-durations-and-sizes) work with them: `t + 2h`, `age > 7d`.

The examples on this page run with `TZ=Europe/Berlin`, so the local zone is Berlin.

```sabf
start = time.at(2026, 12, 6, 14, 30)
deadline = start + 2h
print(start, deadline)
print(deadline - start, deadline > start, start.utc())
print(start.format("%d.%m.%Y %H:%M"), f"{deadline:%H:%M}")
```

```output
2026-12-06T14:30:00+01:00 2026-12-06T16:30:00+01:00
7200.0 true 2026-12-06T13:30:00Z
06.12.2026 14:30 16:30
```

**Zones.** A zone is a name from the tz database, such as `"Europe/Berlin"` or `"America/New_York"`, read from
`/usr/share/zoneinfo` (or `TZDIR`), or `"UTC"`. A POSIX TZ rule such as `"EST5EDT,M3.2.0,M11.1.0"` works too. The
local zone comes from `TZ`, or else `/etc/localtime`, or else it's UTC. An unknown zone is a ValueError.

**Daylight saving time.** A local time that's skipped when the clocks go forward is moved forward by the gap, and a
local time that happens twice when they go back is the first of the two, as in Python.

```sabf
print(time.at(2026, 3, 29, 2, 30), time.at(2026, 10, 25, 2, 30))
```

```output
2026-03-29T03:30:00+02:00 2026-10-25T02:30:00+02:00
```

**Elsewhere.** `json.text()` writes a Time as its ISO text, `fs.stat()` gives a file's `mtime` as a Time, and an
f-string spec with `%` formats a Time: `f"{t:%Y-%m-%d}"`.

Signatures are written as in [Built-in functions](builtins.md): `name=value` can also be given by name.

## Making times

### time.now

`time.now()`

The current time, in the local zone.

```sabf
now = time.now()
print(type(now), now.zone, now.year >= 2026)
```

```output
time Europe/Berlin true
```

### time.utcnow

`time.utcnow()`

The current time, in UTC.

```sabf
print(time.utcnow().zone, time.utcnow() - time.now() < 1)
```

```output
UTC true
```

### time.unix

`time.unix(seconds, zone=nil)`

The Time for a Unix timestamp: seconds since 1970-01-01 UTC, an int or a float. It's shown in the local zone, or in
`zone`. `t.unix` turns a Time back into a timestamp.

```sabf
print(time.unix(0), time.unix(1.5, zone="UTC"), time.unix(1765000000, zone="America/New_York"))
```

```output
1970-01-01T01:00:00+01:00 1970-01-01T00:00:01.500Z 2025-12-06T00:46:40-05:00
```

### time.at

`time.at(year, month, day, hour=0, minute=0, second=0, zone=nil)`

The Time for a date and time of day, in the local zone or in `zone`. Every argument can also be given by name:
`time.at(year=2026, month=12, day=6, hour=9)`. `second` can have a fraction. A date that
doesn't exist, such as February 30th, is a ValueError. Years go from 1 to 9999.

```sabf
print(time.at(2026, 12, 31), time.at(2026, 12, 31, 23, 59, 59.5, zone="UTC"))
print(time.at(2026, 1, 1, 9, zone="Asia/Kolkata"))
time.at(2026, 2, 30)
```

```output
2026-12-31T00:00:00+01:00 2026-12-31T23:59:59.500Z
2026-01-01T09:00:00+05:30
[stderr]
ValueError: Day must be 1 to 28 for 2026-02, not 30 on line 3
[exit 1]
```

### time.parse

`time.parse(text, format=nil, zone=nil)`

The Time that text describes. Without `format`, the text must be ISO 8601: `2026-12-06`, `2026-12-06T14:30:05`,
with a space instead of the `T`, with fractions of a second, and with `Z` or an offset such as `+01:00`. With
`format`, the text must follow it, with the codes of [`t.format()`](#timeformat), as Python's `strptime` does. A
text without an offset is in the local zone, or in `zone`. Text that doesn't fit is a ValueError.

```sabf
print(time.parse("2026-12-06T14:30:05Z"), time.parse("2026-12-06 14:30:05+01:00"))
print(time.parse("06/Dec/2026:14:30:05 +0100", format="%d/%b/%Y:%H:%M:%S %z"))
print(time.parse("2026-12-06", zone="UTC"))
time.parse("yesterday")
```

```output
2026-12-06T14:30:05Z 2026-12-06T14:30:05+01:00
2026-12-06T14:30:05+01:00
2026-12-06T00:00:00Z
[stderr]
ValueError: time.parse(): "yesterday" isn't an ISO 8601 time (give a format) on line 4
[exit 1]
```

### time.monotonic

`time.monotonic()`

Seconds from a clock that only ever goes forward, as a float. Changes to the system clock don't move it, so the
difference between two readings is how long something took. The number itself means nothing.

```sabf
start = time.monotonic()
sleep(50ms)
elapsed = time.monotonic() - start
print(elapsed >= 0.05, elapsed < 1)
```

```output
true true
```

## Time values

A Time has these attributes:

| Attribute | Holds |
|---|---|
| `t.year`, `t.month`, `t.day` | the date, in the Time's zone |
| `t.hour`, `t.minute`, `t.second`, `t.nanosecond` | the time of day |
| `t.weekday` | the day of the week, 0 for Monday to 6 for Sunday |
| `t.yearday` | the day of the year, 1 for January 1st |
| `t.offset` | the offset from UTC in seconds, such as `3600` |
| `t.zone` | the zone's name, such as `"Europe/Berlin"` or `"UTC"` |
| `t.unix` | the Unix timestamp, a float |

Adding or subtracting seconds gives a new Time, and subtracting two Times gives the seconds between them, a float.
`==`, `<` and the other comparisons work across zones.

```sabf
t = time.at(2026, 12, 6, 14, 30, 5)
print(t.weekday, t.yearday, t.offset, t.zone, t.unix)
print(t + 1d, t - 90, (t + 1h) - t, t == t.utc())
```

```output
6 340 3600 Europe/Berlin 1796563805.0
2026-12-07T14:30:05+01:00 2026-12-06T14:28:35+01:00 3600.0 true
```

### Time.format

`t.format(format=nil)`

The Time as text, with strftime codes, or in ISO 8601 without a format. Names of days and months are in English.

| Code | Gives | Code | Gives |
|---|---|---|---|
| `%Y` | 2026 | `%H` | 14 (hour, 00-23) |
| `%m` | 12 | `%I`, `%p` | 02, PM |
| `%d` | 06 | `%M` | 30 |
| `%j` | 340 (day of the year) | `%S` | 05 |
| `%a`, `%A` | Sun, Sunday | `%f` | 000000 (microseconds) |
| `%b`, `%B` | Dec, December | `%z`, `%:z` | +0100, +01:00 |
| `%F` | 2026-12-06 | `%Z` | CET |
| `%T` | 14:30:05 | `%s` | the Unix timestamp |
| `%%` | % | | |

```sabf
t = time.at(2026, 12, 6, 14, 30, 5)
print(t.format())
print(t.format("%a %d %b %Y, %I:%M %p %Z"))
print(t.format("%F %T %:z"), t.format("%s"))
```

```output
2026-12-06T14:30:05+01:00
Sun 06 Dec 2026, 02:30 PM CET
2026-12-06 14:30:05 +01:00 1796563805
```

### Time.replace

`t.replace(year=nil, month=nil, day=nil, hour=nil, minute=nil, second=nil, nanosecond=nil)`

A new Time with some fields changed, in the same zone. The fields can only be given by name. A date that doesn't
exist is a ValueError.

```sabf
t = time.at(2026, 12, 6, 14, 30, 5)
print(t.replace(hour=0, minute=0, second=0), t.replace(year=2027, month=1, day=31))
```

```output
2026-12-06T00:00:00+01:00 2027-01-31T14:30:05+01:00
```

### Time.utc

`t.utc()`

The same moment, shown in UTC.

```sabf
print(time.at(2026, 7, 1, 12).utc())
```

```output
2026-07-01T10:00:00Z
```

### Time.local

`t.local()`

The same moment, shown in the local zone.

```sabf
print(time.parse("2026-12-06T08:00:00-05:00").local())
```

```output
2026-12-06T14:00:00+01:00
```

### Time.in_zone

`t.in_zone(zone)`

The same moment, shown in another zone.

```sabf
meeting = time.at(2026, 12, 7, 16)
for zone in ["America/New_York", "Asia/Kolkata", "UTC"]:
    print(f"{zone:<17}", meeting.in_zone(zone).format("%a %H:%M"))
meeting.in_zone("Mars/Olympus_Mons")
```

```output
America/New_York  Mon 10:00
Asia/Kolkata      Mon 20:30
UTC               Mon 15:00
[stderr]
ValueError: Unknown time zone "Mars/Olympus_Mons" (no such file in ...) on line 4
[exit 1]
```
