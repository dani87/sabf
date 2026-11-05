# Filtering a log: a few regexes that match only some lines, as grep would, and counts per pattern
import re
import sys

path = sys.argv[1]
patterns = [
    re.compile(r'\d+ "-" "curl/8" 0\.99\d'),
    re.compile(r'/item/3(\d)7\?q=1'),
    re.compile(r'"DELETE (\S+) HTTP/1\.1" 5\d\d'),
    re.compile(r'(?i)post /api/v0/'),
]
counts = [0] * len(patterns)
for line in open(path):
    for i, p in enumerate(patterns):
        if p.search(line):
            counts[i] += 1
print(counts)
