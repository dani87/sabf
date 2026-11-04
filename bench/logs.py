import re, sys
path = sys.argv[1]
hits = {}
status = {}
bytes_by_path = {}
slow = 0
for line in open(path):
    line = line.rstrip("\n")
    parts = line.split(" ")
    ip = parts[0]
    hits[ip] = hits.get(ip, 0) + 1
    code = parts[8]
    status[code] = status.get(code, 0) + 1
    m = re.search(r'"(GET|POST|PUT|DELETE) (\S+)', line)
    if m:
        p = m[2].split("?")[0]
        bytes_by_path[p] = bytes_by_path.get(p, 0) + int(parts[9])
    if float(parts[-1]) > 0.5:
        slow += 1
top = sorted(hits.items(), key=lambda kv: kv[1], reverse=True)[:5]
for kv in top:
    print(f"{kv[0]:<16} {kv[1]:>6}")
for kv in sorted(status.items()):
    print(kv[0], kv[1])
print(len(bytes_by_path), slow)
