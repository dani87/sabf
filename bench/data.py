rows = []
for i in range(200000):
    rows.append({"id": i, "name": f"host-{i % 997}", "load": (i * 7919) % 1000 / 10})
busy = [r for r in rows if r["load"] > 50]
busy.sort(key=lambda r: r["load"])
names = {}
for r in rows:
    names[r["name"]] = names.get(r["name"], 0) + 1
text = ",".join([str(r["id"]) for r in busy[:50000]])
words = text.split(",")
upper = [w.upper() + "!" for w in names.keys()]
print(len(busy), len(names), len(text), len(words), upper[0])
