def fib(n):
    if n < 2:
        return n
    return fib(n - 1) + fib(n - 2)

def clamp(x, lo=0, hi=100):
    return lo if x < lo else hi if x > hi else x

def counter():
    n = 0
    def add(k):
        nonlocal n
        n += k
        return n
    return add

print(fib(27))
total = 0
for i in range(300000):
    total += clamp(i % 150 - 20, hi=90)
add = counter()
for i in range(300000):
    add(i % 7)
print(total, add(0))
