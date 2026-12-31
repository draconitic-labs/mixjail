"""SOCKS5 proxy for the jail. Resolves names through 9.9.9.9 or 8.8.8.8 itself, so a lookup sent to
the jail's own resolver (1.1.1.1) can only have come from the program under test.
Logs every destination it was asked for: one line each in $1."""
import socket, struct, sys, threading, random, select
log = open(sys.argv[1], "a", buffering=1)
def resolve(name):
    try: return socket.inet_ntoa(socket.inet_pton(socket.AF_INET, name))
    except OSError: pass
    if ":" in name: return None
    q = struct.pack(">HHHHHH", random.randrange(65536), 0x100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0" + b"\0\1\0\1"
    for server in ("9.9.9.9", "8.8.8.8") * 3:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
        s.sendto(q, (server, 53))
        try: r = s.recv(4096)
        except OSError: continue
        i = len(q); n = struct.unpack(">H", r[6:8])[0]
        for _ in range(n):
            while r[i] and r[i] < 192: i += r[i] + 1
            i += 2 if r[i] >= 192 else 1
            t, _, _, l = struct.unpack(">HHIH", r[i:i+10]); i += 10
            if t == 1: return socket.inet_ntoa(r[i:i+4])
            i += l
        return None
def rx(c, n):
    b = b""
    while len(b) < n:
        d = c.recv(n - len(b))
        if not d: raise OSError
        b += d
    return b
def relay(c, o):
    while True:
        for s in select.select([c, o], [], [], 120)[0]:
            d = s.recv(65536)
            if not d: return
            (o if s is c else c).sendall(d)
def socks4a(c, cmd):
    port, ip = struct.unpack(">H", rx(c, 2))[0], socket.inet_ntoa(rx(c, 4))
    def text():
        b = b""
        while (d := rx(c, 1)) != b"\0": b += d
        return b.decode()
    text(); host, kind = (text(), "name") if ip.startswith("0.0.0.") else (ip, "ip")
    ip = ip if kind == "ip" else None if host.endswith(".onion") else resolve(host)
    print("cmd", cmd, kind, host, port, ip, file=log)
    if cmd != 1 or not ip: c.sendall(b"\0\x5b" + b"\0" * 6); return
    o = socket.create_connection((ip, port), 25); c.sendall(b"\0\x5a" + b"\0" * 6); relay(c, o)
def serve(c):
    try:
        v, n = rx(c, 2)
        if v == 4: return socks4a(c, n)
        m = rx(c, n)
        if 0 in m: c.sendall(b"\5\0")
        else:
            c.sendall(b"\5\2"); _, u = rx(c, 2); rx(c, u); rx(c, rx(c, 1)[0]); c.sendall(b"\1\0")
        _, cmd, _, at = rx(c, 4)
        if at == 1: host, kind = socket.inet_ntoa(rx(c, 4)), "ip"
        elif at == 3: host, kind = rx(c, rx(c, 1)[0]).decode(), "name"
        else: host, kind = socket.inet_ntop(socket.AF_INET6, rx(c, 16)), "ip6"
        port = struct.unpack(">H", rx(c, 2))[0]
        ip = host if kind == "ip" else resolve(host) if kind == "name" and not host.endswith(".onion") else None
        print("cmd", cmd, kind, host, port, ip, file=log)
        if cmd != 1 or not ip: c.sendall(b"\5\4\0\1" + b"\0" * 6); return
        o = socket.create_connection((ip, port), 25); c.sendall(b"\5\0\0\1" + b"\0" * 6)
        relay(c, o)
    except OSError: pass
    finally: c.close()
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("127.0.0.1", 9050)); l.listen(64)
while True: threading.Thread(target=serve, args=(l.accept()[0],), daemon=True).start()
