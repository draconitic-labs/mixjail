"""What left the jail in each run, and what of it nobody asked the proxy for."""
import glob, os
def flows(name):
    return [l.split("|")[1].strip() for l in open(f"results/{name}.txt") if "| mixnet |" in l and " ICMP " not in l]  # the jail pings before it starts
for f in sorted(glob.glob("results/*-direct.txt")):
    n = os.path.basename(f)[:-4]; d = [x for x in flows(n) if not x.startswith("DNS")]
    print(f"{n}: {len(d)} servers" + (": " + ", ".join(d) if len(d) < 6 else ""))
for f in sorted(glob.glob("results/*.log")):
    n = os.path.basename(f)[:-4]; asked = set(); by_address = False
    for l in open(f): p = l.split(); asked |= {p[3].rstrip("."), p[5]}; by_address |= p[2] == "ip"
    # The proxy resolves names at 9.9.9.9 or 8.8.8.8. The jail's own resolver is 1.1.1.1.
    # If a program looks a name up itself and gives the proxy the address, mixjail still shows the name.
    around = [x + (" (or asked for by address)" if by_address and not x.startswith("DNS") else "")
              for x in flows(n) if x not in asked and x not in ("DNS, at 9.9.9.9", "DNS, at 8.8.8.8")]
    print(f"{n}: {len([x for x in flows(n) if not x.startswith('DNS')])} servers, around the proxy: {', '.join(around) or 'nothing'}")
