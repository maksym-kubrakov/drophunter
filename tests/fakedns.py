"""Фейковий рекурсивний DNS для тестів і демо (там, де справжній DNS недоступний).

Відповідає на NS/A-запити за правилами:
  - FIXED: явні відповіді;
  - зони з WILDCARD_ZONES: будь-яка назва → ALIVE;
  - zzqx-* (випадкові контрольні назви) → NXDOMAIN;
  - решта: детерміновано за хешем назви ≈ 80% ALIVE, 12% NXDOMAIN, 5% SERVFAIL, 3% NO_NS.

Запуск окремо: python tests/fakedns.py 0.0.0.0 5353
"""
import asyncio
import hashlib
import sys

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset

FIXED: dict[str, str] = {
    "google.com": "ALIVE", "wikipedia.org": "ALIVE", "cloudflare.com": "ALIVE", "onet.pl": "ALIVE",
    # для тестів воронки
    "example-drop.pl": "NXDOMAIN", "polskatimesi.pl": "NXDOMAIN", "lowdr-drop.pl": "NXDOMAIN",
    "multi-src.pl": "NXDOMAIN", "satriahoki88.com": "NXDOMAIN", "slotsguide.pl": "NXDOMAIN",
    "dropped.de": "NXDOMAIN", "alive-site.pl": "ALIVE", "servfail-drop.pl": "SERVFAIL", "nons-drop.pl": "NO_NS",
}
WILDCARD_ZONES = {"tk"}


def decide(name: str) -> str:
    name = name.rstrip(".").lower()
    if name in FIXED:
        return FIXED[name]
    if name.split(".")[-1] in WILDCARD_ZONES:
        return "ALIVE"
    if name.startswith("zzqx-"):
        return "NXDOMAIN"
    if "." not in name:  # сама зона
        return "ALIVE"
    h = int(hashlib.md5(name.encode()).hexdigest(), 16) % 100
    if h < 80:
        return "ALIVE"
    if h < 92:
        return "NXDOMAIN"
    if h < 97:
        return "SERVFAIL"
    return "NO_NS"


class Proto(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.t = transport

    def datagram_received(self, data, addr):
        q = dns.message.from_wire(data)
        r = dns.message.make_response(q)
        r.flags |= dns.flags.RA
        qn = q.question[0]
        state = decide(qn.name.to_text())
        if state == "NXDOMAIN":
            r.set_rcode(dns.rcode.NXDOMAIN)
        elif state == "SERVFAIL":
            r.set_rcode(dns.rcode.SERVFAIL)
        elif state == "ALIVE":
            if qn.rdtype == dns.rdatatype.NS:
                r.answer.append(dns.rrset.from_text(qn.name, 300, "IN", "NS", "ns1.example-dns.net.", "ns2.example-dns.net."))
            elif qn.rdtype == dns.rdatatype.A:
                r.answer.append(dns.rrset.from_text(qn.name, 300, "IN", "A", "192.0.2.10"))
        self.t.sendto(r.to_wire(), addr)


async def serve(host: str = "127.0.0.1", port: int = 5353):
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(Proto, local_addr=(host, port))
    return transport


if __name__ == "__main__":
    async def main():
        await serve(sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1", int(sys.argv[2]) if len(sys.argv) > 2 else 5353)
        print("fake DNS running", flush=True)
        await asyncio.Event().wait()
    asyncio.run(main())
