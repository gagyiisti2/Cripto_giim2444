from common.algorithms import AES128_CBC_SF
from common.envelope import parse_envelope
from common.rsa_oaep import generate_keypair, pub_to_wire
from common.logbook import LogBook
from client.session import ClientCore

AES256 = {"cipher": "AES-256", "blocksize": 16, "mode": "CBC", "padding": "SF"}


class FakeNet:
    """Szinkron 'halozat': a send kozvetlenul a cimzett core.handle-jet hivja."""
    def __init__(self):
        self.cores = {}
        self.registry = {}

    def add(self, core):
        self.cores[core.url] = core

    def lookup(self, cid):
        return self.registry.get(cid)

    def send(self, url, env_dict):
        self.cores[url].handle(parse_envelope(env_dict))


def build_pair(a_algos=None, b_algos=None):
    net = FakeNet()
    ka, kb = generate_keypair(), generate_keypair()
    a = ClientCore("giim2444-1", "http://a", ka, a_algos or [AES128_CBC_SF],
                   net.lookup, net.send, LogBook("giim2444-1"))
    b = ClientCore("xyam0321-2", "http://b", kb, b_algos or [AES128_CBC_SF],
                   net.lookup, net.send, LogBook("xyam0321-2"))
    net.add(a); net.add(b)
    net.registry["giim2444-1"] = {"client_id": "giim2444-1", "url": "http://a",
                                  "pubkey": pub_to_wire(ka.publickey())}
    net.registry["xyam0321-2"] = {"client_id": "xyam0321-2", "url": "http://b",
                                  "pubkey": pub_to_wire(kb.publickey())}
    return net, a, b


def test_full_conversation_with_transfer():
    net, a, b = build_pair()
    a.start("xyam0321-2", transfer={"amount": "000000100",
                                    "token": "3f9a1c0b7d2e4a65", "note": "hi"})
    assert "UTALAS osszeg=000000100 token=3f9a1c0b7d2e4a65" in b.log.text()
    assert "shared key" in a.log.text() and "shared key" in b.log.text()


def test_shared_key_matches_both_sides():
    net, a, b = build_pair()
    a.start("xyam0321-2")
    sa = list(a.sessions.values())[0]
    sb = list(b.sessions.values())[0]
    assert sa.K is not None and sa.K == sb.K


def test_initiator_sends_hello_first():
    net, a, b = build_pair()
    sent = []
    orig = net.send
    a.send = lambda url, env: (sent.append(env["type"]), orig(url, env))[1]
    a.start("xyam0321-2")
    assert sent[0] == "hello"


def test_no_common_algorithm_bye():
    net, a, b = build_pair(a_algos=[AES256], b_algos=[AES128_CBC_SF])
    a.start("xyam0321-2")
    sa = list(a.sessions.values())[0]
    assert sa.K is None
    assert "bye" in a.log.text().lower()


def test_receiver_replies_to_each_msg():
    net, a, b = build_pair()
    a.start("xyam0321-2", transfer={"amount": "000000100",
                                    "token": "0123456789abcdef", "note": ""})
    # A kuld: transfer + 2 uzenet = 3; B mindegyikre valaszol -> A 3 valaszt kap
    sa = list(a.sessions.values())[0]
    assert sa.replies_received == 3 and sa.done
