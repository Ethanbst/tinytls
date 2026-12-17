import threading
import time

import pytest

from tinytls.transport import Transport, TransportError


def test_recv_exact_recolle_les_morceaux(pair):
    t1, t2 = pair

    def envoi_lent():
        for morceau in (b"\x16\x03", b"\x03\x00", b"\x04ABCD"):
            t1.send_bytes(morceau)
            time.sleep(0.03)

    threading.Thread(target=envoi_lent).start()
    assert t2.recv_exact(5) == b"\x16\x03\x03\x00\x04"
    assert t2.recv_exact(4) == b"ABCD"


def test_fermeture_en_plein_message(pair):
    t1, t2 = pair
    t1.send_bytes(b"\x17\x03")
    t1.close()
    with pytest.raises(TransportError):
        t2.recv_exact(5)


def test_vrai_tcp_local():
    srv = Transport.listen("127.0.0.1", 0)
    port = srv.getsockname()[1]
    got = {}

    def serveur():
        t = Transport.accept(srv)
        got["data"] = t.recv_exact(11)
        t.send_bytes(b"ok")
        t.close()

    th = threading.Thread(target=serveur)
    th.start()
    c = Transport.connect("127.0.0.1", port)
    c.send_bytes(b"hello world")
    assert c.recv_exact(2) == b"ok"
    th.join()
    assert got["data"] == b"hello world"
    c.close()
    srv.close()
