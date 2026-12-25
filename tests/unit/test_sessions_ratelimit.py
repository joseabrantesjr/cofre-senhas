from cofre.ratelimit import RateLimiter
from cofre.sessions import SessionStore


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_sessao_expira_por_ociosidade():
    clk = Clock()
    s = SessionStore(idle_seconds=900, absolute_seconds=28800, clock=clk)
    sid = s.create(1, b"k" * 32)
    clk.t = 899
    assert s.get(sid) is not None
    clk.t = 899 + 901
    assert s.get(sid) is None


def test_sessao_expira_por_tempo_absoluto():
    clk = Clock()
    s = SessionStore(900, 3600, clock=clk)
    sid = s.create(1, b"k" * 32)
    for t in range(0, 3600, 600):
        clk.t = t
        assert s.get(sid) is not None
    clk.t = 3601
    assert s.get(sid) is None


def test_destroy_e_destroy_user():
    s = SessionStore(900, 3600)
    a, b, c = s.create(1, b"x" * 32), s.create(1, b"x" * 32), s.create(2, b"x" * 32)
    assert s.destroy_user(1, keep=a) == 1
    assert s.get(a) and not s.get(b) and s.get(c)
    s.destroy(a)
    assert s.get(a) is None
    assert s.get(None) is None


def test_sid_unico_e_longo():
    s = SessionStore(900, 3600)
    sids = {s.create(1, b"x" * 32) for _ in range(100)}
    assert len(sids) == 100 and all(len(x) >= 40 for x in sids)


def test_rate_limit_sexta_tentativa_bloqueia():
    clk = Clock()
    rl = RateLimiter(5, 60, clock=clk)
    assert [rl.allow("k") for _ in range(5)] == [True] * 5
    assert rl.allow("k") is False
    assert rl.allow("outro") is True
    clk.t = 61
    assert rl.allow("k") is True
