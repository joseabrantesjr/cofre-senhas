import pytest

from cofre import generator


def test_comprimento_e_classes():
    for _ in range(300):
        pw = generator.generate(20, {"lower", "upper", "digits", "symbols"})
        assert len(pw) == 20
        assert any(c in generator.CLASSES["lower"] for c in pw)
        assert any(c in generator.CLASSES["upper"] for c in pw)
        assert any(c in generator.CLASSES["digits"] for c in pw)
        assert any(c in generator.CLASSES["symbols"] for c in pw)


def test_apenas_digitos():
    assert generator.generate(16, {"digits"}).isdigit()


@pytest.mark.parametrize("length", [0, 8, 129])
def test_comprimento_invalido(length):
    with pytest.raises(generator.GeneratorError):
        generator.generate(length)


def test_classe_invalida():
    with pytest.raises(generator.GeneratorError):
        generator.generate(20, {"emoji"})


def test_senhas_diferentes():
    assert len({generator.generate(24) for _ in range(100)}) == 100
