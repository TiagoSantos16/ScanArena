from scanarena.sources import GENERATED, INVALID_CHARS


def test_generated_sample_names():
    assert GENERATED.search("3d-games__CI_B2").groups() == ("CI", "B2")
    assert GENERATED.search("notes__MIXED_B15").groups() == ("MIXED", "B15")
    assert GENERATED.search("1password") is None


def test_windows_invalid_chars_replaced():
    assert INVALID_CHARS.sub("_", "ring:dev-devops/SKILL.md") == "ring_dev-devops/SKILL.md"
