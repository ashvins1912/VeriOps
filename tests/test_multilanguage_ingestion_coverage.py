import pytest
from veriops.deep_ingest import language, LANGUAGES
from veriops.deep_native import GRAMMARS, NOT_BUNDLED, parser_for, ParserUnavailable

@pytest.mark.parametrize("path,expected", [
    ("src/Main.kt", "kotlin"), ("src/App.cs", "csharp"),
    ("src/main.rs", "rust"), ("src/main.cpp", "cpp"),
    ("src/App.vue", "vue"), ("src/App.svelte", "svelte"),
    ("src/main.swift", "swift"), ("src/main.dart", "dart"),
    ("src/main.php", "php"), ("src/main.rb", "ruby"),
    ("src/main.tsx", "tsx"), ("src/main.jsx", "javascript"),
    ("config/settings.toml", "toml"), ("scripts/run.sh", "bash"),
])
def test_language_detection(path, expected):
    assert language(path) == expected

@pytest.mark.parametrize("path", [".env", ".ssh/key.rb", "secrets/key.py", "credentials/config.json"])
def test_sensitive_exclusions_preserved(path):
    assert language(path) is None

def test_unbundled_coverage_is_complete():
    assert NOT_BUNDLED == set(LANGUAGES.values()) - set(GRAMMARS) - {"python"}
    for lang in NOT_BUNDLED:
        with pytest.raises(ParserUnavailable, match="grammar_not_bundled"):
            parser_for(lang)
