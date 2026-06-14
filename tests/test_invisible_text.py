"""Tests for invisible text detection.

Tests the improved detect_invisible_text method that handles operators
both inside and outside BT...ET blocks.
"""

import os
import sys
import types

import pytest


# ---------------------------------------------------------------------------
# Minimal stubs for heavy third-party packages
# ---------------------------------------------------------------------------
_STUBS = {}
for _name in (
    "torch", "yara", "sentence_transformers", "numpy",
    "presidio_analyzer", "spacy", "PIL", "magic",
):
    if _name not in sys.modules:
        _STUBS[_name] = sys.modules[_name] = types.ModuleType(_name)

# sentence_transformers needs a SentenceTransformer attribute
if hasattr(sys.modules["sentence_transformers"], "__stub__") or "sentence_transformers" in _STUBS:
    sys.modules["sentence_transformers"].SentenceTransformer = type("SentenceTransformer", (), {})

# presidio_analyzer needs an AnalyzerEngine attribute
if hasattr(sys.modules["presidio_analyzer"], "__stub__") or "presidio_analyzer" in _STUBS:
    sys.modules["presidio_analyzer"].AnalyzerEngine = type("AnalyzerEngine", (), {})

# torch stubs
_torch = sys.modules["torch"]
if "torch" in _STUBS:
    _torch.set_num_threads = lambda x: None
    _torch.no_grad = lambda: type("ctx", (), {"__enter__": lambda s: s, "__exit__": lambda s, *a: None})()
    _torch.tensor = lambda *a, **kw: None
    _torch.device = lambda *a: None
    _torch.cuda = types.ModuleType("torch.cuda")
    _torch.cuda.is_available = lambda: False
    sys.modules["torch.cuda"] = _torch.cuda

# numpy stubs
_np = sys.modules["numpy"]
if "numpy" in _STUBS:
    _np.array = lambda *a, **kw: []
    _np.float32 = float
    _np.ndarray = type("ndarray", (), {})

# Now we can safely import the analyzer
from pdf_sentinel.analyzer import PDFAnalyzer  # noqa: E402


@pytest.fixture
def analyzer():
    """Create a bare PDFAnalyzer without triggering __init__."""
    return PDFAnalyzer.__new__(PDFAnalyzer)


class TestInvisibleTextDetection:
    """Test cases for invisible text detection patterns."""
    
    def test_white_rgb_before_bt(self, analyzer):
        """Test detection of white RGB text with operator before BT (legacy pattern)."""
        pdf_content = b"1 1 1 rg BT /F1 12 Tf (hidden text) Tj ET"
        result = analyzer.detect_invisible_text(pdf_content.decode('latin-1'))
        
        assert len(result) >= 1
        assert any(d['type'] == 'white_rgb_text' for d in result)
        detection = next(d for d in result if d['type'] == 'white_rgb_text')
        assert 'hidden text' in detection['extracted_text']
    
    def test_white_rgb_inside_bt(self, analyzer):
        """Test detection of white RGB text with operator inside BT...ET (new pattern)."""
        pdf_content = b"BT 1 1 1 rg /F1 12 Tf (hidden text) Tj ET"
        result = analyzer.detect_invisible_text(pdf_content.decode('latin-1'))
        
        assert len(result) >= 1
        assert any(d['type'] == 'white_rgb_text' for d in result)
        detection = next(d for d in result if d['type'] == 'white_rgb_text')
        assert 'hidden text' in detection['extracted_text']
    
    def test_white_grayscale_before_bt(self, analyzer):
        """Test detection of white grayscale text with operator before BT."""
        pdf_content = b"1 g BT /F1 12 Tf (white invisible) Tj ET"
        result = analyzer.detect_invisible_text(pdf_content.decode('latin-1'))
        
        assert len(result) >= 1
        assert any(d['type'] == 'white_grayscale_text' for d in result)
        detection = next(d for d in result if d['type'] == 'white_grayscale_text')
        assert 'white invisible' in detection['extracted_text']
    
    def test_white_grayscale_inside_bt(self, analyzer):
        """Test detection of white grayscale text with operator inside BT...ET."""
        pdf_content = b"BT 1 g /F1 12 Tf (white invisible) Tj ET"
        result = analyzer.detect_invisible_text(pdf_content.decode('latin-1'))
        
        assert len(result) >= 1
        assert any(d['type'] == 'white_grayscale_text' for d in result)
        detection = next(d for d in result if d['type'] == 'white_grayscale_text')
        assert 'white invisible' in detection['extracted_text']
    
    def test_invisible_render_mode_before_bt(self, analyzer):
        """Test detection of invisible render mode with operator before BT."""
        pdf_content = b"3 Tr BT /F1 12 Tf (invisible mode) Tj ET"
        result = analyzer.detect_invisible_text(pdf_content.decode('latin-1'))
        
        assert len(result) >= 1
        assert any(d['type'] == 'invisible_rendering_mode' for d in result)
        detection = next(d for d in result if d['type'] == 'invisible_rendering_mode')
        assert 'invisible mode' in detection['extracted_text']
    
    def test_invisible_render_mode_inside_bt(self, analyzer):
        """Test detection of invisible render mode with operator inside BT...ET."""
        pdf_content = b"BT 3 Tr /F1 12 Tf (invisible mode) Tj ET"
        result = analyzer.detect_invisible_text(pdf_content.decode('latin-1'))
        
        assert len(result) >= 1
        assert any(d['type'] == 'invisible_rendering_mode' for d in result)
        detection = next(d for d in result if d['type'] == 'invisible_rendering_mode')
        assert 'invisible mode' in detection['extracted_text']
    
    def test_zero_size_font(self, analyzer):
        """Test detection of zero-size font (new pattern)."""
        pdf_content = b"BT /F1 0 Tf (zero size text) Tj ET"
        result = analyzer.detect_invisible_text(pdf_content.decode('latin-1'))
        
        assert len(result) >= 1
        assert any(d['type'] == 'zero_size_font' for d in result)
        detection = next(d for d in result if d['type'] == 'zero_size_font')
        assert 'zero size text' in detection['extracted_text']
    
    def test_black_grayscale(self, analyzer):
        """Test detection of black grayscale text (new pattern)."""
        pdf_content = b"BT 0 g /F1 12 Tf (black text) Tj ET"
        result = analyzer.detect_invisible_text(pdf_content.decode('latin-1'))
        
        assert len(result) >= 1
        assert any(d['type'] == 'black_grayscale_text' for d in result)
        detection = next(d for d in result if d['type'] == 'black_grayscale_text')
        assert 'black text' in detection['extracted_text']
    
    def test_black_rgb(self, analyzer):
        """Test detection of black RGB text (new pattern)."""
        pdf_content = b"BT 0 0 0 rg /F1 12 Tf (black rgb text) Tj ET"
        result = analyzer.detect_invisible_text(pdf_content.decode('latin-1'))
        
        assert len(result) >= 1
        assert any(d['type'] == 'black_rgb_text' for d in result)
        detection = next(d for d in result if d['type'] == 'black_rgb_text')
        assert 'black rgb text' in detection['extracted_text']
    
    def test_no_invisible_text(self, analyzer):
        """Test that normal text is not flagged as invisible."""
        pdf_content = b"BT /F1 12 Tf (normal text) Tj ET"
        result = analyzer.detect_invisible_text(pdf_content.decode('latin-1'))
        
        assert len(result) == 0
    
    def test_multiple_detections(self, analyzer):
        """Test detection of multiple invisible text patterns in same content."""
        pdf_content = b"""
        BT 1 1 1 rg /F1 12 Tf (white text) Tj ET
        BT 3 Tr /F1 12 Tf (invisible render) Tj ET
        BT /F1 0 Tf (zero size) Tj ET
        """
        result = analyzer.detect_invisible_text(pdf_content.decode('latin-1'))
        
        assert len(result) >= 3
        types_found = {d['type'] for d in result}
        assert 'white_rgb_text' in types_found
        assert 'invisible_rendering_mode' in types_found
        assert 'zero_size_font' in types_found


class TestInvisibleTextOnScanner:
    """Regression tests for the O(n) two-pass rewrite."""

    def test_output_shape_is_backward_compatible(self, analyzer):
        """The 'pattern' field (read by app.py) and the legacy fields persist."""
        pdf_content = "BT 1 1 1 rg /F1 12 Tf (hidden text) Tj ET"
        result = analyzer.detect_invisible_text(pdf_content)

        assert len(result) >= 1
        d = next(x for x in result if x['type'] == 'white_rgb_text')
        # Exactly the keys downstream consumers (app.py, risk scorer, tests) rely on.
        for key in ('type', 'description', 'pattern', 'content', 'extracted_text', 'position'):
            assert key in d, f"missing backward-compatible key {key!r}"
        assert d['pattern'] == '1 1 1 rg (white RGB)'
        assert d['content'] == d['extracted_text'] == 'hidden text'
        assert isinstance(d['position'], int)

    def test_font_size_two_digits_not_flagged_as_zero(self, analyzer):
        """'10 Tf' / '20 Tf' must NOT match the zero-size-font marker.

        The old `0\\s+Tf` regex matched the '0 Tf' substring of '10 Tf',
        a false positive; the lookbehind in the new marker fixes it.
        """
        for size in ("10", "20", "120"):
            content = f"BT /F1 {size} Tf (normal visible text) Tj ET"
            result = analyzer.detect_invisible_text(content)
            assert not any(d['type'] == 'zero_size_font' for d in result), \
                f"'{size} Tf' wrongly flagged as zero-size font"

    def test_bt_inside_word_not_treated_as_operator(self, analyzer):
        """'BT'/'ET' embedded in words must not start/stop a text block."""
        # 'rg' marker present but only inside a word containing BT — no real block.
        content = "OBTUSE 1 1 1 rg DEBT (not a text block) some prose"
        result = analyzer.detect_invisible_text(content)
        assert result == []

    def test_large_input_is_linear_not_catastrophic(self, analyzer):
        """A 1 MB input with many blocks completes quickly (backtracking guard).

        The previous re.DOTALL patterns exhibited O(n^2)+ backtracking on large
        content; this asserts the rewrite stays comfortably linear.
        """
        import time
        block = "BT 1 1 1 rg /F1 12 Tf (hidden) Tj ET\n"
        content = block * 25_000  # ~1 MB
        t0 = time.perf_counter()
        result = analyzer.detect_invisible_text(content)
        elapsed = time.perf_counter() - t0
        assert elapsed < 2.0, f"scan took {elapsed:.2f}s — possible backtracking regression"
        assert len(result) > 0

    def test_content_beyond_2mb_cap_is_not_scanned(self, analyzer):
        """Documented limitation: only the first 2 MB of content is scanned."""
        filler = "A" * (2 * 1024 * 1024 + 10)
        # Real, well-formed invisible-text block placed entirely beyond the cap
        # (newlines keep BT/ET as standalone operators, isolating the cap as the
        # reason it isn't found).
        content = filler + "\nBT 1 1 1 rg /F1 12 Tf (past the cap) Tj ET\n"
        result = analyzer.detect_invisible_text(content)
        assert result == [], "block beyond the 2 MB cap should not be scanned"

        # The same block within the cap is detected.
        content2 = "BT 1 1 1 rg /F1 12 Tf (within the cap) Tj ET\n" + filler
        result2 = analyzer.detect_invisible_text(content2)
        assert any(d['type'] == 'white_rgb_text' for d in result2)
