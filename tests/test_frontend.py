"""Frontend structural tests for AgentGuard.

Verifies the single-page app (frontend/index.html + frontend/styles.css)
contains the required pages, theme support, and key UI elements.
No browser or network required — pure static analysis.
"""

from __future__ import annotations

import unittest
from pathlib import Path

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
INDEX_HTML = FRONTEND_DIR / "index.html"
STYLES_CSS = FRONTEND_DIR / "styles.css"


class TestFrontendStructure(unittest.TestCase):
    """Static checks on the frontend HTML and CSS."""

    @classmethod
    def setUpClass(cls):
        cls.html = INDEX_HTML.read_text(encoding="utf-8")
        cls.css = STYLES_CSS.read_text(encoding="utf-8")

    def test_index_html_exists(self):
        self.assertTrue(INDEX_HTML.exists(), "frontend/index.html must exist")

    def test_styles_css_exists(self):
        self.assertTrue(STYLES_CSS.exists(), "frontend/styles.css must exist")

    def test_dark_theme_variables(self):
        """Dark mode CSS variables must be defined (dark is the :root default)."""
        self.assertIn(":root", self.css)
        self.assertIn("--bg:", self.css)
        self.assertIn("--text:", self.css)

    def test_light_theme_variables(self):
        """Light mode CSS variables must be defined."""
        self.assertIn("[data-theme=\"light\"]", self.css)

    def test_theme_toggle_present(self):
        """A theme toggle button must exist in the HTML."""
        self.assertIn("theme-toggle", self.html)

    def test_global_search_present(self):
        """A global search input must exist in the HTML."""
        self.assertIn("globalSearch", self.html)
        self.assertIn("search-wrap", self.html)

    def test_run_button_present(self):
        """The Run Agent button must exist."""
        self.assertIn("Run Agent", self.html)

    def test_stop_button_present(self):
        """The Stop Agent button must exist."""
        self.assertIn("Stop Agent", self.html)

    def test_demo_modes_present(self):
        """Safe / Attack / AI demo modes must be present."""
        for mode in ("Safe Demo", "Attack Demo", "AI"):
            self.assertIn(mode, self.html)

    def test_forensics_page_present(self):
        """Forensics timeline page must exist."""
        self.assertIn("forensics", self.html.lower())

    def test_approval_panel_present(self):
        """Approval panel must exist in the HTML."""
        self.assertIn("approval", self.html.lower())

    def test_api_fetch_calls(self):
        """Frontend must call the /api/ endpoints."""
        for endpoint in ("/api/health", "/api/run-agent", "/api/forensics", "/api/approve", "/api/stop"):
            self.assertIn(endpoint, self.html)

    def test_css_has_layout_classes(self):
        """CSS must define layout component classes."""
        for cls in (".sidebar", ".nav button", ".card", ".btn", ".badge"):
            self.assertIn(cls, self.css)

    def test_css_has_responsive_breakpoints(self):
        """CSS must have media queries for responsiveness."""
        self.assertIn("@media", self.css)

    def test_html_has_doctype(self):
        self.assertIn("<!doctype", self.html.lower()[:200])

    def test_no_external_js_dependencies(self):
        """Frontend should be self-contained (no external JS dependencies)."""
        import re
        script_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)', self.html)
        for src in script_srcs:
            self.assertFalse(src.startswith("http"), f"External script not allowed: {src}")


if __name__ == "__main__":
    unittest.main()
