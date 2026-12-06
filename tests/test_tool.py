import sys, unittest, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from main import analyze
from common import render_report

class ToolTest(unittest.TestCase):
    def test_analysis(self):
        import struct
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x.exe'; b=bytearray(128); b[:2]=b'MZ'; struct.pack_into('<I',b,60,64); b[64:68]=b'PE\x00\x00'; struct.pack_into('<HHIIIHH',b,68,0x8664,0,0,0,0,0,0); p.write_bytes(b)
            self.assertEqual(analyze(str(p))['summary']['Architecture'],'x64')

    def test_report_escaping(self):
        page=render_report("Test", {"summary":{"x":"<script>alert(1)</script>"},"details":{},"notes":[]},0)
        self.assertNotIn("<script>alert(1)</script>",page)
        self.assertIn("&lt;script&gt;",page)
