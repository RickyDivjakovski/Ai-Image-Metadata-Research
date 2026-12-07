"""Test binary redirection, selective removal and lossless image round trips."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from PIL import Image, PngImagePlugin

from inspection import inspect_image


STRIPPER = Path(__file__).resolve().with_name("stripper.pyw")


class StripperTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)

    def strip(self, path):
        return subprocess.run([sys.executable, str(STRIPPER), str(path)],
                              capture_output=True, cwd=self.directory)

    def test_tagged_files(self):
        image = Image.new("RGB", (11, 7), (12, 45, 80))
        png = PngImagePlugin.PngInfo()
        png.add_itxt("Software", "ComfyUI", zip=True)
        png.add_text("Author", "Ricky")
        exif = Image.Exif()
        exif[305] = "ComfyUI"
        exif[315] = "Ricky"
        exif[274] = 1
        for fmt in ("PNG", "JPEG", "WEBP", "TIFF", "GIF", "AVIF"):
            with self.subTest(fmt=fmt):
                path = self.directory / ("image with spaces." + fmt.lower())
                if fmt == "GIF":
                    image.save(path, format=fmt, comment=b"AI-generated")
                elif fmt == "PNG":
                    image.save(path, format=fmt, pnginfo=png)
                else:
                    image.save(path, format=fmt, exif=exif)
                self.assertTrue(inspect_image(path)[1])
                process = self.strip(path)
                self.assertEqual(process.returncode, 0, process.stderr)
                cleaned = path.with_name("result." + fmt.lower())
                cleaned.write_bytes(process.stdout)
                self.assertFalse(inspect_image(cleaned)[1])
                with Image.open(path) as before, Image.open(cleaned) as after:
                    self.assertEqual(before.tobytes(), after.tobytes())
                    if fmt == "PNG":
                        self.assertEqual(after.text["Author"], "Ricky")
                    elif fmt != "GIF":
                        self.assertEqual(after.getexif()[315], "Ricky")
                        self.assertEqual(after.getexif().get(274), before.getexif().get(274))
                again = self.strip(cleaned)
                self.assertEqual(again.returncode, 0, again.stderr)
                self.assertEqual(again.stdout, process.stdout)

    def test_invalid_image_writes_no_bytes(self):
        path = self.directory / "broken.png"
        path.write_bytes(b"\x89PNG\r\n\x1a\n")
        result = self.strip(path)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(b"Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
