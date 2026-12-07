"""Regression checks for the public command and its metadata-only verdicts."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from PIL import Image, PngImagePlugin


COMMAND = Path(__file__).with_name("aichecker.pyw")


class MetadataCommandTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.image = Image.new("RGB", (2, 2))

    def run_checker(self, path):
        return subprocess.run(
            [sys.executable, str(COMMAND), str(path)],
            cwd=self.folder, capture_output=True, text=True, check=False,
        )

    def test_picture_name_and_caption_do_not_establish_origin(self):
        path = self.folder / "Made with Midjourney.png"
        metadata = PngImagePlugin.PngInfo()
        metadata.add_text("Description", "A tutorial comparing Midjourney and Stable Diffusion")
        self.image.save(path, pnginfo=metadata)
        result = self.run_checker(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Origin unknown", result.stdout)

    def test_compressed_png_tool_record(self):
        path = self.folder / "test image.png"
        metadata = PngImagePlugin.PngInfo()
        metadata.add_text("Software", "ComfyUI", zip=True)
        self.image.save(path, pnginfo=metadata)
        result = self.run_checker(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ComfyUI", result.stdout)
        self.assertNotIn("Origin unknown", result.stdout)

    def test_xmp_distinguishes_generation_from_compositing(self):
        for term, verdict in (
            ("trainedAlgorithmicMedia", "Metadata declares AI generation"),
            ("compositeWithTrainedAlgorithmicMedia", "AI editing or compositing"),
        ):
            with self.subTest(term=term):
                path = self.folder / "xmp.png"
                xmp = (
                    '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
                    'xmlns:i="http://iptc.org/std/Iptc4xmpExt/2008-02-29/">'
                    '<rdf:Description rdf:about=""><i:DigitalSourceType rdf:resource="'
                    f'http://cv.iptc.org/newscodes/digitalsourcetype/{term}"/>'
                    '</rdf:Description></rdf:RDF>'
                )
                metadata = PngImagePlugin.PngInfo()
                metadata.add_itxt("XML:com.adobe.xmp", xmp, zip=True)
                self.image.save(path, pnginfo=metadata)
                result = self.run_checker(path)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(verdict, result.stdout)

    def test_exif_software_across_containers(self):
        exif = Image.Exif()
        exif[305] = "Stable Diffusion"
        for suffix in ("jpg", "webp", "tiff"):
            with self.subTest(suffix=suffix):
                path = self.folder / f"sample.{suffix}"
                self.image.save(path, exif=exif)
                result = self.run_checker(path)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Stable Diffusion", result.stdout)

    def test_unreadable_inputs_are_errors(self):
        invalid = self.folder / "invalid.png"
        invalid.write_bytes(b"Software: Stable Diffusion")
        for path in (invalid, self.folder / "missing.png", self.folder):
            with self.subTest(path=path):
                result = self.run_checker(path)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
