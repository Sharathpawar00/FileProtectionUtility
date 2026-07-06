import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from file_protection_utility import ProtectionError, inspect_file, protect_file, restore_file


class FileProtectionUtilityTests(unittest.TestCase):
    def test_protect_and_restore_round_trip(self) -> None:
        with TemporaryDirectory() as temp_dir:
            tmp_path = Path(temp_dir)
            source = tmp_path / "notes.txt"
            protected = tmp_path / "notes.fpu"
            restored = tmp_path / "restored.txt"
            source.write_text("Secret student project content.\nLine two.", encoding="utf-8")

            protect_file(source, protected, "strong-password")
            restore_file(protected, restored, "strong-password")

            self.assertNotEqual(protected.read_bytes(), source.read_bytes())
            self.assertEqual(
                restored.read_text(encoding="utf-8"),
                source.read_text(encoding="utf-8"),
            )

    def test_restore_rejects_wrong_password(self) -> None:
        with TemporaryDirectory() as temp_dir:
            tmp_path = Path(temp_dir)
            source = tmp_path / "notes.txt"
            protected = tmp_path / "notes.fpu"
            restored = tmp_path / "restored.txt"
            source.write_text("Top secret", encoding="utf-8")

            protect_file(source, protected, "correct-password")

            with self.assertRaises(ProtectionError):
                restore_file(protected, restored, "wrong-password")

    def test_inspect_identifies_protected_file(self) -> None:
        with TemporaryDirectory() as temp_dir:
            tmp_path = Path(temp_dir)
            source = tmp_path / "data.bin"
            protected = tmp_path / "data.fpu"
            source.write_bytes(b"\x00\x01\x02")

            protect_file(source, protected, "password")
            details = inspect_file(protected)

            self.assertEqual(details["format"], "FPU1")
            self.assertIs(details["can_restore"], True)
            self.assertGreater(details["size_bytes"], source.stat().st_size)


if __name__ == "__main__":
    unittest.main()
