from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import pymupdf
from PIL import Image

from file_lock import is_locked_container, is_pdf_encrypted

CLI_PATH = Path(__file__).resolve().parents[1] / "cli.py"
PYTHON_EXE = Path(os.environ.get("PYTHON", r"C:\Python315\python.exe"))
if not PYTHON_EXE.exists():
    PYTHON_EXE = Path(os.sys.executable)


def make_png(path: Path, color=(40, 120, 90), size=(240, 240)) -> Path:
    im = Image.new("RGB", size, color)
    im.save(path, format="PNG")
    return path


def make_pdf(path: Path, text: str = "Quarterly Tax Invoice 2026\nTotal amount due: $450.00") -> Path:
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), text, fontsize=12)
    doc.save(str(path))
    doc.close()
    return path


def run_cli(*args: str, env_extra: dict[str, str] | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [str(PYTHON_EXE), str(CLI_PATH), *args],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )


class TestFileLockCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_convert_rename_lock_and_env_password(self) -> None:
        png = make_png(self.root / "photo.png")
        out_dir = self.root / "out"
        r = run_cli(
            "convert", str(png),
            "--to", "pdf",
            "--name", "ID Card",
            "--lock",
            "--out", str(out_dir),
            "--json",
            env_extra={"FILELOCK_PASSWORD": "EnvSecret99"},
        )
        self.assertEqual(r.returncode, 0, f"stdout={r.stdout}\nstderr={r.stderr}")
        data = json.loads(r.stdout)
        self.assertTrue(data["ok"])
        out_path = Path(data["outputs"][0]["output_path"])
        self.assertEqual(out_path.name, "ID Card_locked.pdf")
        self.assertTrue(is_pdf_encrypted(out_path.read_bytes()))

        # Wrong password exits 1 with JSON error
        bad = run_cli("unlock", str(out_path), "--password", "wrongPw", "--json")
        self.assertEqual(bad.returncode, 1)
        self.assertFalse(json.loads(bad.stdout)["ok"])

        # Right password restores unlocked PDF
        good = run_cli("unlock", str(out_path), "--out", str(out_dir), "--json", env_extra={"FILELOCK_PASSWORD": "EnvSecret99"})
        self.assertEqual(good.returncode, 0, good.stderr)
        u_path = Path(json.loads(good.stdout)["outputs"][0]["output_path"])
        self.assertEqual(u_path.name, "ID Card.pdf")
        self.assertFalse(is_pdf_encrypted(u_path.read_bytes()))

    def test_lock_rename_unlock_non_pdf_roundtrip(self) -> None:
        png = make_png(self.root / "badge.png", (180, 60, 60))
        orig_bytes = png.read_bytes()

        lr = run_cli("lock", str(png), "--password", "lockPw42", "--json")
        self.assertEqual(lr.returncode, 0, lr.stderr)
        locked = Path(json.loads(lr.stdout)["outputs"][0]["output_path"])
        self.assertEqual(locked.name, "badge.png.locked")
        self.assertTrue(is_locked_container(locked.read_bytes()))

        rr = run_cli("rename", str(locked), "Office Badge", "--json")
        self.assertEqual(rr.returncode, 0, rr.stderr)
        renamed = Path(json.loads(rr.stdout)["outputs"][0]["output_path"])
        self.assertEqual(renamed.name, "Office Badge.png.locked")
        self.assertTrue(renamed.exists())

        ur = run_cli("unlock", str(renamed), "--password", "lockPw42", "--out", str(self.root / "unlocked"), "--json")
        self.assertEqual(ur.returncode, 0, ur.stderr)
        unlocked = Path(json.loads(ur.stdout)["outputs"][0]["output_path"])
        self.assertEqual(unlocked.read_bytes(), orig_bytes)

    def test_compress_expand_merge_scan_and_markdown(self) -> None:
        p1 = make_png(self.root / "a.png", (20, 40, 200), (400, 400))
        p2 = make_png(self.root / "b.png", (200, 120, 20), (400, 400))
        pdf = make_pdf(self.root / "paper.pdf")
        out_dir = self.root / "work"

        # Compress
        rc = run_cli("compress", str(p1), "--target", "50KB", "--out", str(out_dir), "--json")
        self.assertEqual(rc.returncode, 0, rc.stderr)
        c_out = Path(json.loads(rc.stdout)["outputs"][0]["output_path"])
        self.assertTrue(c_out.exists())

        # Expand
        re_ = run_cli("expand", str(p2), "--target", "100KB", "--out", str(out_dir), "--json")
        self.assertEqual(re_.returncode, 0, re_.stderr)
        e_out = Path(json.loads(re_.stdout)["outputs"][0]["output_path"])
        self.assertTrue(e_out.exists())
        self.assertGreaterEqual(e_out.stat().st_size, 100 * 1024 - 2048)

        # Merge
        rm = run_cli("merge", str(p1), str(p2), "--to", "pdf", "--name", "Combined", "--out", str(out_dir), "--json")
        self.assertEqual(rm.returncode, 0, rm.stderr)
        m_out = Path(json.loads(rm.stdout)["outputs"][0]["output_path"])
        self.assertEqual(m_out.name, "Combined.pdf")
        self.assertTrue(m_out.exists())

        # Scan PDF
        rs = run_cli("scan-pdf", str(p1), "--filter", "enhanced", "--name", "Receipt", "--out", str(out_dir), "--json")
        self.assertEqual(rs.returncode, 0, rs.stderr)
        s_out = Path(json.loads(rs.stdout)["outputs"][0]["output_path"])
        self.assertEqual(s_out.name, "Receipt.pdf")
        self.assertTrue(s_out.exists())

        # Markdown
        rmd = run_cli("markdown", str(pdf), "--out", str(out_dir), "--json")
        self.assertEqual(rmd.returncode, 0, rmd.stderr)
        md_data = json.loads(rmd.stdout)
        md_out = Path(md_data["outputs"][0]["output_path"])
        self.assertEqual(md_out.suffix, ".md")
        self.assertIn("markdown_metrics", md_data)
        self.assertIn("Quarterly Tax Invoice", md_out.read_text(encoding="utf-8"))

    def test_digilocker_check_and_local_sort(self) -> None:
        dl_dir = self.root / "dl"
        dl_dir.mkdir()
        make_png(dl_dir / "ok.png")
        bad_txt = dl_dir / "notes.txt"
        bad_txt.write_text("hello", encoding="utf-8")
        pdf = make_pdf(dl_dir / "invoice_tax_2026.pdf", "Tax invoice receipt payment GST total 1000")
        run_cli("lock", str(pdf), "--password", "pw123456", "--delete-original")

        chk = run_cli("digilocker-check", str(dl_dir), "--json")
        self.assertEqual(chk.returncode, 0, chk.stderr)
        rep = json.loads(chk.stdout)
        by_name = {f["name"]: f for f in rep["files"]}
        self.assertEqual(by_name["ok.png"]["status"], "ready")
        self.assertEqual(by_name["notes.txt"]["status"], "unsupported")
        self.assertEqual(by_name["invoice_tax_2026_locked.pdf"]["status"], "pdf_locked")
        self.assertTrue(by_name["invoice_tax_2026_locked.pdf"]["ready"])

        # Add a .locked file
        run_cli("lock", str(dl_dir / "ok.png"), "--password", "pw123456")
        chk2 = run_cli("digilocker-check", str(dl_dir), "--json")
        by_name2 = {f["name"]: f for f in json.loads(chk2.stdout)["files"]}
        self.assertEqual(by_name2["ok.png.locked"]["status"], "locked")
        self.assertFalse(by_name2["ok.png.locked"]["ready"])

        # Sort dry-run does not move files
        sort_dir = self.root / "sort_me"
        sort_dir.mkdir()
        make_pdf(sort_dir / "invoice_2026.pdf", "Invoice receipt billing payment tax")
        sd = run_cli("sort", str(sort_dir), "--dry-run", "--json")
        self.assertEqual(sd.returncode, 0, sd.stderr)
        self.assertTrue((sort_dir / "invoice_2026.pdf").exists())

        # Actual sort moves into a subfolder
        sr = run_cli("sort", str(sort_dir), "--json")
        self.assertEqual(sr.returncode, 0, sr.stderr)
        moved = json.loads(sr.stdout)["items"][0]
        self.assertFalse((sort_dir / "invoice_2026.pdf").exists())
        self.assertTrue(Path(moved["destination"]).exists())

    def test_p1_cli_out_dot_dir_lock_unlock_sort_recursive_and_allow_rasterize(self) -> None:
        # 1. Trailing separator forces directory even when folder name has a dot; file -o works on lock
        png = make_png(self.root / "card.png", (30, 80, 120), (300, 300))
        dot_dir_arg = str(self.root / "release.v1") + os.sep
        rc = run_cli("convert", str(png), "--to", "pdf", "--page-size", "letter", "--out", dot_dir_arg, "--json")
        self.assertEqual(rc.returncode, 0, rc.stderr)
        pdf_out = Path(json.loads(rc.stdout)["outputs"][0]["output_path"])
        self.assertEqual(pdf_out.parent.name, "release.v1")
        with pymupdf.open(str(pdf_out)) as d:
            self.assertAlmostEqual(d[0].rect.width, 612.0, delta=1.0)

        txt = self.root / "note.txt"
        txt.write_text("top secret", encoding="utf-8")
        explicit_lock = self.root / "vault_copy.txt.locked"
        lk = run_cli("lock", str(txt), "--password", "StrongPw88", "--out", str(explicit_lock), "--json")
        self.assertEqual(lk.returncode, 0, lk.stderr)
        self.assertEqual(Path(json.loads(lk.stdout)["outputs"][0]["output_path"]).name, "vault_copy.txt.locked")

        # 2. sort --recursive skips already-sorted topic folders & hidden folders while sorting nested unsorted dumps
        sroot = self.root / "sorted_tree"
        (sroot / "Tax & Finance").mkdir(parents=True)
        (sroot / ".hidden").mkdir(parents=True)
        (sroot / "inbox" / "2026").mkdir(parents=True)
        kept = make_pdf(sroot / "Tax & Finance" / "misc_keep.pdf", "Arbitrary document kept inside Tax folder")
        hidden_f = sroot / ".hidden" / "secret.txt"
        hidden_f.write_text("hidden", encoding="utf-8")
        nested_inv = make_pdf(sroot / "inbox" / "2026" / "invoice_99.pdf", "Invoice receipt billing payment GST INR 5000")

        sr = run_cli("sort", str(sroot), "--recursive", "--json")
        self.assertEqual(sr.returncode, 0, sr.stderr)
        items = json.loads(sr.stdout)["items"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["file"], "invoice_99.pdf")
        self.assertTrue(kept.exists())
        self.assertTrue(hidden_f.exists())
        self.assertFalse(nested_inv.exists())

        # 3. compress --allow-rasterize reaches tight target on text PDF & markdown --preset raw works
        big_pdf = make_pdf(self.root / "dense.pdf", "\n".join(f"Line {i}: dense selectable vector text line" for i in range(60)))
        comp_ra = run_cli("compress", str(big_pdf), "--target", "2KB", "--allow-rasterize", "--out", dot_dir_arg, "--json")
        self.assertEqual(comp_ra.returncode, 0, comp_ra.stderr)
        self.assertTrue(Path(json.loads(comp_ra.stdout)["outputs"][0]["output_path"]).is_file())

        rmd = run_cli("markdown", str(big_pdf), "--preset", "raw", "--out", dot_dir_arg, "--json")
        self.assertEqual(rmd.returncode, 0, rmd.stderr)
        md_res = json.loads(rmd.stdout)
        self.assertEqual(md_res["markdown_metrics"]["preset"], "preserve")
        self.assertIn("<!-- Page 1 -->", Path(md_res["outputs"][0]["output_path"]).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
