"""Offline tests. Synthetic inputs only. No commits, credentials or network."""
import sys
from pathlib import Path
from unittest.mock import patch, Mock
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parent))
import outgoing as guard

SCANNER = Path(sys.argv[1]) if len(sys.argv) == 2 else None
TERMS = ("private-fixture",)
OPTIONS = {"git_exe": None, "scanner": SCANNER, "denied_terms": TERMS}

BASE, FIRST, LAST, BLOB = [x * 40 for x in "abcd"]


def fixture(*args):
    if args == ("merge-base", "--is-ancestor", BASE, LAST):
        return b""
    if args == ("rev-list", "--topo-order", "--reverse", BASE + ".." + LAST):
        return f"{FIRST}\n{LAST}\n".encode()
    if args[:2] == ("ls-tree", "-rz"):
        # A transient file disappears from the final diff.
        return f"100644 blob {BLOB}\tnote.md\0".encode() if args[2] == FIRST else b""
    if args[:2] == ("cat-file", "commit"):
        return b"synthetic commit"
    if args == ("cat-file", "blob", BLOB):
        return b"synthetic text"
    raise AssertionError("Unexpected operation")


class Outgoing(unittest.TestCase):
    def test_intermediate_content_and_both_messages(self):
        scan = Mock()
        with self.subTest("whole series"):
            self.assertEqual(guard.audit(fixture, BASE, LAST, {"note.md"}, scan), (2, 1))
            self.assertEqual([call.args[0] for call in scan.call_args_list],
                             [b"synthetic commit\nnote.md", b"synthetic text", b"synthetic commit\n"])

    def test_removed_disallowed_file_still_fails(self):
        with self.assertRaisesRegex(guard.Stop, "Outside public files"):
            guard.audit(fixture, BASE, LAST, {"allowed.md"}, Mock())

    def test_rejected_scope(self):
        values = dict(repository=sorted(guard.REPOS)[0], base=BASE, head=LAST, branch="task/demo",
                      paths=["note.md"], approved=True, title="Title", body="Body")
        for change in ({"base": FIRST}, {"branch": "main"}, {"repository": "other"}, {"body": ""}):
            with self.assertRaises(guard.Stop):
                guard.inspect(None, values, values | change, **OPTIONS)
        with self.assertRaises(guard.Stop):
            guard.inspect(None, values | {"approved": 1}, values, **OPTIONS)

    def test_private_and_unreadable_data(self):
        for text in (b"demo" + b"@" + b"example.invalid", b"C:" + b"/Us" + b"ers/Synthetic/file",
                     b"Player-" + b"123-ABCDEF00", b"PRIVATE-FIXTURE",
                     b"not\0text", b"guild" + b"Name='Example'"):
            with self.assertRaises(guard.Stop):
                guard.scan(text, SCANNER, TERMS)
        for path in ("sample/logs/demo.txt", "PROJECTS.md", ".env", "WTF/x.txt", "a/auth.json",
                     "retest.local.json", "pending.json", "results.json", "step1_report.md", "final_design.md"):
            self.assertTrue(guard.PRIVATE_FILE.search(path))

    def test_wrong_scanner_cannot_pass(self):
        with patch.object(guard, "PIN", "0" * 64), self.assertRaisesRegex(guard.Stop, "Unverified scanner"):
            guard.scan(b"clean", SCANNER, TERMS)

    def test_gitleaks_and_ignore_comment(self):
        guard.scan(b"Clean synthetic text", SCANNER, TERMS)
        # Deliberately artificial provider-shaped data built only in memory.
        example = b"gh" + b"p_" + b"0123456789abcdefghijklmnopqrstuvwxyz"
        with self.assertRaisesRegex(guard.Stop, "Gitleaks"):
            guard.scan(b"test = " + example + b" # gitleaks:allow", SCANNER, TERMS)

    def test_real_scanner_independently_of_fallback(self):
        seq = b"0123456789abcdefghijklmnopqrstuvwxyz"
        example = b"gh" + b"p_" + seq[::2] + seq[1::2]
        with self.assertRaisesRegex(guard.Stop, "Gitleaks finding"):
            guard.gitleaks(b"test = " + example + b" # gitleaks:allow", SCANNER)


if __name__ == "__main__":
    if SCANNER is None:
        raise SystemExit("Supply the trusted scanner executable as the only argument")
    unittest.main(argv=[sys.argv[0]], verbosity=2)
