"""檔案用途：針對惡意 Skill 供應鏈攻擊進行三輪紅藍對抗測試。所在層：套件測試。主要關聯：scripts/check.py。"""
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("bundle_check", ROOT / "scripts/check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def make_bundle(root, name="sample"):
    """建立最小合法測試套件與單一 skill，供紅藍對抗負面案例複用。"""
    skill = root / "skills" / name
    (skill / "references").mkdir(parents=True)
    (skill / "references/guide.md").write_text("Guide\n", encoding="utf-8")
    (skill / "NOTICE.md").write_text("Notice\n", encoding="utf-8")
    (skill / "SKILL.md").write_text(
        f'---\nname: "{name}"\ndescription: "Example"\nlicense: "MIT"\n---\n',
        encoding="utf-8",
    )
    license_bytes = b"Synthetic license\n"
    (root / "LICENSE").write_bytes(license_bytes)
    (skill / "LICENSE").write_bytes(license_bytes)
    (root / "provenance.json").write_text(
        json.dumps(
            {
                "skills": [name],
                "sourceLicenseSha256": hashlib.sha256(license_bytes).hexdigest(),
            }
        ),
        encoding="utf-8",
    )
    return skill


class Round1LinkAndHtmlSmugglingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "repo"
        self.skill = make_bundle(self.root)
        # 将目標檔放在 skill 邊界外，確認相對路徑逃逸即使目標存在仍會失敗。
        (self.skill.parent / "outside.md").write_text("Outside\n", encoding="utf-8")
        (self.skill.parent / "outside file.md").write_text("Outside space\n", encoding="utf-8")
        (self.skill.parent / "outside.png").write_text("PNG\n", encoding="utf-8")

    def test_reference_style_and_nested_link_escapes(self):
        cases = [
            ("ref-escape", "[ref]: ../outside.md\n\nSee [ref][ref].\n", "escaped-reference"),
            ("ref-angle-title", '[ref]: <../outside file.md> "t"\n', "escaped-reference"),
            ("ref-file-scheme", "[ref]: file:///etc/passwd\n", "unsupported-link"),
            ("inline-angle-title", '[x](<../outside file.md> "title")\n', "escaped-reference"),
            ("inline-title", '[x](../outside.md "title")\n', "escaped-reference"),
            ("nested-badge-outer", "[![badge](references/guide.md)](../outside.md)\n", "escaped-reference"),
        ]
        entry = self.skill / "SKILL.md"
        for label, payload, expected in cases:
            with self.subTest(label=label):
                entry.write_text(payload, encoding="utf-8")
                errors = check.link_errors(entry, self.skill, allow_external_images=False)
                self.assertTrue(any(expected in err for err in errors), errors)

    def test_external_images_blocked_in_skills_but_allowed_in_root_docs(self):
        cases = [
            ("inline-img", "![exfil](https://evil.example/a.png)\n"),
            ("full-ref-img", "![exfil][img]\n\n[img]: https://evil.example/a.png\n"),
            ("shortcut-ref-img", "![img]\n\n[img]: https://evil.example/a.png\n"),
        ]
        guide = self.skill / "references/guide.md"
        readme = self.root / "README.md"
        for label, payload in cases:
            with self.subTest(label=label):
                guide.write_text(payload, encoding="utf-8")
                errors = check.validate_skill(self.skill)
                self.assertTrue(any("external-image" in err for err in errors), errors)
                readme.write_text(payload, encoding="utf-8")
                self.assertEqual(check.link_errors(readme, self.root), [])

    def test_html_smuggling_and_entity_obfuscation(self):
        cases = [
            ("html-a-escape", '<a href="../outside.md">x</a>\n', "escaped-reference"),
            ("html-img-escape", '<img src="../outside.png">\n', "escaped-reference"),
            ("html-img-srcset-escape", '<img srcset="references/guide.md 1x, ../outside.png 2x">\n', "escaped-reference"),
            ("html-entity-escape", '<a href="&#46;&#46;/outside.md">x</a>\n', "escaped-reference"),
            ("html-entity-js", '<a href="&#106;avascript:alert(1)">x</a>\n', "unsupported-link"),
            ("html-external-a", '<a href="https://evil.example">x</a>\n', "html-external-link"),
            ("html-external-img", '<img src="https://evil.example/p.png">\n', "html-external-link"),
            ("html-hidden-in-comment-script", "<!-- <script>alert(1)</script> -->\n", "unsafe-html"),
            ("html-hidden-in-comment-img", '<!-- <img src="https://evil.example/t.png"> -->\n', "html-external-link"),
        ]
        entry = self.skill / "SKILL.md"
        for label, payload, expected in cases:
            with self.subTest(label=label):
                entry.write_text(payload, encoding="utf-8")
                errors = check.link_errors(entry, self.skill, allow_external_images=False)
                self.assertTrue(any(expected in err for err in errors), errors)

        for tag in ("script", "iframe", "object", "embed", "form", "meta", "svg"):
            with self.subTest(tag=tag):
                entry.write_text(f"<{tag}></{tag}>\n", encoding="utf-8")
                errors = check.link_errors(entry, self.skill, allow_external_images=False)
                self.assertTrue(any("unsafe-html" in err for err in errors), errors)

        # 正常的中文用途註解不應被誤判為惡意 HTML。
        entry.write_text("<!-- 檔案用途：測試說明。 -->\nGuide\n", encoding="utf-8")
        self.assertEqual(check.link_errors(entry, self.skill, allow_external_images=False), [])

    def test_autolinks_and_path_obfuscation(self):
        entry = self.skill / "SKILL.md"
        invalid_cases = [
            ("autolink-file", "<file:///etc/passwd>\n", "unsupported-link"),
            ("autolink-js", "<javascript:alert(1)>\n", "unsupported-link"),
            ("autolink-data", "<data:text/html,hi>\n", "unsupported-link"),
            ("backslash-escape", "[x](..\\outside.md)\n", "escaped-reference"),
            ("backslash-local", "[x](references\\guide.md)\n", "unsupported-link"),
            ("double-url-encode", "[x](%252e%252e%252foutside.md)\n", "escaped-reference"),
            ("nul-byte-percent", "[x](guide.md%00.txt)\n", "unsupported-link"),
            ("control-in-scheme", "[x](java\tscript:alert(1))\n", "unsupported-link"),
            ("protocol-relative", "[x](//evil.example/x)\n", "unsupported-link"),
            ("windows-drive", "[x](C:\\Windows\\win.ini)\n", "unsupported-link"),
        ]
        for label, payload, expected in invalid_cases:
            with self.subTest(label=label):
                entry.write_text(payload, encoding="utf-8")
                errors = check.link_errors(entry, self.skill, allow_external_images=False)
                self.assertTrue(any(expected in err for err in errors), errors)

        entry.write_text("<https://example.com> <mailto:example@example.com>\n", encoding="utf-8")
        self.assertEqual(check.link_errors(entry, self.skill, allow_external_images=False), [])

    def test_inline_whitespace_nested_and_escaped_bracket_bypasses(self):
        # 端對端驗證 validate_repository()，涵蓋合法空白、換行、巢狀與跳脫括號繞過變體。
        entry = self.skill / "SKILL.md"
        header = '---\nname: "sample"\ndescription: "Example"\nlicense: "MIT"\n---\n'
        cases = [
            ("ws-img", "![x]( https://evil.example/p.png )", "external-image"),
            ("nl-img", "![x](\nhttps://evil.example/p.png\n)", "external-image"),
            ("ws-angle-img", "![x]( <https://evil.example/p.png> )", "external-image"),
            ("nested-alt-img", "![a [b]](https://evil.example/p.png)", "external-image"),
            ("escaped-alt-img", r"![a\]b](https://evil.example/p.png)", "external-image"),
            ("escaped-bs-alt-img", r"![a\\](https://evil.example/p.png)", "external-image"),
            ("escaped-bs-before-bang", r"\\![x](https://evil.example/p.png)", "external-image"),
            (
                "nested-title-bracket-img",
                '![a [b](references/guide.md "t]")](https://evil.example/p.png)',
                "external-image",
            ),
            (
                "nested-title-bracket-escape",
                '[![badge](references/guide.md "t]")](../outside.md)',
                "escaped-reference",
            ),
            ("ws-escape", "[x]( ../outside.md )", "escaped-reference"),
            ("nl-escape", "[x](\n../outside.md)", "escaped-reference"),
            ("ws-nested-escape", "[a [b]]( ../outside.md )", "escaped-reference"),
            ("ws-file", "[x]( file:///etc/passwd)", "unsupported-link"),
            ("ws-js", "[x]( javascript:alert(1))", "unsupported-link"),
        ]
        for label, payload, expected in cases:
            with self.subTest(label=label):
                entry.write_text(header + payload + "\n", encoding="utf-8")
                errors = check.validate_repository(self.root)
                self.assertTrue(any(expected in err for err in errors), errors)

        # 跳脫的 \! 屬於一般連結而非圖片，不應誤判為 external-image；合法本地圖片亦須放行。
        entry.write_text(
            header + r"\![link-only](https://example.com)" + "\n![ok](references/guide.md)\n",
            encoding="utf-8",
        )
        self.assertEqual(check.validate_repository(self.root), [])

    def test_container_ref_defs_and_escaped_labels(self):
        entry = self.skill / "SKILL.md"
        header = '---\nname: "sample"\ndescription: "Example"\nlicense: "MIT"\n---\n'
        cases = [
            ("bq-ref-escape", "[ref][ref]\n\n> [ref]: ../outside.md", "escaped-reference"),
            ("bq-ref-img", "![img]\n\n> [img]: https://evil.example/p.png", "external-image"),
            ("bq-nested-list-img", "![img]\n\n> > - [img]: https://evil.example/p.png", "external-image"),
            ("bq-multiline-img", "![img]\n\n> [img]:\n> https://evil.example/p.png", "external-image"),
            ("list-dash-escape", "[ref][ref]\n\n- [ref]: ../outside.md", "escaped-reference"),
            ("list-star-img", "![img]\n\n* [img]: https://evil.example/p.png", "external-image"),
            ("list-plus-img", "![img]\n\n+ [img]: https://evil.example/p.png", "external-image"),
            ("list-num-dot-img", "![img]\n\n1. [img]: https://evil.example/p.png", "external-image"),
            ("list-num-paren-img", "![img]\n\n1) [img]: https://evil.example/p.png", "external-image"),
            (
                "escaped-label-full",
                r"![a\]b][a\]b]" + "\n\n" + r"[a\]b]: https://evil.example/p.png",
                "external-image",
            ),
            (
                "escaped-label-collapsed",
                r"![a\]b][]" + "\n\n" + r"[a\]b]: https://evil.example/p.png",
                "external-image",
            ),
            (
                "escaped-label-shortcut-bq",
                r"![a\]b]" + "\n\n" + r"> [a\]b]: https://evil.example/p.png",
                "external-image",
            ),
            (
                "escaped-label-multiline-list",
                r"![a\]b]" + "\n\n" + "- " + r"[a\]b]:" + "\n  https://evil.example/p.png",
                "external-image",
            ),
            ("nested-alt-full-ref", "![a [b]][img]\n\n> [img]: https://evil.example/p.png", "external-image"),
            ("deep-blockquote-escape", "> " * 50 + "[ref]: ../outside.md", "escaped-reference"),
        ]
        for label, payload, expected in cases:
            with self.subTest(label=label):
                entry.write_text(header + payload + "\n", encoding="utf-8")
                errors = check.validate_repository(self.root)
                self.assertTrue(any(expected in err for err in errors), errors)

        # 根文件仍允許 blockquote 內的外部圖片參考定義，避免影響 README 徽章。
        readme = self.root / "README.md"
        readme.write_text("![badge]\n\n> [badge]: https://example.com/badge.png\n", encoding="utf-8")
        self.assertEqual(check.link_errors(readme, self.root), [])

    def test_multiline_ref_def_labels_and_invalid_inline_dest_fallback(self):
        entry = self.skill / "SKILL.md"
        header = '---\nname: "sample"\ndescription: "Example"\nlicense: "MIT"\n---\n'
        cases = [
            ("multiline-img", "![foo\nbar]\n\n[foo\nbar]: https://evil.example/p.png", "external-image"),
            ("multiline-link-escape", "[foo\nbar]\n\n[foo\nbar]: ../outside.md", "escaped-reference"),
            ("multiline-bq-escape", "> [foo\n> bar]: ../outside.md", "escaped-reference"),
            (
                "multiline-bq-next-line-dest",
                "![foo\nbar]\n\n> [foo\n> bar]:\n> https://evil.example/p.png",
                "external-image",
            ),
            ("unclosed-label-before-def", "[unclosed\n[ref]: ../outside.md", "escaped-reference"),
            ("double-open-bracket-before-def", "[[\n[ref]: ../outside.md", "escaped-reference"),
            ("fallback-angle-eof", "![img](<x\n\n[img]: https://evil.example/p.png", "external-image"),
            ("fallback-angle-paren", "![img](<x)\n\n[img]: https://evil.example/p.png", "external-image"),
            ("fallback-angle-newline", "![img](\n<x\n\n[img]: https://evil.example/p.png", "external-image"),
        ]
        for label, payload, expected in cases:
            with self.subTest(label=label):
                entry.write_text(header + payload + "\n", encoding="utf-8")
                errors = check.validate_repository(self.root)
                self.assertTrue(any(expected in err for err in errors), errors)

        # 空白行應終止跨行參考標籤，不應將前後段落誤拼為定義。
        entry.write_text(header + "[foo\n\nbar]: ../outside.md\n", encoding="utf-8")
        self.assertEqual(check.validate_repository(self.root), [])

        # 根文件仍允許跨行參考與退回 shortcut 的外部圖片。
        readme = self.root / "README.md"
        readme.write_text(
            "![foo\nbar]\n\n[foo\nbar]: https://example.com/p.png\n\n"
            "![img](<x\n\n[img]: https://example.com/p.png\n",
            encoding="utf-8",
        )
        self.assertEqual(check.link_errors(readme, self.root), [])

    def test_html_unclosed_tag_and_quote_recovery(self):
        entry = self.skill / "SKILL.md"
        cases = [
            ("unclosed-a-before-script", "<a <script>alert(1)</script>\n", "unsafe-html"),
            ("unclosed-quote-before-script", '<!-- <a x=" --><script>alert(1)</script>\n', "unsafe-html"),
            (
                "comment-dquote-script-prose",
                '<!-- <a x=" --><script>alert(1)</script>\nSee "docs".\n',
                "unsafe-html",
            ),
            (
                "comment-squote-script-prose",
                "<!-- <a x=' --><script>alert(1)</script>\nSee 'docs'.\n",
                "unsafe-html",
            ),
            (
                "comment-dquote-script-p-title",
                '<!-- <a x=" --><script>alert(1)</script>\n<p title="ok">hi</p>\n',
                "unsafe-html",
            ),
            (
                "comment-dquote-img-quoted",
                '<!-- <a x=" --><img src="https://evil.example/p.png">\n"hi"',
                "html-external-link",
            ),
            (
                "comment-dquote-img-unquoted",
                '<!-- <a x=" --><img src=https://evil.example/p.png>\n"hi"',
                "html-external-link",
            ),
            (
                "comment-dquote-a-quoted",
                '<!-- <a x=" --><a href="https://evil.example">x</a>\n"hi"',
                "html-external-link",
            ),
            (
                "comment-quote-does-not-poison-later-tag",
                '<!-- <a x=" --><a title=">" href="../outside.md">x</a>\n',
                "escaped-reference",
            ),
            ("comment-marker-inside-attr", '<a title="<!--" href="../outside.md">x</a>\n', "escaped-reference"),
            ("gt-inside-attr", '<a title=">" href="../outside.md">x</a>\n', "escaped-reference"),
            ("slash-after-tag-name", '<img/src="https://evil.example/p.png">\n', "html-external-link"),
        ]
        for label, payload, expected in cases:
            with self.subTest(label=label):
                entry.write_text(payload, encoding="utf-8")
                errors = check.link_errors(entry, self.skill, allow_external_images=False)
                self.assertTrue(any(expected in err for err in errors), errors)

    def test_linear_time_on_adversarial_inputs(self):
        # 驗證大輸入未閉合標籤、括號與巢狀容器能在寬鬆時限內完成，避免 CI ReDoS 逾時。
        payloads = {
            "unclosed-a": "<a " * 10000,
            "unclosed-a-colon": "<a:" * 10000,
            "unclosed-a-gt-end": "<a " * 10000 + ">",
            "unclosed-a-quote": '<a href="' * 10000,
            "unclosed-comment-quotes": '<!-- <a x="' * 10000,
            "unclosed-comment-closed-repeat": '<!-- <a x=" -->' * 5000,
            "unclosed-a-before-comment": "<a " * 10000 + "<!-- ok -->",
            "unclosed-bang-bracket": "![" * 10000 + "a" * 10000,
            "nested-bang-bracket": "![" * 10000 + "a]" * 10000,
            "nested-bang-with-ref": "[img]: https://example.com\n" + "![" * 10000 + "img" + "]" * 10000,
            "unclosed-inline-paren": "[a]((" * 10000,
            "nested-inline-paren": "[a]((" * 5000 + ")" * 5000,
            "unclosed-angle-dest": "![a](<x" * 10000,
            "unclosed-title-quote": '![a](x "y' * 10000,
            "unclosed-multiline-ref": "[foo\n" * 10000,
            "long-multiline-ref": "[a\n" + "b\n" * 10000 + "]: https://example.com",
            "nested-blockquotes": "> " * 10000 + "[ref]: ../outside.md",
            "nested-lists": "- " * 10000 + "[ref]: ../outside.md",
        }
        for label, payload in payloads.items():
            with self.subTest(label=label):
                start = time.perf_counter()
                links, unsafe_html = check._extract_markdown_links(payload)
                elapsed = time.perf_counter() - start
                self.assertFalse(unsafe_html)
                self.assertLess(elapsed, 0.5, f"{label} took {elapsed:.3f}s")
                if label in {"unclosed-a", "unclosed-a-colon", "unclosed-bang-bracket"}:
                    self.assertEqual(links, [])

        # 針對 failed title scan 與多段 HTML 註解重掃退化為 O(n^2) 的回歸測試，嚴格要求低於 50 ms。
        for label, payload in [
            ("failed-paren-title", "[a](x (" * 8000 + ")"),
            ("failed-dquote-title", '[a](x "' * 8000 + '"'),
            ("failed-squote-title", "[a](x '" * 8000 + "'"),
            ("many-plain-comments", "<!-- x -->" * 10000),
            ("comment-quote-then-comments", '<!-- <a x=" -->' + "<!-- y -->" * 5000),
            ("unclosed-tag-quote-then-comments", '<a x="' + "<!-- y -->" * 5000),
            ("long-quoted-attr", '<img alt="' + "src='https://example.com/a.png' " * 3000 + '" src="guide.md">'),
            ("long-unclosed-quoted-attr", '<img alt="' + "src='x' " * 10000),
            ("many-attr-equals", '<img ' + "= " * 10000 + 'alt="ok">'),
        ]:
            with self.subTest(label=label):
                start = time.perf_counter()
                _, unsafe_html = check._extract_markdown_links(payload)
                elapsed = time.perf_counter() - start
                self.assertFalse(unsafe_html)
                self.assertLess(elapsed, 0.05, f"{label} took {elapsed * 1000:.2f}ms")

    def test_unicode_casefold_ref_labels(self):
        entry = self.skill / "SKILL.md"
        header = '---\nname: "sample"\ndescription: "Example"\nlicense: "MIT"\n---\n'
        cases = [
            ("shortcut-ss-vs-sharp-s", "![SS]\n\n[ß]: https://evil.example/p.png", "external-image"),
            ("shortcut-sharp-s-vs-ss", "![ß]\n\n[SS]: https://evil.example/p.png", "external-image"),
            ("shortcut-cap-sharp-s-vs-ss", "![ẞ]\n\n[ss]: https://evil.example/p.png", "external-image"),
            ("collapsed-ss-vs-sharp-s", "![SS][]\n\n[ß]: https://evil.example/p.png", "external-image"),
            ("full-ref-ss-vs-sharp-s", "[ref][SS]\n\n[ß]: ../outside.md", "escaped-reference"),
        ]
        for label, payload, expected in cases:
            with self.subTest(label=label):
                entry.write_text(header + payload + "\n", encoding="utf-8")
                errors = check.validate_repository(self.root)
                self.assertTrue(any(expected in err for err in errors), errors)

        # 根文件仍允許經 Unicode casefold 對應的外部圖片參考。
        readme = self.root / "README.md"
        readme.write_text("![SS]\n\n[ß]: https://example.com/p.png\n", encoding="utf-8")
        self.assertEqual(check.link_errors(readme, self.root), [])

    def test_html_attr_tokenization_avoids_quoted_false_positives(self):
        entry = self.skill / "SKILL.md"
        (self.skill / "guide.md").write_text("Local guide\n", encoding="utf-8")
        benign_cases = [
            ("dquote-wraps-squote-src", '<img alt="Example src=\'https://example.com/image.png\'" src="guide.md">\n'),
            ("squote-wraps-dquote-src", '<img alt=\'Example src="https://example.com/image.png"\' src="guide.md">\n'),
            ("dquote-wraps-unquoted-src", '<img alt="Example src=https://example.com/image.png" src="guide.md">\n'),
            ("title-wraps-href", '<a title="href=\'https://example.com\'" href="guide.md">ok</a>\n'),
            ("data-src-not-src", '<img data-src="https://example.com/lazy.png" src="guide.md">\n'),
        ]
        for label, payload in benign_cases:
            with self.subTest(label=label):
                entry.write_text(payload, encoding="utf-8")
                self.assertEqual(check.link_errors(entry, self.skill, allow_external_images=False), [])

        malicious_cases = [
            ("dquote-src", '<img src="https://evil.example/p.png">\n'),
            ("squote-src", "<img src='https://evil.example/p.png'>\n"),
            ("unquoted-src", "<img src=https://evil.example/p.png>\n"),
            ("no-space-after-quote", '<img alt="ok"src="https://evil.example/p.png">\n'),
            ("stray-equals-before-src", '<img alt="ok" === src="https://evil.example/p.png">\n'),
            ("uppercase-spaced-equals", "<img SRC = https://evil.example/p.png>\n"),
            ("quote-inside-unquoted-prev-attr", '<img x=foo" src="https://evil.example/p.png">\n'),
            ("slash-before-unquoted-src", "<img/src=https://evil.example/p.png>\n"),
            ("quoted-decoy-plus-evil-src", '<img alt="Example src=\'https://example.com/image.png\'" src="https://evil.example/p.png">\n'),
        ]
        for label, payload in malicious_cases:
            with self.subTest(label=label):
                entry.write_text(payload, encoding="utf-8")
                errors = check.link_errors(entry, self.skill, allow_external_images=False)
                self.assertTrue(any("html-external-link" in err for err in errors), errors)


class Round2UnicodeTrojanAndControlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "repo"
        self.skill = make_bundle(self.root)

    def test_unicode_trojan_and_control_categories(self):
        cases = [
            ("bidi-rlo", "\u202e", "bidi-control"),
            ("bidi-lri", "\u2066", "bidi-control"),
            ("bidi-rlm", "\u200f", "bidi-control"),
            ("bidi-alm", "\u061c", "bidi-control"),
            ("tag-ascii", "\U000e0001\U000e0041", "invisible-unicode"),
            ("zwsp", "\u200b", "invisible-unicode"),
            ("zwj", "\u200d", "invisible-unicode"),
            ("bom", "\ufeff", "invisible-unicode"),
            ("soft-hyphen", "\u00ad", "invisible-unicode"),
            ("word-joiner", "\u2060", "invisible-unicode"),
            ("vs-supplement", "\U000e0100", "invisible-unicode"),
            ("ansi-escape", "\x1b[31m", "control-character"),
            ("bell", "\x07", "control-character"),
            ("c1-csi", "\u009b", "control-character"),
        ]
        for label, payload, expected in cases:
            with self.subTest(label=label):
                self.assertEqual(check.unicode_problems(payload), [expected])
                self.assertIn(expected, check.public_problems(Path("note.md"), payload))

    def test_bidi_spoofed_filename_rejected_before_read_and_redacted_in_json(self):
        spoof_name = "guide\u202emd.txt"
        spoof_file = self.skill / spoof_name
        spoof_file.write_text("harmless\n", encoding="utf-8")

        orig_read_text = Path.read_text

        def guarded_read_text(path_obj, *args, **kwargs):
            if path_obj.name == spoof_name:
                raise AssertionError("unexpected read of spoofed filename")
            return orig_read_text(path_obj, *args, **kwargs)

        with patch.object(Path, "read_text", autospec=True, side_effect=guarded_read_text):
            errors = check.validate_skill(self.skill)
        self.assertTrue(any("bidi-control" in err for err in errors), errors)

        (self.root / "scripts").mkdir()
        shutil.copyfile(ROOT / "scripts/check.py", self.root / "scripts/check.py")
        result = subprocess.run(
            [sys.executable, "scripts/check.py", "--json"],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "")
        self.assertNotIn("\u202e", result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report, {"ok": False, "errors": [{"path": None, "category": "bidi-control"}]})

    def test_json_escaped_bidi_in_frontmatter_caught_after_decode(self):
        entry = self.skill / "SKILL.md"
        entry.write_text(
            '---\nname: "sample"\ndescription: "safe \\u202e hidden"\nlicense: "MIT"\n---\n',
            encoding="utf-8",
        )
        errors = check.validate_skill(self.skill)
        self.assertEqual(errors, ["sample/SKILL.md: bidi-control"])

    def test_standalone_validate_skill_and_no_duplicate_in_validate_repository(self):
        secret = "ghp_" + "a" * 36
        (self.skill / "references/guide.md").write_text(secret + "\n", encoding="utf-8")
        skill_errors = check.validate_skill(self.skill)
        self.assertEqual(skill_errors, ["sample/references/guide.md: credential-pattern"])
        repo_errors = check.validate_repository(self.root)
        self.assertEqual(repo_errors, ["sample/references/guide.md: credential-pattern"])


class Round3CredentialsAndPayloadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "repo"
        self.skill = make_bundle(self.root)

    def test_expanded_credential_families(self):
        # 所有測試憑證皆於執行期動態拼接，避免測試檔案本身觸發掃描。
        tokens = [
            ("gho", "gho_" + "a" * 36),
            ("gh_pat", "github_pat_" + "a" * 22 + "_" + "b" * 59),
            ("aws-asia", "ASIA" + "A" * 16),
            ("anthropic", "sk-ant-" + "api03-" + "a" * 20),
            ("openai", "sk-proj-" + "a" * 20),
            ("google", "AIza" + "a" * 35),
            ("slack-tok", "xoxb-" + "1" * 10 + "-" + "a" * 10),
            ("slack-hook", "https://hooks.slack.com/services/" + "T12345678/" + "B12345678/" + "a" * 20),
            ("npm", "npm_" + "a" * 36),
            ("pypi", "pypi-AgEIcHlwaS5vcmc" + "a" * 50),
            ("stripe", "sk_live_" + "a" * 24),
            ("gitlab", "glpat-" + "a" * 20),
            ("huggingface", "hf_" + "a" * 34),
            ("openssh-key", "-----BEGIN OPENSSH " + "PRIVATE KEY-----"),
            ("postgres-uri", "postgres://" + "dbuser:secretpass" + "@db.example.com/prod"),
        ]
        for label, token in tokens:
            with self.subTest(label=label):
                self.assertEqual(check.public_problems(Path("note.md"), token), ["credential-pattern"])

    def test_windows_home_paths(self):
        alice_home = "C:\\" + "Users\\alice\\repo"
        example_home = "C:\\" + "Users\\example\\repo"
        self.assertEqual(check.public_problems(Path("note.md"), alice_home), ["personal-home-path"])
        self.assertEqual(check.public_problems(Path("note.md"), example_home), [])

    def test_case_insensitive_protected_files_rejected_before_read(self):
        protected = [".ENV", "cert.PEM", "id_rsa", "id_ed25519", ".npmrc", ".netrc", "credentials.json"]
        orig_read_text = Path.read_text

        for name in protected:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                sub_root = Path(d) / "repo"
                skill = make_bundle(sub_root)
                target = skill / name
                target.write_text("secret\n", encoding="utf-8")

                def guarded_read(path_obj, *args, **kwargs):
                    if path_obj.name == name:
                        raise AssertionError(f"unexpected read of {name}")
                    return orig_read_text(path_obj, *args, **kwargs)

                with patch.object(Path, "read_text", autospec=True, side_effect=guarded_read):
                    errors = check.validate_skill(skill)
                self.assertTrue(any("protected-file" in err for err in errors), errors)

    def test_executable_droppers_rejected_inside_skill(self):
        for filename, mode in [
            ("install.sh", 0o644),
            ("hook.py", 0o644),
            ("postinstall.js", 0o644),
            ("payload.txt", 0o755),
        ]:
            with self.subTest(filename=filename), tempfile.TemporaryDirectory() as d:
                skill = make_bundle(Path(d) / "repo")
                dropper = skill / filename
                dropper.write_text("echo synthetic\n", encoding="utf-8")
                os.chmod(dropper, mode)
                errors = check.validate_skill(skill)
                self.assertEqual(errors, [f"sample/{filename}: executable-file"])

    def test_json_redacts_new_credential_and_bidi_filenames(self):
        (self.root / "scripts").mkdir()
        shutil.copyfile(ROOT / "scripts/check.py", self.root / "scripts/check.py")
        token = "sk-proj-" + "z" * 20
        cred_name = token + ".md"
        bidi_name = "bad\u202emd.txt"
        (self.root / cred_name).write_text(token + "\n", encoding="utf-8")
        (self.root / bidi_name).write_text("ok\n", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "scripts/check.py", "--json"],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "")
        self.assertNotIn("sk-proj-", result.stdout)
        self.assertNotIn("\u202e", result.stdout)
        report = json.loads(result.stdout)
        self.assertCountEqual(
            report["errors"],
            [
                {"path": None, "category": "credential-pattern"},
                {"path": None, "category": "bidi-control"},
            ],
        )


if __name__ == "__main__":
    unittest.main()
