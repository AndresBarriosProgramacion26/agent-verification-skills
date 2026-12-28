#!/usr/bin/env python3
"""檔案用途：用標準函式庫驗證套件完整、相對連結與供應鏈安全邊界。所在層：維護檢查。主要關聯：tests/test_bundle.py、tests/test_supply_chain_hardening.py、provenance.json。"""
import argparse
import hashlib
import html
import json
import re
import stat
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
IGNORED = {".git", "__pycache__", ".venv", "node_modules", "dist"}

# 惡意 Skill 常見的敏感檔名與副檔名；比對時一律轉小寫以防大小寫繞過。
PROTECTED_FILENAMES = {
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "credentials.json",
}
PROTECTED_SUFFIXES = {".pem", ".p12", ".pfx", ".key", ".p8", ".jks", ".keystore", ".kdbx"}

# 純文字 Skill 資料夾禁止夾帶可執行檔或腳本 dropper。
SKILL_EXECUTABLE_SUFFIXES = {
    ".sh",
    ".bash",
    ".zsh",
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".rb",
    ".pl",
    ".php",
    ".ps1",
    ".bat",
    ".cmd",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
}

# 涵蓋常見雲端、AI、套件庫、通訊軟體與資料庫連線字串憑證。
CREDENTIAL_RE = re.compile(
    r"gh[pousr]_[A-Za-z0-9]{36}"
    r"|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}"
    r"|(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}"
    r"|sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{20,}"
    r"|sk-(?:proj|svcacct|live|test)-[A-Za-z0-9_-]{20,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|xox[baprs]-[0-9]{10,13}-[0-9A-Za-z-]{10,}"
    r"|https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}"
    r"|npm_[A-Za-z0-9]{36}"
    r"|pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}"
    r"|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r"|hf_[A-Za-z0-9]{34,}"
    r"|-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
    r"|(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss)://[^/\s:@]+:[^/\s@]+@[^\s]+"
)

# 本機路徑偵測同時涵蓋 POSIX 與 Windows 家目錄，但放行文件示範用的 example。
POSIX_HOME_RE = re.compile(r"/(?:Users|home)/(?!example(?:/|\b))[^/\s]+")
WINDOWS_HOME_RE = re.compile(r"[A-Za-z]:\\Users\\(?!example(?:\\|\b))[^\\\s]+")

# 以純 ASCII 跳脫字元表達隱形與雙向控制碼，避免檢查器本身誤觸自己設定的規則。
BIDI_CONTROL_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")
INVISIBLE_UNICODE_RE = re.compile(
    r"[\u200b-\u200d\u2060-\u2064\ufeff\u00ad\u034f\u180e\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u0080-\u009f]")
ASCII_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

# Markdown 與 HTML 連結偷渡掃描規則。
INLINE_LINK_RE = re.compile(r"(!?\[[^\[\]]*\])\((?:<([^>\n]+)>|([^ \n\r)]+))")
NESTED_OUTER_LINK_RE = re.compile(r"\]\((?:<([^>\n]+)>|([^ \n\r)]+))")
REF_DEF_RE = re.compile(r"(?m)^\s{0,3}\[([^\]]+)\]:\s*(?:<([^>\n]+)>|([^ \n\r]+))")
REF_IMAGE_FULL_RE = re.compile(r"!\[([^\]]*)\]\[([^\]]*)\]")
REF_IMAGE_SHORTCUT_RE = re.compile(r"!\[([^\]]+)\](?![ \t]*[\(\[])")
AUTOLINK_RE = re.compile(r"<([a-zA-Z][a-zA-Z0-9+.-]*:[^<>\s]+)>")
HTML_TAG_RE = re.compile(r"""<([a-zA-Z][a-zA-Z0-9:-]*)\b((?:"[^"]*"|'[^']*'|[^>"'])*)>""")
HTML_ATTR_RE = re.compile(
    r"""(?i)\b(href|src|srcset|xlink:href|data|action|formaction)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"""
)
DANGEROUS_HTML_TAGS = {"script", "iframe", "object", "embed", "form", "meta", "base", "svg", "style"}
HTML_LINK_TAGS = {"a", "img", "link", "area", "source", "audio", "video", "track"}


def unicode_problems(text):
    """檢查雙向排版欺騙、Unicode Tag 隱形指令與終端控制字元。"""
    problems = []
    if BIDI_CONTROL_RE.search(text):
        problems.append("bidi-control")
    if INVISIBLE_UNICODE_RE.search(text):
        problems.append("invisible-unicode")
    if CONTROL_CHAR_RE.search(text):
        problems.append("control-character")
    return problems


def public_problems(path, content):
    problems = []
    if (
        any(
            part.lower() in PROTECTED_FILENAMES or part.lower().startswith(".env.")
            for part in path.parts
        )
        or path.suffix.lower() in PROTECTED_SUFFIXES
    ):
        problems.append("protected-file")
    if CREDENTIAL_RE.search(content):
        problems.append("credential-pattern")
    if POSIX_HOME_RE.search(content) or WINDOWS_HOME_RE.search(content):
        problems.append("personal-home-path")
    # 同時檢查路徑與內容，先在讀檔前攔截 Bidi 檔名偽裝。
    for issue in unicode_problems(path.as_posix()) + unicode_problems(content):
        if issue not in problems:
            problems.append(issue)
    return problems


def _multi_unquote(value, rounds=3):
    """多輪 URL 解碼，防止 %252e%252e 雙重編碼逃逸目錄邊界。"""
    current = value
    for _ in range(rounds):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return current


def _extract_markdown_links(text):
    """抽取 inline、巢狀外層、參考式、自動連結與 HTML 標籤，並標記危險標籤。"""
    links = []
    unsafe_html_found = False
    seen_bracket_ends = set()

    for match in INLINE_LINK_RE.finditer(text):
        bracket_end = match.end(1) - 1
        seen_bracket_ends.add(bracket_end)
        is_image = match.group(1).startswith("!")
        target = match.group(2) if match.group(2) is not None else match.group(3)
        links.append((target, is_image, False))

    # 補抓 [![badge](...)](../outside.md) 這類巢狀連結的外層目標。
    for match in NESTED_OUTER_LINK_RE.finditer(text):
        if match.start() in seen_bracket_ends:
            continue
        target = match.group(1) if match.group(1) is not None else match.group(2)
        links.append((target, False, False))

    ref_defs = {}
    for match in REF_DEF_RE.finditer(text):
        label = re.sub(r"\s+", " ", match.group(1).strip().lower())
        target = match.group(2) if match.group(2) is not None else match.group(3)
        ref_defs.setdefault(label, target)
        links.append((target, False, False))

    for match in REF_IMAGE_FULL_RE.finditer(text):
        raw_label = match.group(2) if match.group(2) else match.group(1)
        label = re.sub(r"\s+", " ", raw_label.strip().lower())
        if label in ref_defs:
            links.append((ref_defs[label], True, False))

    for match in REF_IMAGE_SHORTCUT_RE.finditer(text):
        label = re.sub(r"\s+", " ", match.group(1).strip().lower())
        if label in ref_defs:
            links.append((ref_defs[label], True, False))

    for match in AUTOLINK_RE.finditer(text):
        links.append((match.group(1), False, False))

    # 不先剝除 HTML 註解，才能抓出藏在 <!-- ... --> 裡的惡意標籤，同時放行純文字用途註解。
    for tag_match in HTML_TAG_RE.finditer(text):
        tag = tag_match.group(1).lower()
        attrs_text = tag_match.group(2)
        if tag in DANGEROUS_HTML_TAGS:
            unsafe_html_found = True
            continue
        if tag not in HTML_LINK_TAGS:
            continue
        for attr_match in HTML_ATTR_RE.finditer(attrs_text):
            attr = attr_match.group(1).lower()
            raw_val = next(
                (group for group in (attr_match.group(2), attr_match.group(3), attr_match.group(4)) if group is not None),
                "",
            )
            candidates = (
                [item.strip().split()[0] for item in raw_val.split(",") if item.strip()]
                if attr == "srcset"
                else [raw_val]
            )
            is_image = tag == "img" or attr in {"src", "srcset"}
            for candidate in candidates:
                links.append((html.unescape(candidate), is_image, True))

    return links, unsafe_html_found


def _validate_link_target(path, boundary, raw_link, *, is_image=False, from_html=False, allow_external_images=True):
    """驗證單一連結目標，阻擋控制字元混淆、外部圖床偷渡、跨平台跳脫與不存在引用。"""
    if ASCII_CONTROL_RE.search(raw_link):
        return f"{path.name}: unsupported-link"
    deep_raw = _multi_unquote(raw_link)
    if ASCII_CONTROL_RE.search(deep_raw):
        return f"{path.name}: unsupported-link"

    parsed = urlsplit(raw_link)
    if parsed.scheme in {"https", "http", "mailto"}:
        if from_html:
            return f"{path.name}: html-external-link"
        if is_image and not allow_external_images and parsed.scheme in {"https", "http"}:
            return f"{path.name}: external-image"
        return None
    if parsed.scheme or parsed.netloc:
        return f"{path.name}: unsupported-link"

    single_decoded = unquote(parsed.path)
    deep_decoded = _multi_unquote(parsed.path)
    if ASCII_CONTROL_RE.search(deep_decoded):
        return f"{path.name}: unsupported-link"

    boundary_resolved = boundary.resolve()
    # 反斜線在 Windows 會變成目錄分隔，即便未逃逸也非可攜 Markdown 路徑。
    if "\\" in parsed.path or "\\" in deep_decoded:
        normalized = deep_decoded.replace("\\", "/")
        target = (path.parent / normalized).resolve()
        if not target.is_relative_to(boundary_resolved):
            return f"{path.name}: escaped-reference"
        return f"{path.name}: unsupported-link"

    if parsed.path:
        target = (path.parent / single_decoded).resolve()
        deep_target = (path.parent / deep_decoded).resolve()
        # 先核對邊界，不能因為作者機器剛好有那個檔案就把跨目錄相依判成通過。
        if not target.is_relative_to(boundary_resolved) or not deep_target.is_relative_to(boundary_resolved):
            return f"{path.name}: escaped-reference"
        if not target.is_file():
            return f"{path.name}: missing-reference"
    return None


def link_errors(path, boundary, *, allow_external_images=True):
    errors = []
    text = path.read_text()
    links, unsafe_html_found = _extract_markdown_links(text)
    if unsafe_html_found:
        errors.append(f"{path.name}: unsafe-html")
    for raw_link, is_image, from_html in links:
        error = _validate_link_target(
            path,
            boundary,
            raw_link,
            is_image=is_image,
            from_html=from_html,
            allow_external_images=allow_external_images,
        )
        if error:
            errors.append(error)
    return errors


def validate_skill(skill):
    errors = []
    # 先拒絕連結再讀任何內容，避免檢查器自己跟著連結讀到套件以外的檔案。
    if skill.is_symlink():
        return [f"{skill.name}: symlink"]
    for path in sorted(skill.rglob("*")):
        if path.is_symlink():
            errors.append(f"{skill.name}/{path.name}: symlink")
    if errors:
        return errors
    for name in ["SKILL.md", "LICENSE", "NOTICE.md", "references/guide.md"]:
        if not (skill / name).is_file():
            errors.append(f"{skill.name}/{name}: missing-file")
    entry = skill / "SKILL.md"
    if not entry.is_file():
        return errors
    frontmatter_unicode = set()
    try:
        match = re.match(r"\A---\n(.*?)\n---\n", entry.read_text(), re.S)
        if not match:
            raise ValueError("frontmatter")
        # 本套件刻意只用 JSON 引號字串這個 YAML 子集，不自行實作通用 YAML parser。
        fields = {}
        for line in match[1].splitlines():
            key, value = line.split(":", 1)
            if key in fields:
                raise ValueError("duplicate field")
            fields[key] = json.loads(value)
        if set(fields) != {"name", "description", "license"} or any(not isinstance(v, str) or not v.strip() for v in fields.values()):
            raise ValueError("fields")
        # JSON 字串解碼後再掃一次 Unicode，才能抓出 \u202e 跳脫隱藏的木馬指令。
        for value in fields.values():
            for issue in unicode_problems(value):
                frontmatter_unicode.add(issue)
                errors.append(f"{skill.name}/SKILL.md: {issue}")
        name = fields["name"]
        if name != skill.name or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name) or len(name) > 64:
            raise ValueError("name")
        if len(fields["description"]) > 1024 or fields["license"] != "MIT":
            raise ValueError("metadata")
    except (ValueError, TypeError):
        errors.append(f"{skill.name}: invalid-frontmatter")
    for path in sorted(skill.rglob("*")):
        if path.is_symlink():
            errors.append(f"{skill.name}/{path.name}: symlink")
            continue
        if not path.is_file():
            continue
        rel = path.relative_to(skill)
        rel_str = rel.as_posix()
        # 純文字 Skill 不允許夾帶可執行檔、腳本副檔名或帶執行位元的檔案。
        if path.suffix.lower() in SKILL_EXECUTABLE_SUFFIXES or (
            path.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        ):
            errors.append(f"{skill.name}/{rel_str}: executable-file")
        # 先拒絕敏感檔名與偽裝檔名，不為了掃描而讀取檔案內容。
        problems = public_problems(rel, "")
        if not problems:
            try:
                content = path.read_text()
            except UnicodeDecodeError:
                problems = ["unexpected-binary"]
            else:
                problems = public_problems(rel, content)
                if path.suffix == ".md":
                    errors.extend(link_errors(path, skill, allow_external_images=False))
                    if path.name != "NOTICE.md" and re.search(
                        r"dance[- ]stamp|jia[- ]jian[- ]log|patient_id|RECORD_COMPARE\.md",
                        content,
                        re.I,
                    ):
                        errors.append(f"{skill.name}/{path.name}: product-dependency")
        for problem in problems:
            if rel_str == "SKILL.md" and problem in frontmatter_unicode:
                continue
            errors.append(f"{skill.name}/{rel_str}: {problem}")
    return errors


def validate_repository(root):
    errors = []
    for path in sorted(root.rglob("*")):
        if not any(part in IGNORED for part in path.relative_to(root).parts) and path.is_symlink():
            errors.append(f"{path.relative_to(root)}: symlink")
    if errors:
        return errors
    provenance = json.loads((root / "provenance.json").read_text())
    skills = sorted((path for path in (root / "skills").iterdir() if path.is_dir()), key=lambda p: p.name)
    if {p.name for p in skills} != set(provenance["skills"]):
        errors.append("skills: provenance-mismatch")
    license_bytes = (root / "LICENSE").read_bytes()
    if hashlib.sha256(license_bytes).hexdigest() != provenance["sourceLicenseSha256"]:
        errors.append("LICENSE: source-notice-changed")
    for skill in skills:
        errors.extend(validate_skill(skill))
        if (skill / "LICENSE").is_file() and (skill / "LICENSE").read_bytes() != license_bytes:
            errors.append(f"{skill.name}: license-mismatch")
    skill_dirs = {skill.resolve() for skill in skills}
    for path in sorted(root.rglob("*")):
        if any(part in IGNORED for part in path.relative_to(root).parts):
            continue
        if path.is_symlink():
            errors.append(f"{path.relative_to(root)}: symlink")
            continue
        if not path.is_file():
            continue
        # 既有的 skill 目錄已由 validate_skill 完整驗證，避免同一檔案重複回報兩次。
        if any(skill_dir in path.resolve().parents for skill_dir in skill_dirs):
            continue
        relative = path.relative_to(root)
        # 先拒絕敏感檔名，不為了掃描而讀取這些檔案的內容。
        problems = public_problems(relative, "")
        if not problems:
            try:
                content = path.read_text()
            except UnicodeDecodeError:
                problems = ["unexpected-binary"]
            else:
                problems = public_problems(relative, content)
                if path.suffix == ".md":
                    errors.extend(link_errors(path, root))
        errors.extend(f"{relative}: {problem}" for problem in problems)
    return errors


def json_problem(problem):
    # 檔名也可能含有敏感內容。只保留安全的相對路徑與問題類別。
    path, _, category = problem.rpartition(": ")
    if public_problems(Path(), "/" + path.replace("\\", "/")):
        path = None
    return {"path": path, "category": category}


def main():
    parser = argparse.ArgumentParser(description="Check the skill bundle.", allow_abbrev=False)
    parser.add_argument("--json", action="store_true", help="Write a JSON report to stdout.")
    args = parser.parse_args()
    try:
        problems = validate_repository(ROOT)
    except (OSError, ValueError, KeyError, TypeError):
        if not args.json:
            raise
        # 例外訊息可能包含本機絕對路徑或檔案內容。
        print(json.dumps({"ok": False, "errors": [{"path": None, "category": "validation-error"}]}))
        return 1
    if args.json:
        print(json.dumps({"ok": not problems, "errors": [json_problem(p) for p in problems]}))
        return int(bool(problems))
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    print("Bundle check passed: complete skills, local references, notices and public-content patterns. Agent behavior is not certified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
