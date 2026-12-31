"""Owner-side metadata scan. Output goes only to the local setup process."""
import json
import os
from pathlib import Path
import stat
import sys

import win32security

COMMON = {
    "S-1-1-0", "S-1-2-0", "S-1-2-1", "S-1-5-4", "S-1-5-11", "S-1-5-15",
    "S-1-5-32-545", "S-1-5-64-10", "S-1-5-113",
}
# Generic masks, DELETE / WRITE_DAC / WRITE_OWNER, and directory and file rights.
ACCESS_MASK = 0xF00D0047


def needs_boundary(ace, root):
    kind, flags = ace[0]
    if not root and flags & 16:
        return False  # inherited, handled where the grant originates
    if kind in (5, 9, 11):
        return True  # conservatively include object and callback allow entries
    return (kind == 0 and bool(ace[1] & ACCESS_MASK)
            and win32security.ConvertSidToStringSid(ace[2]) in COMMON)


def contained(link, roots):
    link = link.removeprefix("\\\\?\\")
    raw = Path(link)
    if (not raw.is_absolute() or link.startswith("\\\\") or ".." in raw.parts
            or len(raw.drive) != 2):
        return False
    target = Path(os.path.normpath(link))
    # Only accept local targets that are part of the independent directory walk.
    return any(target.is_relative_to(root) for root in roots)


def broad_grant(sd, root):
    dacl = sd.GetSecurityDescriptorDacl()
    if dacl is None:
        raise ValueError("null access list")
    for i in range(dacl.GetAceCount()):
        if needs_boundary(dacl.GetAce(i), root):
            return True
    return False


def inventory(roots):
    roots = list(map(Path, roots))
    if not roots or any(not p.is_absolute() or p != p.resolve(strict=True)
                        or p.parent == p or not p.is_dir() for p in roots):
        raise ValueError("invalid root")
    examples, boundaries = {}, []
    mask = (win32security.OWNER_SECURITY_INFORMATION |
            win32security.GROUP_SECURITY_INFORMATION |
            win32security.DACL_SECURITY_INFORMATION)
    count = links = 0
    for root in roots:
        if broad_grant(win32security.GetFileSecurity(str(root), mask), True):
            boundaries.append(str(root))
        pending = [root]
        while pending:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    attrs = entry.stat(follow_symlinks=False).st_file_attributes
                    if attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                        # Do not follow links. A local junction is acceptable only
                        # if its destination is independently inventoried.
                        if not entry.is_junction():
                            raise ValueError("unverified reparse point")
                        if not contained(os.readlink(entry.path), roots):
                            raise ValueError("junction outside inventory")
                        links += 1
                        continue
                    folder = entry.is_dir(follow_symlinks=False)
                    if folder:
                        pending.append(entry.path)
                    path = "\\\\?\\" + entry.path
                    sd = win32security.GetFileSecurity(path, mask)
                    key = (root, folder, bytes(sd))
                    if key not in examples:
                        examples[key] = (path, broad_grant(sd, False))
                    if examples[key][1]:
                        boundaries.append(entry.path)
                    count += 1
    return dict(items=count, links=links, targets=[v[0] for v in examples.values()],
                boundaries=boundaries)


if __name__ == "__main__":
    try:
        config = json.loads(Path(sys.argv[1]).read_bytes())
        result = inventory(config["privateTrees"])
        # Names are private. A standalone invocation emits counts only.
        if "--probe-input" not in sys.argv:
            result["targets"] = len(result["targets"])
            result["boundaries"] = len(result["boundaries"])
        print(json.dumps(result, ensure_ascii=True))
    except Exception as error:
        sys.exit("Private inventory stopped. " + type(error).__name__)
