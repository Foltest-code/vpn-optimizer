"""Report upstream stable releases without changing installed software."""
import json
import re
import subprocess

from subscription import run


VERSION = "3.1.2"
NUMBER = r"[0-9]+(?:\.[0-9]+){1,2}"


def version_tuple(text):
    if not re.fullmatch(NUMBER, text):
        raise ValueError("invalid stable version")
    parts = tuple(map(int, text.split(".")))
    return parts + (0,) * (3 - len(parts))


def check_versions(*, show_current=False):
    lines = []
    for name, repo, binary, pattern in (
        ("XKeen", "jameszeroX/XKeen", "/opt/sbin/xkeen", rf"\bXKeen ({NUMBER}) Stable\b"),
        ("Mihomo", "MetaCubeX/mihomo", "/opt/sbin/mihomo", rf"\bMihomo(?: Meta)? v?({NUMBER})(?=\s|$)"),
    ):
        try:
            output = run([binary, "-v"], timeout=4).decode()
            output = re.sub(r"\x1b\[[0-9;]*m", "", output)
            match = re.search(pattern, output)
            if not match:
                raise ValueError("unrecognized installed version")
            installed = match[1]
        except (OSError, ValueError, subprocess.SubprocessError):
            lines.append(f"{name} — не удалось определить установленную версию")
            continue

        try:
            release = json.loads(run(
                ["/opt/bin/curl", "-q", "--noproxy", "*", "--proto", "=https",
                 "--silent", "--fail", "--connect-timeout", "3", "--max-time", "7",
                 "--max-filesize", "1048576",
                 f"https://api.github.com/repos/{repo}/releases/latest"], timeout=9))
            if release["draft"] is not False or release["prerelease"] is not False:
                raise ValueError("not a stable release")
            latest = release["tag_name"].removeprefix("v")
            newer = version_tuple(latest) > version_tuple(installed)
        except subprocess.CalledProcessError as error:
            lines.append(f"{name} {installed} — проверка недоступна (curl {error.returncode})")
            continue
        except (OSError, ValueError, AttributeError, KeyError, TypeError, subprocess.SubprocessError):
            lines.append(f"{name} {installed} — не удалось проверить стабильный релиз")
            continue
        if newer:
            lines.append(f"{name} {installed} → {latest}")
        elif show_current:
            lines.append(f"{name} {installed} — актуальная версия")
    return "\n".join(lines)


if __name__ == "__main__":
    print(check_versions(show_current=True))
