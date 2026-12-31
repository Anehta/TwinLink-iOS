#!/usr/bin/env python3
"""Include module copyright and license texts from the exact linked dependency graph."""
import json
import os
from pathlib import Path
import subprocess

def collect():
    cmd = ["go", "list", "-mod=readonly", "-deps", "-f",
           "{{if .Module}}{{if not .Module.Main}}{{.Module.Path}}|{{.Module.Version}}|{{.Module.Dir}}{{end}}{{end}}",
           "./cmd/twinlink"]
    data = subprocess.check_output(cmd, text=True, cwd="Core")
    modules = {}
    for line in data.splitlines():
        if line.strip():
            name, version, directory = line.split("|", 2)
            modules[name] = (version, Path(directory))
    return modules

def run():
    texts = {}
    missing = []
    for name, (version, directory) in sorted(collect().items()):
        files = [f for f in sorted(directory.iterdir()) if f.is_file() and f.name.upper().split(".")[0] in
                 ("LICENSE", "LICENCE", "COPYING", "NOTICE", "LICENSE-APACHE", "LICENSE-MIT", "COPYRIGHT")]
        if not files:
            missing.append(name + " " + version)
        for path in files:
            text = path.read_text(encoding="utf-8", errors="replace").strip()
            texts.setdefault(text, []).append(name + " " + version)
    goroot = Path(subprocess.check_output(["go","env","GOROOT"], text=True).strip())
    texts.setdefault((goroot/"LICENSE").read_text().strip(), []).append("Go runtime")
    out = Path("build/ThirdParty.txt")
    with out.open("w", encoding="utf-8") as stream:
        stream.write("TwinLink · Third-party notices\n\n")
        for license_text, packages in texts.items():
            stream.write("\n".join(packages) + "\n\n" + license_text + "\n\n")
        if missing:
            stream.write("Other upstream modules\n" + "\n".join(missing) + "\n")
    print("License text groups", len(texts), "Additional modules", len(missing))

if __name__ == "__main__":
    run()
