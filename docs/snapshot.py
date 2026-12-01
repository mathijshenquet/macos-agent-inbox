"""Renders the README screenshots: builds a copy of approve.swift that draws its own window
into a PNG after 1.5 s and exits, so no screen-recording permission is needed. The real helper
is never changed; the copy exits 3, never 0 (0 means approved).

Usage: python3 docs/snapshot.py   (macOS, Xcode command line tools, ImageMagick's `magick`)
"""

import json
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROMPT = {
    "title": "Inbox request from release agent (webshop) @ build-box",
    "request": "Open an ssh tunnel from the laptop to build-box:5432 on localhost:15432 for 30 minutes, "
    "so I can check the migration against the staging database in your browser. "
    "Reply in hc terminal build-box/t7 once it is up.",
    "reason": "approve a request from build-box",
    "hint": "Use Touch ID to approve",
    "deny": "Deny",
    "deny_reason": "Reason (optional)",
    "timeout_seconds": 10,
}
SNAPSHOT = """DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
    let view = window.contentView!.superview!
    let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds)!
    view.cacheDisplay(in: view.bounds, to: rep)
    try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[2]))
    exit(3)
}
app.run()"""
APPEARANCE = 'if let mode = ProcessInfo.processInfo.environment["SNAP_APPEARANCE"] { app.appearance = NSAppearance(named: mode == "light" ? .aqua : .darkAqua) }\n'


def main():
    source = (HERE.parent / "approve.swift").read_text()
    source = source.replace("guard CommandLine.arguments.count == 2,", "guard CommandLine.arguments.count == 3,")
    source = source.replace("app.setActivationPolicy(.accessory)\n", "app.setActivationPolicy(.accessory)\n" + APPEARANCE, 1)
    source = source.replace("app.run()", SNAPSHOT)
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        (work / "snap.swift").write_text(source)
        (work / "prompt.json").write_text(json.dumps(PROMPT))
        subprocess.run(["swiftc", "-O", "-o", work / "agent-inbox", work / "snap.swift"], check=True)
        for mode in ("dark", "light"):
            raw = work / f"{mode}.png"
            subprocess.run([work / "agent-inbox", work / "prompt.json", raw], env={**os.environ, "SNAP_APPEARANCE": mode})
            # Rounded window corners and a shadow, as macOS draws them.
            subprocess.run([
                "magick", raw, "-alpha", "off",
                "(", "+clone", "-alpha", "extract", "-draw", "fill black polygon 0,0 0,30 30,0 fill white circle 30,30 30,0",
                "(", "+clone", "-flip", ")", "-compose", "Multiply", "-composite",
                "(", "+clone", "-flop", ")", "-compose", "Multiply", "-composite", ")",
                "-alpha", "off", "-compose", "CopyOpacity", "-composite", "-compose", "Over",
                "(", "+clone", "-background", "black", "-shadow", "35x16+0+8", ")", "+swap",
                "-background", "none", "-layers", "merge", "+repage", "-strip",
                HERE / f"dialog-{mode}.png",
            ], check=True)


if __name__ == "__main__":
    main()
