#!/usr/bin/env python3
"""Render entry point. See README.md.

  render.py all --out DIR            render state.mp4, product.mp4, engineering.mp4
  render.py product --out DIR        render one
  render.py captions                 rewrite captions/*.vtt from the scene source
  render.py still product 12.5 --out DIR   one PNG for review
"""
import argparse, importlib, pathlib
import kit

VIDEOS = ("state", "product", "engineering")


def scenes(name):
    return importlib.import_module(f"scenes_{name}").SCENES


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=[*VIDEOS, "all", "captions", "still"])
    ap.add_argument("rest", nargs="*")
    ap.add_argument("--out", type=pathlib.Path, default=pathlib.Path("out"))
    a = ap.parse_args()
    if a.what == "captions":
        for name in VIDEOS:
            (kit.ROOT / "captions" / f"{name}.vtt").write_text(kit.vtt(scenes(name)))
        return
    a.out.mkdir(parents=True, exist_ok=True)
    if a.what == "still":
        name, at = a.rest[0], float(a.rest[1])
        scene, t = list(kit.frames(scenes(name)))[round(at * kit.FPS)]
        kit.frame(scene, t).save(a.out / f"{name}-{at:g}.png")
        return
    for name in VIDEOS if a.what == "all" else (a.what,):
        path = a.out / f"{name}.mp4"
        kit.encode(scenes(name), path)
        print(path)


if __name__ == "__main__":
    main()
