"""Drawing, timing and encoding helpers shared by the three videos."""
import functools, json, pathlib, subprocess
from PIL import Image, ImageDraw, ImageFont

ROOT = pathlib.Path(__file__).resolve().parent
W, H, FPS = 1280, 720, 24
BAND = 616                      # captions live below this line, scene content above it
BG, PANEL, INK, MUTED = "#EAEFF2", "#FFFFFF", "#14222D", "#50626F"
LINE, BLUE, RUST, PALE = "#C3CED6", "#0072A8", "#C4470F", "#D3E6F0"
SHA = "13f59ceaa09bf93155c110406efd59b457b342ad"

FACES = {
    "sans": ("opentype/inter/Inter-Regular.otf", "truetype/dejavu/DejaVuSans.ttf"),
    "bold": ("opentype/inter/Inter-SemiBold.otf", "truetype/dejavu/DejaVuSans-Bold.ttf"),
    "head": ("opentype/inter/InterDisplay-SemiBold.otf", "truetype/dejavu/DejaVuSans-Bold.ttf"),
    "mono": ("truetype/jetbrains-mono/JetBrainsMono-Regular.ttf", "truetype/dejavu/DejaVuSansMono.ttf"),
    "monob": ("truetype/jetbrains-mono/JetBrainsMono-Bold.ttf", "truetype/dejavu/DejaVuSansMono-Bold.ttf"),
}


@functools.lru_cache(None)
def font(face, size):
    for name in FACES[face]:
        path = pathlib.Path("/usr/share/fonts") / name
        if path.exists():
            args = {"layout_engine": ImageFont.Layout.BASIC} if face.startswith("mono") else {}
            return ImageFont.truetype(str(path), size, **args)  # BASIC: no code ligatures
    raise SystemExit(f"no font for {face}: install Inter/JetBrains Mono or DejaVu")


@functools.lru_cache(None)
def width(text, face, size):
    return font(face, size).getlength(text)


def load(name):
    return json.loads((ROOT / "evidence" / name).read_text())


def ease(x):
    x = min(1.0, max(0.0, x))
    return x * x * (3 - 2 * x)


def rgb(color):
    return tuple(int(color[i:i + 2], 16) for i in (1, 3, 5))


@functools.lru_cache(4096)
def mix(under, over, k):
    return tuple(round(a + (b - a) * k) for a, b in zip(rgb(under), rgb(over)))


class Overflow(AssertionError):
    pass


class Canvas:
    """A frame whose drawing calls fade by `k` and refuse to leave their box."""

    def __init__(self):
        self.image = Image.new("RGB", (W, H), BG)
        self.draw = ImageDraw.Draw(self.image)
        self.limit = BAND

    def box(self, x0, y0, x1, y1, what):
        if x0 < 24 or y0 < 16 or x1 > W - 24 or y1 > self.limit:
            raise Overflow(f"{what!r} leaves the frame: {x0:.0f},{y0:.0f},{x1:.0f},{y1:.0f}")

    def text(self, x, y, text, face="sans", size=22, color=INK, k=1.0, anchor="la", on=BG, fit=None):
        """`anchor` as in Pillow; `on` is the surface behind; `fit` is the allowed width."""
        if k <= 0:
            return
        wide = width(text, face, size)
        if fit and wide > fit:
            raise Overflow(f"{text!r} is {wide:.0f}px, allowed {fit}px")
        left = x - {"l": 0, "m": wide / 2, "r": wide}[anchor[0]]
        top = y if anchor[1] == "a" else y - size / 2 if anchor[1] == "m" else y - size
        self.box(left, top, left + wide, top + size * 1.2, text)
        self.draw.text((x, y), text, font=font(face, size), fill=mix(on, color, round(ease(k), 2)), anchor=anchor)

    def panel(self, x, y, w, h, k=1.0, fill=PANEL, edge=LINE, radius=8, on=BG, line=1):
        if k <= 0:
            return
        self.box(x, y, x + w, y + h, "panel")
        k = round(ease(k), 2)
        self.draw.rounded_rectangle((x, y, x + w, y + h), radius, mix(on, fill, k), mix(on, edge, k), line)

    def rect(self, x0, y0, x1, y1, color, k=1.0, on=BG):
        if k > 0 and x1 - x0 >= 1 and y1 - y0 >= 1:
            self.box(x0, y0, x1, y1, "rect")
            self.draw.rectangle((x0, y0, x1 - 1, y1 - 1), mix(on, color, round(ease(k), 2)))

    def line(self, points, color=MUTED, k=1.0, wide=2, on=BG):
        """Draw the first `k` of a polyline."""
        if k <= 0:
            return
        k = ease(k)
        total = sum(((bx - ax) ** 2 + (by - ay) ** 2) ** .5 for (ax, ay), (bx, by) in zip(points, points[1:]))
        left, path = total * k, [points[0]]
        for (ax, ay), (bx, by) in zip(points, points[1:]):
            part = ((bx - ax) ** 2 + (by - ay) ** 2) ** .5
            if part >= left:
                f = left / part if part else 0
                path.append((ax + (bx - ax) * f, ay + (by - ay) * f))
                break
            path.append((bx, by))
            left -= part
        self.draw.line(path, mix(on, color, 1.0), wide, joint="curve")
        return path[-1]

    def arrow(self, points, color=MUTED, k=1.0, wide=2):
        tip = self.line(points, color, k, wide)
        if k >= 1:
            (ax, ay), (bx, by) = points[-2], points[-1]
            n = ((bx - ax) ** 2 + (by - ay) ** 2) ** .5
            ux, uy = (bx - ax) / n, (by - ay) / n
            self.draw.polygon([(bx + ux * 2, by + uy * 2), (bx - ux * 11 - uy * 6, by - uy * 11 + ux * 6),
                               (bx - ux * 11 + uy * 6, by - uy * 11 - ux * 6)], color)
        return tip

    def dot(self, x, y, r, color, ring=None):
        if ring:
            self.draw.ellipse((x - r - 2, y - r - 2, x + r + 2, y + r + 2), ring)
        self.draw.ellipse((x - r, y - r, x + r, y + r), color)

    def code(self, x, y, w, rows, title, size=17, k=1.0, marks=(), first=None, shown=None, step=None, mark_k=1.0):
        """A code or terminal panel. `marks` are row indexes to highlight; `shown` reveals rows."""
        step = step or round(size * 1.5)
        head = 34
        h = head + 12 + step * len(rows) + 8
        self.panel(x, y, w, h, k)
        if k <= 0:
            return h
        self.text(x + 16, y + 9, title, "mono", 15, MUTED, k, on=PANEL, fit=w - 32)
        self.draw.line((x + 1, y + head, x + w - 1, y + head), mix(BG, LINE, round(ease(k), 2)))
        gutter = 0 if first is None else width("0000", "mono", 15) + 14
        for i, row in enumerate(rows):
            if shown is not None and i >= shown:
                break
            top = y + head + 10 + i * step
            back = PANEL
            if i in marks and mark_k > 0:
                self.draw.rectangle((x + 2, top - 3, x + w - 2, top + step - 4), mix(PANEL, PALE, round(ease(mark_k), 2)))
                self.draw.rectangle((x + 2, top - 3, x + 5, top + step - 4), mix(PANEL, BLUE, round(ease(mark_k), 2)))
            if first is not None:
                self.text(x + 14, top + 1, str(first + i), "mono", 15, MUTED, k, on=back)
            tone = INK
            if row.startswith("$ "):
                self.text(x + 16 + gutter, top, row, "monob", size, BLUE, k, on=back, fit=w - 32 - gutter)
                continue
            self.text(x + 16 + gutter, top, row, "mono", size, tone, k, on=back, fit=w - 32 - gutter)
        return h


class Clock:
    """Scene time. at(i) is seconds since caption i began; k(i) is a 0..1 entrance."""

    def __init__(self, starts, t):
        self.starts, self.t = starts, t

    def at(self, i):
        return self.t - self.starts[i]

    def k(self, i, delay=0.0, over=0.5):
        return min(1.0, max(0.0, (self.at(i) - delay) / over))


class Scene:
    def __init__(self, title, draw, captions, source=None):
        self.title, self.draw, self.source = title, draw, source
        self.captions = [(c, None) if isinstance(c, str) else c for c in captions]
        self.lengths = [hold or max(3.0, round(len(text) / 17 + 0.7, 1)) for text, hold in self.captions]
        self.starts = [sum(self.lengths[:i]) for i in range(len(self.lengths))]
        self.length = sum(self.lengths)


def wrap(text, face="bold", size=25, limit=1080):
    lines, line = [], ""
    for word in text.split():
        trial = f"{line} {word}".strip()
        if width(trial, face, size) > limit:
            lines.append(line)
            line = word
        else:
            line = trial
    return lines + [line]


def frame(scene, t):
    c = Canvas()
    clock = Clock(scene.starts, t)
    c.text(56, 34, scene.title, "head", 36, INK, fit=1168)
    scene.draw(c, clock)
    if scene.source:
        c.text(56, 588, scene.source, "mono", 15, MUTED, fit=1168)
    c.limit = H
    c.draw.rectangle((0, BAND, W, H), INK)
    index = max(i for i, s in enumerate(scene.starts) if s <= t + 1e-9)
    lines = wrap(scene.captions[index][0])
    if len(lines) > 2:
        raise Overflow(f"caption needs {len(lines)} lines: {scene.captions[index][0]!r}")
    top = BAND + (H - BAND - 34 * len(lines)) / 2
    for i, line in enumerate(lines):
        c.text(W / 2, top + i * 34 + 2, line, "bold", 25, "#FFFFFF", anchor="ma", on=INK)
    return c.image


def cues(scenes):
    out, base = [], 0.0
    for scene in scenes:
        for (text, _), start, length in zip(scene.captions, scene.starts, scene.lengths):
            out.append((base + start, base + start + length, text))
        base += scene.length
    return out


def stamp(seconds):
    ms = round(seconds * 1000)
    return f"{ms // 3600000:02}:{ms // 60000 % 60:02}:{ms // 1000 % 60:02}.{ms % 1000:03}"


def vtt(scenes):
    body = "\n".join(f"{i}\n{stamp(a)} --> {stamp(b)}\n" + "\n".join(wrap(text)) + "\n"
                     for i, (a, b, text) in enumerate(cues(scenes), 1))
    return f"WEBVTT\n\n{body}"


def frames(scenes):
    """Yield (scene, local time) for every output frame."""
    total = round(sum(s.length for s in scenes) * FPS)
    base, index = 0.0, 0
    for n in range(total):
        t = n / FPS
        while index + 1 < len(scenes) and t >= base + scenes[index].length - 1e-9:
            base += scenes[index].length
            index += 1
        yield scenes[index], t - base


def encode(scenes, path, crf=20):
    command = ["ffmpeg", "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}",
               "-r", str(FPS), "-i", "-", "-an", "-c:v", "libx264", "-preset", "medium", "-crf", str(crf),
               "-pix_fmt", "yuv420p", "-threads", "1", "-x264-params", "threads=1", "-movflags", "+faststart",
               str(path)]
    pipe = subprocess.Popen(command, stdin=subprocess.PIPE)
    try:
        for scene, t in frames(scenes):
            pipe.stdin.write(frame(scene, t).tobytes())
    finally:
        pipe.stdin.close()
        code = pipe.wait()
    if code:
        raise SystemExit(f"ffmpeg exited {code}")
