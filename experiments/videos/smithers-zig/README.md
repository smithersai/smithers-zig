# smithers-zig videos

Three silent, captioned 1280x720 videos about `smithersai/smithers-zig` at
`13f59ceaa09bf93155c110406efd59b457b342ad`.

| Video | Subject | Scenes | Captions |
| --- | --- | --- | --- |
| `state.mp4` | Parity ledger, activity, upstream drift, adoption, alternatives | `scenes_state.py` | `captions/state.vtt` |
| `product.mp4` | Tutorial for `index` and `graph` on a real manifest | `scenes_product.py` | `captions/product.vtt` |
| `engineering.mp4` | One `List` request from socket to SQLite and back | `scenes_engineering.py` | `captions/engineering.vtt` |

Captions are drawn into the picture and repeated in the WebVTT files. There is no audio track.

## Render and check

Needs Python 3.10+, Pillow and an ffmpeg with libx264. Made with Python 3.13.18, Pillow 13.0.0, ffmpeg 6.1.
Fonts are Inter and JetBrains Mono under `/usr/share/fonts`, with DejaVu as the fallback. DejaVu is wider,
so run `check.py` after changing fonts.

```sh
python3 render.py all --out /tmp/smithers-zig-videos
python3 check.py --videos /tmp/smithers-zig-videos
python3 render.py still engineering 60 --out /tmp/stills
```

After editing a caption, run `python3 render.py captions`. Scene lengths follow caption lengths.
`check.py --source DIR` compares the excerpts, ledger and counts with an unpacked source archive of the pinned
commit. `check.py --history DIR` recounts commits from a clone.

## Repeat the captured example

`evidence/captured.json` holds the commands, output, status codes and timings shown on screen. To capture them again,
use Zig 0.17.1 in a checkout of the pinned commit:

```sh
zig build
python3 evidence/capture.py --binary zig-out/bin/smithers-zig \
  --sqlite /lib/x86_64-linux-gnu/libsqlite3.so.0 --work /tmp/new-empty-name
```

The script writes synthetic runs into a disposable database, uses loopback HTTP only and deletes nothing.
Timings change with the machine, and the Engineering captions read them from the file. Then run
`python3 render.py captions` and render again.

Sources and unavailable figures are listed in [CITATIONS.md](CITATIONS.md).
