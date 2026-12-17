"""Build the checked-in canonical JSON specification in a scratch directory."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def main() -> None:
    lean = shutil.which(sys.argv[1])
    if lean is None:
        raise SystemExit("Lean is required to check the canonical reference model")
    lean = str(Path(lean).absolute())
    vectors = Path(sys.argv[2]).resolve()
    root = vectors.parent
    compiler = [lean, "-DwarningAsError=true"]
    sources = [Path(source).resolve().relative_to(root) for source in sys.argv[3:]]
    with tempfile.TemporaryDirectory(prefix="smithers-canonical-lean-") as temporary:
        output = Path(temporary)
        (output / "CanonicalSpec").mkdir()
        environment = dict(os.environ, LEAN_PATH=str(output))
        for source in sources:
            compiled = output / source.with_suffix(".olean")
            subprocess.run(
                [*compiler, "-o", str(compiled), str(source)],
                cwd=root,
                env=environment,
                check=True,
            )
        subprocess.run(
            [*compiler, "--run", vectors.name], cwd=root, env=environment, check=True
        )


if __name__ == "__main__":
    main()
