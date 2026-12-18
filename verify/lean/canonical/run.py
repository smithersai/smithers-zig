"""Build the checked-in canonical JSON specification in a scratch directory."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

# SHA-256 of the exact Smithers specification at
# 22e35152356d4d1a9f46e8e93a26be620af7a1a6.
PINS = {
    "CanonicalSpec/Basic.lean": "5f61720860dfce6d083be6c9113fcd8edca5f32ed864af78d436e5456f645de6",
    "CanonicalSpec/Canonical.lean": "73fe1fc708e43979792477f2ff17911e7242e8400f7acb738020fbff55631dac",
    "CanonicalSpec/Bounded.lean": "6507fbd7377632d9f60c0dc614a5718ac4677aa8ef9987bd75764f45e871ef1a",
    "CanonicalSpec/Theorems.lean": "bf673ec2c41608c571cc14f89a57c907d9b07754349d8a3cc8ce31f43e382731",
    "CanonicalSpec.lean": "991a3b655b9685d2e56538a1836458afaf8cbf737159ca33287b4b1c8d6e0127",
}


def main() -> None:
    lean = str(Path(sys.argv[1]).absolute())
    vectors = Path(sys.argv[2]).resolve()
    root = vectors.parent
    sources = [Path(source).resolve().relative_to(root) for source in sys.argv[3:]]
    if [source.as_posix() for source in sources] != list(PINS):
        raise SystemExit("Canonical reference source list differs from the pinned model")
    for source in sources:
        text = (root / source).read_bytes()
        if source.as_posix() == "CanonicalSpec/Theorems.lean":
            if text.count(b"ite_false") != 4:
                raise SystemExit("Canonical proof lemma rename differs from the toolchain adapter")
            text = text.replace(b"ite_false", b"if_false")
        if hashlib.sha256(text).hexdigest() != PINS[source.as_posix()]:
            raise SystemExit(f"Canonical reference source differs from the upstream pin: {source}")
    version = subprocess.check_output([lean, "--version"], cwd=root, text=True)
    if not version.startswith("Lean (version 4.35.0,"):
        raise SystemExit("The canonical reference model requires Lean 4.35.0")
    compiler = [lean, "-DwarningAsError=true"]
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
