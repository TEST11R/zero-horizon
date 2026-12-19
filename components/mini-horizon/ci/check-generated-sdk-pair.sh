#!/bin/sh
# In-process fixture only. Use the exact disposable SDK installed by its qualification runner.
set -eu
[ "$#" -eq 1 ] || { echo 'Usage: check-generated-sdk-pair.sh INSTALLED_SDK' >&2; exit 2; }
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
sdk=$(CDPATH= cd -- "$1" && pwd -P)
lab=$(mktemp -d)
trap 'rm -rf -- "$lab"' EXIT
for app in first second; do
    python3 "$root/tools/create_client_app.py" --name "$app app" --slug "$app-app" \
        --publisher fixture.publisher --app-id "fixture.$app" --version 1.0.0 \
        --output "$lab/$app" --sdk-path "$sdk"
done
export V2_PAIR_SDK="$sdk"
(cd "$lab" && python3 - <<'PY'
import json
import os
from pathlib import Path
import tomllib

sdk = os.environ["V2_PAIR_SDK"]
for app in ("first", "second"):
    with (Path(app) / "app.manifest.toml").open("rb") as source:
        assert tomllib.load(source)["app"]["id"] == f"fixture.{app}"
    with (Path(app) / "Cargo.toml").open("rb") as source:
        assert tomllib.load(source)["dependencies"]["mini-horizon-v2"] == {"path": sdk}
Path("Cargo.toml").write_text(
    '[package]\nname = "v2_generated_sdk_pair"\nversion = "0.0.0"\nedition = "2024"\n'
    '[dependencies]\n'
    'first_app = { path = "first" }\n'
    'second_app = { path = "second" }\n'
    f'mini-horizon-v2 = {{ path = {json.dumps(sdk, ensure_ascii=False)} }}\n',
    encoding="utf-8",
)
PY
)
mkdir "$lab/tests"
cp "$root/ci/fixtures/generated_sdk_pair.rs" "$lab/tests/"
cd "$lab"
cargo +1.85.0 generate-lockfile --offline
cargo +1.85.0 test --locked --offline --test generated_sdk_pair
