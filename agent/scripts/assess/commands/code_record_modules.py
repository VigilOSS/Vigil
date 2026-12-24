"""vigil assess code-record modules — POST module definitions for a code repository."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from assess.lib.client import AssessmentClient, AssessError
from assess.lib.code_record_input import unwrap_request_envelope
from assess.lib.config import input_path, load_config


def _derive_module_key(name: str) -> str:
    """Slugify a module name into a valid module_key."""
    key = name.strip().lower()
    key = re.sub(r"[^a-z0-9]+", "_", key)
    return key.strip("_") or "unknown"


# A module_key that is exactly a placeholder names no subsystem at all, so the
# backend would accumulate rows code-architect and report-writer cannot map to
# real code: refuse it. A numbered label that still carries a subsystem word
# ('auth_module_1') or a placeholder-looking display name is unusual rather than
# meaningless, so it is recorded with a warning.
_PLACEHOLDER_MODULE_KEYS = (
    re.compile(r"^module_\d+$"),
    re.compile(r"^unknown(?:_module)?$"),
    re.compile(r"^undefined(?:_module)?$"),
)
_GENERIC_MODULE_LABELS = (
    *_PLACEHOLDER_MODULE_KEYS,
    re.compile(r"^[a-z]+_module_\d+$"),
)


def _matches(value: str, patterns: tuple[re.Pattern[str], ...]) -> bool:
    candidate = (value or "").strip().lower()
    return any(pattern.match(candidate) for pattern in patterns)


def _is_placeholder_key(value: str) -> bool:
    return not (value or "").strip() or _matches(value, _PLACEHOLDER_MODULE_KEYS)


def _is_generic_label(value: str) -> bool:
    return _matches(value, _GENERIC_MODULE_LABELS)


def _check_auto_derived_key_collisions(modules: list[dict], existing_modules: list[dict]) -> None:
    existing_by_key = {
        str(module.get("module_key", "")): str(module.get("name", "")).strip()
        for module in existing_modules
        if module.get("module_key")
    }
    auto_derived_by_key: dict[str, str] = {}
    for mod in modules:
        if mod.get("_auto_derived_module_key") is not True:
            continue
        module_key = str(mod["module_key"])
        module_name = str(mod.get("name", "")).strip()
        previous_name = auto_derived_by_key.get(module_key)
        if previous_name is not None and previous_name != module_name:
            print(
                f"Auto-derived module_key collision for '{module_key}': "
                f"'{previous_name}' and '{module_name}'. Provide explicit module_key values.",
                file=sys.stderr,
            )
            sys.exit(1)
        existing_name = existing_by_key.get(module_key)
        if existing_name is not None and existing_name != module_name:
            print(
                f"Auto-derived module_key '{module_key}' for '{module_name}' collides with existing module "
                f"'{existing_name}'. Provide an explicit module_key.",
                file=sys.stderr,
            )
            sys.exit(1)
        auto_derived_by_key[module_key] = module_name


def _require_modules_receipt(
    response: object, *, repo_id: int, modules: list[dict]
) -> list[dict]:
    valid_rows = isinstance(response, list) and len(response) == len(modules)
    rows = response if isinstance(response, list) else []
    returned_keys: list[str] = []
    if valid_rows:
        for row in rows:
            if not isinstance(row, dict):
                valid_rows = False
                break
            row_id = row.get("id")
            row_repo_id = row.get("repo_id")
            module_key = row.get("module_key")
            if (
                not isinstance(row_id, int)
                or isinstance(row_id, bool)
                or row_id < 1
                or not isinstance(row_repo_id, int)
                or isinstance(row_repo_id, bool)
                or row_repo_id != repo_id
                or not isinstance(module_key, str)
                or not module_key
            ):
                valid_rows = False
                break
            returned_keys.append(module_key)
    expected_keys = [str(module["module_key"]) for module in modules]
    if not valid_rows or sorted(returned_keys) != sorted(expected_keys):
        raise AssessError(
            "record code modules: backend response did not identify the canonical "
            "module id/repo/key rows for every requested module; the write may have "
            "committed, so do not retry automatically: read "
            f"`vigil assess fetch 'code/modules?repo_id={repo_id}'`, compare its "
            "module_key values against the ones just submitted, and re-send only the "
            "modules missing from that read"
        )
    return rows


def register(subparsers) -> None:
    p = subparsers.add_parser("modules", help="Record module definitions for a code repository")
    p.add_argument("repo_id", help="Repository ID")
    p.add_argument("modules_json", type=input_path, help="Path to JSON file with array of module objects")
    p.set_defaults(func=run)


def run(args) -> None:
    json_path = Path(args.modules_json)
    if not json_path.is_file():
        print(f"Modules JSON file not found: {args.modules_json}", file=sys.stderr)
        sys.exit(1)

    modules = unwrap_request_envelope(
        "code-record modules",
        json.loads(json_path.read_text(encoding="utf-8")),
        inner_key="modules",
        identity={"repo_id": (int(args.repo_id), "repo_id")},
    )
    if not isinstance(modules, list):
        print("Modules file must contain a JSON array", file=sys.stderr)
        sys.exit(1)

    if not modules:
        print("No modules to submit.", file=sys.stderr)
        sys.exit(0)

    for i, mod in enumerate(modules):
        if not isinstance(mod, dict):
            print(f"Item {i} is not a JSON object", file=sys.stderr)
            sys.exit(1)
        if 'module_key' not in mod:
            name = mod.get('name', '')
            if not name:
                print(f"Item {i} missing both 'module_key' and 'name'", file=sys.stderr)
                sys.exit(1)
            mod['module_key'] = _derive_module_key(name)
            mod['_auto_derived_module_key'] = True
            print(f"Auto-derived module_key '{mod['module_key']}' from name '{name}'", file=sys.stderr)

        module_key = mod.get("module_key", "")
        if isinstance(module_key, str) and _is_placeholder_key(module_key):
            print(
                f"Item {i} module_key='{module_key}' is a placeholder that names no "
                "subsystem ('module_N', 'unknown', 'undefined'). Pick an identifier for the "
                "actual subsystem (auth_login, payment_settlement, ws_subscription); the "
                "report and code-architect map findings through it. Nothing was recorded.",
                file=sys.stderr,
            )
            sys.exit(1)
        for label_field in ("module_key", "name"):
            value = mod.get(label_field, "")
            if isinstance(value, str) and _is_generic_label(value):
                fix = (
                    "re-record the module with the same module_key and a subsystem name "
                    "to rename it"
                    if label_field == "name"
                    else "a subsystem identifier (auth_login, payment_settlement) maps "
                    "findings more clearly"
                )
                print(
                    f"WARN code-record modules: item {i} {label_field}='{value}' reads like a "
                    f"generic label; recorded as given ({fix}).",
                    file=sys.stderr,
                )

    repo_id = int(args.repo_id)

    cfg = load_config(args.engagement_dir)
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        existing_modules = client.get(f"code/modules?repo_id={repo_id}")
        if not isinstance(existing_modules, list):
            print(f"Unexpected response while fetching existing modules: {type(existing_modules)}", file=sys.stderr)
            sys.exit(1)
        _check_auto_derived_key_collisions(modules, existing_modules)

        for mod in modules:
            mod.pop('_auto_derived_module_key', None)

        payload = {
            'repo_id': repo_id,
            'modules': modules,
        }
        result = _require_modules_receipt(
            client.post('code/modules', payload),
            repo_id=repo_id,
            modules=modules,
        )

    print("=== Code Modules Summary ===")
    print(f"Modules created: {len(result)}")
    for mod in result:
        print(f"  [{mod['id']}] {mod['module_key']}: {mod.get('name', '?')}")
        for entry in mod.get("derived") or []:
            if isinstance(entry, dict):
                print(f"    derived: {entry.get('detail', '')}")
