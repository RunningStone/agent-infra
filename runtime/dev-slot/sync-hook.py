#!/usr/bin/python3
"""在引擎根目录用 python3 -m runtime.dev-slot.sync-hook 同步站点角色和开关封签。"""
import argparse
import json
from pathlib import Path

from integration import resident


def update(roles, config, values, assets):
    expected = {values["HOOK_ROLE_PREFIX"] + role for role in ("implement", "review", "design")}
    found = set()
    for role in roles:
        for hook in role.get("hooks", []):
            if hook["id"] == values["HOOK_ROLE_ID"]:
                if role["id"] in found:
                    raise ValueError(f"重复的角色钩子：{role['id']}")
                found.add(role["id"])
                hook["script"] = assets["agent/hook.py"].decode("utf-8")
    if found != expected:
        raise ValueError("三个开发角色的钩子不齐")
    for asset in config["runtimeAssets"]["sha256"]:
        config["runtimeAssets"]["sha256"][asset] = resident.digest(assets["agent/" + asset])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private", type=Path, required=True)
    parser.add_argument("--site-dir", type=Path, required=True)
    args = parser.parse_args()
    plan = resident.Plan(args.private, {}, args.site_dir)
    slot = plan.site_dir / "dev-slot"
    platform = slot / plan.values["HOOK_PLATFORM"]
    agents, routing = platform / "agents.json", platform / "routing.json"
    roles = json.loads(agents.read_bytes())
    config = json.loads(routing.read_bytes())
    place = plan.entries["dev-slot-switch"]["files"]
    assets = {name: plan.content("dev-slot-switch/" + name) for name in place if name != "MANIFEST.sha256"}
    update(roles, config, plan.values, assets)
    seal = "".join(f"{resident.digest(raw)}  {name}\n" for name, raw in sorted(assets.items()))
    for path, content in ((agents, roles), (routing, config)):
        path.write_text(json.dumps(content, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (slot / "switch/MANIFEST.sha256").write_text(seal, encoding="utf-8")


if __name__ == "__main__":
    main()
