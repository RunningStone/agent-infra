"""The A2 endpoint's existing two-slot and local FS identity checks, reused for @@DEFAULT_TEAM@@."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from order_model import DECLARED_FIELDS

FIELDS = ("@@NAMESPACE_UPPER@@EvalAdmission", "@@NAMESPACE_UPPER@@EvalUntil", "@@NAMESPACE_UPPER@@EvalRun", "@@NAMESPACE_UPPER@@EvalGlobal", "@@NAMESPACE_UPPER@@EvalCluster",
          "@@NAMESPACE_UPPER@@EvalContract", *DECLARED_FIELDS.values())


if __name__ == "__main__":
    tools = spec_from_file_location("@@NAMESPACE@@_ep_readback", "/opt/@@NAMESPACE@@/ep-native.py")
    native = module_from_spec(tools)
    tools.loader.exec_module(native)
    native.GATE = Path("/run/@@NAMESPACE@@/admission/97-eval-declared.conf")
    native.FIELDS = FIELDS
    native.main(sys.argv[1])
