"""Offline review of shared SCS-10 reference; not a migration of this domain's runtime."""
import hashlib
import json
from pathlib import Path
from recognition_sdk import sovereign_safety

EXPECTED = "6e3988577beb546fabfe81bafc2c50541d41fa12205c50fdda24e482dd73bada"
if hashlib.sha256(Path(sovereign_safety.__file__).read_bytes()).hexdigest() != EXPECTED:
    raise SystemExit("Use the documented exact central SDK source revision: a02ce2868fe0b319c833569649f3e106fe3b68c7")
result = sovereign_safety.verify_reference()
print(json.dumps({"domain":"Agent security gate","domain_runtime_certified":False,
                  "central_sdk_revision":"a02ce2868fe0b319c833569649f3e106fe3b68c7","reference_result":result},indent=2,sort_keys=True))
