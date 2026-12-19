"""Exercise the actual LD_PRELOAD deletion boundary, without a validator."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CONTROL = r"""
import errno,os,tempfile,json
from pathlib import Path
r=Path(os.environ['RTOS_TEST_INTENT_CLEANUP_CONTROL']);r.mkdir()
outputs=r/'namespace/finality-intents/outputs-v1';outputs.mkdir(parents=True)
stem='12-'+'ab'*32
pending=outputs.parent/(stem+'.json');pending.write_bytes(b'original intent')
p=outputs/(stem+'.outputs');p.write_bytes(b'complete outputs')
selector=r/'selector'
selector.write_text(f'{os.getpid()+1}\n{outputs}\n')
p.unlink();assert not p.exists();p.write_bytes(b'complete outputs')
selector.write_text(f'{os.getpid()}\n{outputs}\n')
for i in range(3):
 try:p.unlink()
 except OSError as e:assert e.errno==errno.EIO
 else:raise AssertionError('fault did not return EIO')
 assert p.read_bytes()==b'complete outputs' and pending.read_bytes()==b'original intent'
assert (r/'original.outputs').read_bytes()==p.read_bytes()
assert (r/'original.json').read_bytes()==pending.read_bytes()
link=outputs/'alias';link.symlink_to(p);link.unlink();assert p.exists()
for name in ['13-'+'ab'*32+'.outputs','12-invalid.outputs','plain-file']:
 q=outputs/name;q.write_text('unrelated');q.unlink();assert not q.exists()
selector.unlink();p.unlink();assert not p.exists()
print(json.dumps({'passed':True,'repeated_eio':3,'wrong_pid_passthrough':True,'unrelated_passthrough':3,'disarmed_passthrough':True,'copies_equal':True,'captured':(r/'captured').read_text().splitlines()}))
"""

# Approval mode: a Final-only output set is deleted normally; the first set
# carrying an Approval obligation is the one retained, then only it.
APPROVAL_CONTROL = r"""
import errno,os,json
from pathlib import Path
r=Path(os.environ['RTOS_TEST_INTENT_CLEANUP_CONTROL']);r.mkdir()
outputs=r/'namespace/finality-intents/outputs-v1';outputs.mkdir(parents=True)
def output_set(final_only):
 rows=[{"block_id":"b","is_final":True,"source_validator":"aa"}]
 if not final_only:rows.insert(0,{"block_id":"a","is_final":False,"source_validator":"aa"})
 return json.dumps({"schema":1,"outputs":rows,"released":True},separators=(',',':')).encode()
selector=r/'selector'
mode=os.environ.get('APPROVAL_MODE','approval')
selector.write_text(f'{os.getpid()}\n{outputs}\n{mode}\n')
final=outputs/('12-'+'ab'*32+'.outputs');final.write_bytes(output_set(True))
(outputs.parent/('12-'+'ab'*32+'.json')).write_bytes(b'final intent')
approval=outputs/('13-'+'cd'*32+'.outputs');approval.write_bytes(output_set(False))
(outputs.parent/('13-'+'cd'*32+'.json')).write_bytes(b'approval intent')
later=outputs/('14-'+'ef'*32+'.outputs');later.write_bytes(output_set(False))
final.unlink();assert not final.exists(),'a Final-only set was retained'
for i in range(2):
 try:approval.unlink()
 except OSError as e:assert e.errno==errno.EIO
 else:raise AssertionError('fault did not return EIO')
later.unlink();assert not later.exists(),'a second set was retained'
assert (r/'original.outputs').read_bytes()==approval.read_bytes()
assert (r/'original.json').read_bytes()==b'approval intent'
selector.unlink();approval.unlink();assert not approval.exists()
print(json.dumps({'final_only_passthrough':True,'approval_retained':True,'captured':(r/'captured').read_text().splitlines()}))
"""


def build_library(root):
    source = (
        Path(__file__).resolve().parents[2] / "rtos/src/tests/intent_cleanup_fault.c"
    )
    library = root / "cleanup.so"
    subprocess.run(
        [
            "cc",
            "-shared",
            "-fPIC",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
            str(source),
            "-o",
            str(library),
            "-ldl",
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return library


@unittest.skipUnless(
    sys.platform == "linux" and shutil.which("cc"), "Linux C interposer"
)
class IntentCleanupFaultTests(unittest.TestCase):
    def test_exact_target_eio_and_passthrough(self):
        source = (
            Path(__file__).resolve().parents[2]
            / "rtos/src/tests/intent_cleanup_fault.c"
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = root / "cleanup.so"
            subprocess.run(
                [
                    "cc",
                    "-shared",
                    "-fPIC",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-pthread",
                    str(source),
                    "-o",
                    str(library),
                    "-ldl",
                ],
                check=True,
                capture_output=True,
                timeout=30,
            )
            run = subprocess.run(
                [sys.executable, "-c", CONTROL],
                env={
                    **os.environ,
                    "LD_PRELOAD": str(library),
                    "RTOS_TEST_INTENT_CLEANUP_CONTROL": str(root / "evidence"),
                },
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
            )
            result = json.loads(run.stdout)
            self.assertTrue(result["passed"])
            self.assertEqual(result["repeated_eio"], 3)
            self.assertTrue(result["copies_equal"])
            self.assertTrue(result["wrong_pid_passthrough"])
            self.assertEqual(result["unrelated_passthrough"], 3)
            self.assertTrue(result["disarmed_passthrough"])
            environment = dict(os.environ)
            environment.pop("LD_PRELOAD", None)
            environment["RTOS_TEST_INTENT_CLEANUP_CONTROL"] = str(root / "negative")
            negative = subprocess.run(
                [sys.executable, "-c", CONTROL],
                env=environment,
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(negative.returncode, 0)
            self.assertIn("fault did not return EIO", negative.stderr)

    def test_approval_mode_retains_only_a_set_carrying_an_approval(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = build_library(root)
            run = subprocess.run(
                [sys.executable, "-c", APPROVAL_CONTROL],
                env={
                    **os.environ,
                    "LD_PRELOAD": str(library),
                    "RTOS_TEST_INTENT_CLEANUP_CONTROL": str(root / "evidence"),
                },
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
            )
            result = json.loads(run.stdout)
            self.assertTrue(result["approval_retained"])
            self.assertTrue(
                result["captured"][3].endswith("13-" + "cd" * 32 + ".outputs")
            )
            # Red control: without the approval line the first (Final-only)
            # set is the one retained, so the control's first check fails.
            for mode, message in (("", "a Final-only set was retained"),):
                refused = subprocess.run(
                    [sys.executable, "-c", APPROVAL_CONTROL],
                    env={
                        **os.environ,
                        "LD_PRELOAD": str(library),
                        "RTOS_TEST_INTENT_CLEANUP_CONTROL": str(root / "plain"),
                        "APPROVAL_MODE": mode,
                    },
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(message, refused.stderr)
            # An unknown mode line arms nothing: every set is deleted.
            unknown = subprocess.run(
                [sys.executable, "-c", APPROVAL_CONTROL],
                env={
                    **os.environ,
                    "LD_PRELOAD": str(library),
                    "RTOS_TEST_INTENT_CLEANUP_CONTROL": str(root / "unknown"),
                    "APPROVAL_MODE": "final",
                },
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(unknown.returncode, 0)
            self.assertIn("fault did not return EIO", unknown.stderr)


if __name__ == "__main__":
    unittest.main()
