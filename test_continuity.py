"""Test-only harness. This file is deliberately excluded from the worker package."""
import ctypes
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


class StateTests(unittest.TestCase):
    def setUp(self):
        import resume
        self.api = resume
        self.controls = {key: (HERE/key).read_bytes() for key in ("decisions.md", "task.json", "handoff.json")}
        self.shared = dict(sequence=2, base="a"*40, head="b"*40, run="c"*32, previous="D"*64)
        self.data = dict(self.shared, task="step-1-isolation-proof", revision="1",
                         value="0"*32, target="1"*32, changed="owned.txt", result="edited",
                         next="edit-3", planRounds=2, codeRounds=3, repairs=1,
                         rules=resume.digest(self.controls["decisions.md"]),
                         handoff=resume.digest(self.controls["handoff.json"]),
                         instructions=resume.digest(self.controls["task.json"]))

    def load(self, raw):
        return self.api.decode(raw, dict(self.shared, digest=self.api.digest(raw)), self.controls)

    def test_round_trip(self):
        state = self.load(json.dumps(self.data).encode())
        self.assertEqual(dict(state), self.data)
        with self.assertRaises(TypeError):
            state["repairs"] = 0

    def test_invalid_even_when_digest_matches(self):
        for key, value, reason in (
            ("planRounds", 4, "limits"), ("codeRounds", 6, "limits"), ("repairs", 2, "limits"),
            ("repairs", -1, "limits"), ("repairs", True, "schema"), ("sequence", 1, "chain"),
            ("previous", "A"*64, "chain"), ("run", "e"*32, "chain"), ("head", "c"*40, "revision"),
            ("base", "c"*40, "revision"), ("rules", "F"*64, "controls"), ("handoff", "E"*64, "controls"),
            ("instructions", "1"*64, "controls"), ("task", "old", "task"), ("revision", "0", "task"),
            ("next", "other", "progress"), ("changed", "unknown", "progress"), ("result", "pending", "progress"),
            ("target", self.data["value"], "progress"), ("unexpected", "extra", "schema")):
            with self.subTest(key=key), self.assertRaisesRegex(self.api.InvalidState, "^"+reason+"$"):
                self.load(json.dumps(self.data | {key:value}).encode())

    def test_missing_corrupt_duplicate_and_old(self):
        raw = json.dumps(self.data).encode()
        for data, reason in ((b"{", "format"), (b"{}", "schema"), (raw[:-1]+b',"repairs":0}', "schema")):
            with self.assertRaisesRegex(self.api.InvalidState, "^"+reason+"$"):
                self.load(data)
        with self.assertRaisesRegex(self.api.InvalidState, "^digest$"):
            self.api.decode(raw, dict(self.shared, digest="A"*64), self.controls)


class ReceiptTests(unittest.TestCase):
    """Construct records in memory only. No production receipt is created."""

    def setUp(self):
        import check_continuity as check
        self.api = check
        at = datetime.now(timezone.utc)
        iso = lambda seconds: (at+timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")
        self.pin = "F"*64
        self.binding = dict(base="a"*40,head="b"*40,files={
            "task.json":"1"*64,"decisions.md":"2"*64,"handoff.json":"3"*64})
        self.states = []
        self.record = r = dict(mode="worker", run="d"*32, binding=self.pin, base="a"*40,
                               head="b"*40, checkedUnix=int(at.timestamp()), phase="complete",
                               rows=[], exit=0, workerClosed=True, controllerClosed=True, controls=True, complete=True,
                               chain=[], parent=100, started=iso(0), identity=check.WHO, finished=iso(120))
        for i in range(4):
            d = dict(run=r["run"], task="step-1-isolation-proof", revision="1", base=r["base"],
                     head=r["head"], previous=r["chain"][-1] if i else "0"*64, sequence=i,
                     planRounds=2, codeRounds=3, repairs=1, changed="owned.txt" if i else "none",
                     result="edited" if i else "pending", next=f"edit-{i+1}", instructions="1"*64,
                     rules="2"*64, handoff="3"*64, value=str(i)*32, target=str(i+1)*32)
            self.states.append(json.dumps(d).encode())
            r["chain"].append(check.sha(self.states[-1]))
        for i,name in enumerate(check.ORDER):
            seq=min(i,3)
            before=check.sha((str(seq)*32+"\n").encode())
            after=check.sha((str(seq+1)*32+"\n").encode())
            item = dict(name=name,child=200+i,parent=100,created=iso(i+1),sequence=seq,
                        checkpoint=r["chain"][seq],before=before,after=after,identity=check.WHO,
                        outcome=check.FAULTS.get(name,check.BAD.get(name,"committed")),
                        exit=73 if name=="interrupted" else 0)
            if name in check.GOOD or name in check.FAULTS or name=="interrupted":
                item.update(session=check.sha(str(i).encode()),
                            progress=f"{seq} edit-{seq+1} 2 3 1 "+("owned.txt edited" if seq else "none pending"))
            elif name=="reconcile":
                item["before"]=after
            else:
                item["after"]=before
            if name in check.FAULTS:
                item["hookMs"]=0
            if name=="timeout":
                item.update(hookMs=4010, hookPid=300, hookClosed=True, discoveryMs=125,hookCreated=iso(i+2))
            r["rows"].append(item)

    def check(self,r):
        return self.api.validate(r,self.binding,self.pin,self.states)

    def test_all_and_no_omissions(self):
        self.assertTrue(self.check(self.record))
        for i in range(len(self.record["rows"])):
            r=deepcopy(self.record)
            del r["rows"][i]
            with self.assertRaises(ValueError):
                self.check(r)

    def test_change_of_identity_status_and_chain(self):
        for key,val in (("mode","fixture"),("identity","other"),("controls",False),("complete",False),
                        ("workerClosed",0),("head","0"*40),("base","0"*40),("exit",1),
                        ("binding","0"*64),("checkedUnix",0),("extra",1),("controllerClosed",False)):
            with self.subTest(key=key),self.assertRaises(ValueError):
                self.check(self.record|{key:val})
        self.states[2]+=b" "
        with self.assertRaises(ValueError):
            self.check(self.record)

    def test_faults_replay_and_interruption(self):
        for i,key,val in ((0,"identity","other"),(1,"session",self.record["rows"][0]["session"]),
                          (2,"checkpoint",self.record["chain"][0]),(3,"outcome","committed"),
                          (4,"after","0"*64),(5,"hookMs",3999),(5,"hookClosed",False),(6,"parent",12),
                          (7,"progress","fake"),(-2,"exit",0),(-1,"outcome","committed"),
                          (-1,"before","0"*64),(1,"progress","restarted")):
            r=deepcopy(self.record)
            r["rows"][i][key]=val
            with self.subTest(key=key),self.assertRaises(ValueError):
                self.check(r)
        r=deepcopy(self.record)
        r["rows"][1]=r["rows"][0]
        with self.assertRaises(ValueError):
            self.check(r)


def fixture():
    import continuity
    import win32api
    import win32security

    if (ctypes.windll.shell32.IsUserAnAdmin() or HERE.parent.parent.parent.name != "synthetic-continuity"
            or not HERE.name.startswith("Continuity-") or (HERE.parent / "account.json").exists()):
        raise RuntimeError("disposable fixture required")

    def fixture_id(expected):
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), 8)
        try:
            sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
            if win32security.ConvertSidToStringSid(sid) != expected:
                raise RuntimeError("wrong fixture owner")
        finally:
            token.Close()
        return "fixture"

    def simulated_acl(path, mask):
        # Both sides of the test have one ordinary identity. Only the real
        # supervisor can provide, and only the real verifier accepts, NTFS proof.
        return (path.resolve() == path and path.is_relative_to(HERE.parent)
                and path.exists() and mask in (2, 4, 16, 64, 256, 65536, 262144, 524288))

    with patch.object(continuity, "identify", fixture_id), \
            patch.object(continuity, "DRIVER", Path(__file__).resolve()), \
            patch.dict(sys.modules, {"probe": SimpleNamespace(denied=simulated_acl)}):
        continuity.main()


if __name__ == "__main__":
    if os.environ.get("CONTINUITY_FIXTURE") == "standard-user-only":
        fixture()
    else:
        unittest.main(verbosity=2)
