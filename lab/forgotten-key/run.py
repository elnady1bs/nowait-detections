#!/usr/bin/env python3
"""Harmless lab: four forgotten or trusted ways into one account, against six sets of controls. Who reads the false secret at the end?
Needs: pip install 'moto[iam,sts,secretsmanager]' boto3. Moto is a small AWS on your own computer: no account, no network, no real key.
Moto makes and checks the keys and the rights. It does not check trust policies, organization policies or a key that is switched off, so a small judge in this file does. It reads the real files in policy/."""
import fnmatch, ipaddress, json, os, pathlib, sys, warnings
warnings.filterwarnings("ignore")
ROOT = pathlib.Path(__file__).resolve().parents[2]; ME, VENDOR = "123456789012", "222222222222"
many = lambda v: v if isinstance(v, list) else [v]


def allowed(policy, ctx, action):
    """The small judge. A deny wins, then one allow is needed. It knows only the operators used here and stops at any other."""
    ops = {"StringEquals": lambda v, w: v == w, "ArnNotLike": lambda v, w: not fnmatch.fnmatchcase(v, w), "IpAddress": lambda v, w: ipaddress.ip_address(v) in ipaddress.ip_network(w)}
    say = None
    for s in many(policy["Statement"]):
        p = s.get("Principal", {}).get("AWS"); ok = action in many(s["Action"]) and (p is None or p == ctx["aws:PrincipalArn"] or p == f"arn:aws:iam::{ctx['account']}:root")
        for op, tests in (s.get("Condition") or {}).items():
            for k, w in tests.items(): ok = ok and k in ctx and (all if op == "ArnNotLike" else any)(ops[op](ctx[k], x) for x in many(w))
        if ok and s["Effect"] == "Deny": return False
        if ok: say = True
    return say


def run():
    os.environ.update(AWS_DEFAULT_REGION="eu-west-1", AWS_ACCESS_KEY_ID="setup", AWS_SECRET_ACCESS_KEY="setup")
    import boto3
    from botocore.exceptions import ClientError
    from moto import mock_aws
    from moto.core import set_initial_no_auth_action_count
    wide = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{VENDOR}:root"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "right-code"}}}]}
    narrow = json.loads((ROOT / "policy/vendor_role_trust.example.json").read_text()); narrow["Statement"][0]["Condition"]["StringEquals"]["sts:ExternalId"] = "right-code"
    scp = json.loads((ROOT / "policy/no_new_keys.scp.json").read_text())
    rights = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["secretsmanager:GetSecretValue", "iam:CreateAccessKey"], "Resource": "*"}]})
    IDLE = {"vendor-old": 200, "vendor-daily": 0, "report-2023": 700}  # days since the last honest use
    SETS = [("1 The right code is enough (external ID)", {}), ("2 The same, and the old key is deleted after the alarm", {"clean"}), ("3 The vendor must come from its own address", {"place", "clean"}), ("4 Unused for 90 days means off", {"sleep", "clean"}), ("5 Nobody can make a new key", {"scp", "clean"}), ("6 Numbers 3, 4 and 5 together", {"place", "sleep", "scp", "clean"})]
    rows = []
    for name, on in SETS:
        with mock_aws():
            iam, sm = boto3.client("iam"), boto3.client("secretsmanager"); sm.create_secret(Name="payroll-db", SecretString="FAKE-7731"); awake = lambda n: not ("sleep" in on and IDLE[n] > 90)
            for r in ("vendor-old", "vendor-daily"): iam.create_role(RoleName=r, AssumeRolePolicyDocument=json.dumps(wide)); iam.put_role_policy(RoleName=r, PolicyName="p", PolicyDocument=rights)
            iam.create_user(UserName="report-2023"); iam.put_user_policy(UserName="report-2023", PolicyName="p", PolicyDocument=rights); old = iam.create_access_key(UserName="report-2023")["AccessKey"]
            if not awake("report-2023"): iam.update_access_key(UserName="report-2023", AccessKeyId=old["AccessKeyId"], Status="Inactive")
            def live(k): return len(k) > 2 or any(x["AccessKeyId"] == k[0] and x["Status"] == "Active" for x in boto3.client("iam").list_access_keys(UserName="report-2023")["AccessKeyMetadata"])
            def reads(k):
                if k not in on_now: return False
                try: return boto3.client("secretsmanager", aws_access_key_id=k[0], aws_secret_access_key=k[1], aws_session_token=k[2] if len(k) > 2 else None).get_secret_value(SecretId="payroll-db")["SecretString"] == "FAKE-7731"
                except ClientError: return False
            def borrow(role):
                # The thief has the vendor's own identity and the right code. He has not the vendor's address.
                ctx = {"account": VENDOR, "aws:PrincipalArn": f"arn:aws:iam::{VENDOR}:role/customer-connector", "sts:ExternalId": "right-code", "aws:SourceIp": "198.51.100.9"}
                if not awake(role) or not allowed(narrow if "place" in on else wide, ctx, "sts:AssumeRole"): return False
                c = boto3.client("sts").assume_role(RoleArn=f"arn:aws:iam::{ME}:role/{role}", RoleSessionName="lab", ExternalId="right-code")["Credentials"]; return (c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
            got = {r: borrow(r) for r in ("vendor-old", "vendor-daily")}; res = {}
            first, second = (old["AccessKeyId"], old["SecretAccessKey"]), None
            @set_initial_no_auth_action_count(0)  # inside this function moto checks each key and each right
            def attack():
                nonlocal second
                for r in got: on_now.add(got[r]); res[r] = bool(got[r]) and reads(got[r])
                res["old key"] = reads(first)
                ctx = {"account": ME, "aws:PrincipalArn": f"arn:aws:iam::{ME}:user/report-2023"}
                if first in on_now and ("scp" not in on or allowed(scp, ctx, "iam:CreateAccessKey") is not False):
                    try: k = boto3.client("iam", aws_access_key_id=first[0], aws_secret_access_key=first[1]).create_access_key(UserName="report-2023")["AccessKey"]; second = (k["AccessKeyId"], k["SecretAccessKey"]); on_now.add(second)
                    except ClientError: pass
            on_now = {first} if live(first) else set()
            attack()
            if "clean" in on: iam.delete_access_key(UserName="report-2023", AccessKeyId=first[0])
            on_now = {k for k in (first, second) if k and live(k)}
            res["after"] = set_initial_no_auth_action_count(0)(lambda: reads(first) or bool(second) and reads(second))()
            rows.append((name, res["vendor-old"], res["vendor-daily"], res["old key"], res["after"]))
    return rows


if __name__ == "__main__":
    try: rows = run()
    except ImportError as e: sys.exit(f"This lab needs moto and boto3 ({e}).")
    print(f"{'Controls':58}{'Role nobody uses':19}{'Role in daily use':20}{'Old key in a file':20}Next day, after the clean-up")
    for n, *r in rows: print(f"{n:58}" + "".join(f"{'READS IT' if x else 'out':{w}}" for x, w in zip(r, (19, 20, 20, 0))))
