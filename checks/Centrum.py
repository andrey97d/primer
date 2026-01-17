from calendar import c
from cmath import exp
from pickle import FALSE
import requests
import subprocess
from config.legit_users import LEGIT_USERS_ALWAYS, LEGIT_USERS_RULES
from vault.client import vault_login, vault_get_credentials

VAULT_TOKEN = vault_login()


def ping_ok(ip, timeout_ms=1000):
    if not ip:
        return False

    result = subprocess.run(
        ["ping", "-n", "1", "-w", str(timeout_ms), ip],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )
    return result.returncode == 0

def get_centrum_secret_path() -> str:
    return "CI00363277_INFRA/A/X86_RUN/JEN/AUTO/KV/AMINb_Centrum"


def try_auth(ip, username, password):
    url = f"https://{ip}/redfish/v1/Systems/Self"
    r = requests.get(url, auth=(username, password), verify=False, timeout=(5, 20))
    return r.status_code == 200


def get_users(server, username, password):
    ip = server.get("ip_mgmt")
    server["accounts"] = []
    url = f"https://{ip}/redfish/v1/AccountService/Accounts"
    r = requests.get(url, auth=(username, password), verify=False, timeout=(5, 20))

    if r.status_code != 200:
        server["errors"].append("Failed get user list")
    
    data = r.json()

    for m in data.get("Members", []):
        acc_url = f"https://{ip}{m.get('@odata.id')}"
        r2 = requests.get(acc_url, auth=(username, password), verify=False, timeout=(5, 20))
        if r2.status_code != 200:
            continue
        
        acc = r2.json()
        if acc.get("RoleId") == "HostInterfaceAdministrator":
            continue 
        server["accounts"].append(acc.get("UserName"))


def is_user_legit(user: str, server: dict) -> bool:
    if user in LEGIT_USERS_ALWAYS:
        return True

    rule_block = LEGIT_USERS_RULES.get(user)
    if not rule_block:
        return False

    if "ALL" in rule_block:
        for field, expected in rule_block["ALL"].items():
            if server.get(field) != expected:
                return False
        return True

    if "ANY" in rule_block:
        for rule in rule_block["ANY"]:
            matched = True

            for field, expected in rule.items():
                if server.get(field) != expected:
                    matched = False
                    break
            if matched:
                return True
        return False    
    return False

def check_accounts_legitimacy(server):
    illegal = []

    for user in server.get("accounts", []):
        if not is_user_legit(user, server):
            illegal.append(user)

    if illegal:
        server["legit_accounts"] = "FAIL"
        server['illegal_accounts'] = list(illegal)
        server['errors'].append(f"Illegal accounts found: {', '.join(illegal)}")
    else:
        server['legit_accounts'] = "OK"


def run_checks_centrum(server: dict, username: str, password: str):
    model = server.get("manufacturer")

    if model != "SberDevices":
        server["ping"] = "SKIP"
        server["auth"] = "SKIP"
        server["legit_accounts"] = "SKIP"
        server["errors"].append(f"UNSUPPORTED model :{model}")
        return

    ip = server.get("ip_mgmt")

    if not ping_ok(ip):
        server["ping"] = "FAIL"
        server["auth"] = "SKIP"
        server["legit_accounts"] = "SKIP"
        return
    server["ping"] = "OK"

    try:

        if try_auth(ip, username, password):
            server["auth"] = "OK"
            get_users(server, username, password)
            check_accounts_legitimacy(server)
        else:
            server["auth"] = "FAIL"
            server["errors"].append("Auth failed")   
    except Exception as e:
        server["auth"] = "FAIL"
        server["errors"].append(f"Vault/Auth error: {e}")         
    