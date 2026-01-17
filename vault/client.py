import os
from tkinter.font import names
import requests

requests.packages.urllib3.disable_warnings()

def vault_login() -> str:
    # vault_addr = os.getenv("VAULT_ADDR")
    # namespace = os.getenv("VAULT_NAMESPACE")
    # role_id = os.getenv("ROLE_ID")
    # secret_id = os.getenv("SECRET_ID")
    vault_addr = "https://p.secrets.sigma.sbrf.ru"
    namespace = "CI00363277_INFRA"
    role_id = "bcb17033-8ddb-08f0-9b22-6bce13f9a194"
    secret_id = "a5ffa685-21a8-492f-b191-b43a5962ae8b"



    url = f"{vault_addr}/v1/auth/approle/login"
    headers = {
    "Content-Type": "application/json",
    "X-Vault-Namespace": namespace    
    }
    payload = {
        "role_id": role_id,
        "secret_id": secret_id
    }

    resp = requests.post(url, headers=headers, json=payload, verify=False)
    resp.raise_for_status()

    return resp.json()["auth"]["client_token"]


def vault_get_credentials(token: str, secret_path: str) -> tuple[str, str]:
    # vault_addr = os.getenv("VAULT_ADDR")
    # namespace = os.getenv("VAULT_NAMESPACE")
    vault_addr = "https://p.secrets.sigma.sbrf.ru"
    namespace = "CI00363277_INFRA"
    
    url = f"{vault_addr}/v1/{secret_path}"
    headers = {
    "X-Vault-Token": token,
    "X-Vault-Namespace": namespace
    }

    resp = requests.get(url, headers=headers, verify=False)
    resp.raise_for_status()

    data = resp.json()["data"]
    username = list(data.keys())[0]
    password = data[username]

    return username, password
