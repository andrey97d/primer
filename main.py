from cProfile import run
import cmd
import json
import csv
from operator import mod
from re import M
import socket
from tkinter.tix import Tree
from functools import partial
from concurrent.futures import ThreadPoolExecutor, as_completed
from unittest import skip
from config.segment import SEGMENT_CONFIG
from vault.client import vault_login, vault_get_credentials
from checks import run_checks
from checks.Centrum import get_centrum_secret_path


def detect_env():
    fqdn = socket.getfqdn().lower()

    if "sigma.sbrf.ru" in fqdn:
        return "sigma"
    if "omega.sbrf.ru" in fqdn:
        return "omega"

def load_server(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    servers = []

    for item in data:
        ci = item.get("ci")
        cmdb_status = item.get("status")
        manufacturer = item.get("manufacturer")
        model = item.get("model")
        serial_number = item.get("serial_number")
        ip_mgmt = item.get("ip_mgmt")
        operating_system = item.get("operating_system")
        admgroupcode = item.get("admgroupcode")
        admoscode = item.get("admoscode")
        operated_in_di = item.get("operated_in_di")
        part_of_cgs = item.get("part_of_cgs")
        
        if not ip_mgmt:
            continue

        if cmdb_status not in ("Эксплуатируется", "Установлен"):
            continue
        if admgroupcode != "SberInfra УВС Отдел серверов х86 (Судаков В. Л.)":
            continue
        
        if not (operated_in_di or part_of_cgs):
                continue

        servers.append({
            "ci": ci,
            "cmdb_status": cmdb_status,
            "manufacturer": manufacturer,
            "model": model,
            "serial_number": serial_number,
            "ip_mgmt": ip_mgmt,
            "operating_system": operating_system,
            "admgroupcode": admgroupcode,
            "admoscode": admoscode,
            "operated_in_di": operated_in_di,
            "part_of_cgs": part_of_cgs,
            "status": "OK",
            "ping": None,
            "auth": None,
            "accounts": [],
            "legit_accounts": None,
            "illegal_accounts": [],
            "errors": []
        })
    return servers


def main():

    VAULT_TOKEN = vault_login()
    USERNAME, PASSWORD = vault_get_credentials(VAULT_TOKEN, get_centrum_secret_path())
    
    run_checks_with_auth = partial(run_checks, username=USERNAME, password=PASSWORD)

    SEGMENT = detect_env()
    print(SEGMENT)
    cfg = SEGMENT_CONFIG[SEGMENT]
    input_file = cfg["input_file"]
    no_ping_file = cfg["no_ping_file"]
    report_json = cfg["report_json"]
    report_csv = cfg["report_csv"]
    
    if SEGMENT == "sigma":
        servers = load_server(input_file)
    else:
        with open(input_file, "r", encoding="utf-8-sig") as f:
            servers = json.load(f)


    with ThreadPoolExecutor(max_workers=100) as executor:
        list(executor.map(run_checks_with_auth, servers))
        
    ok_servers = []
    no_ping_servers = []
    no_auth_servers = []
    no_legit_servers = []

    skipped_model = set()

    for server in servers:
        if server.get("ping") == "SKIP":
            model = server.get("model")
            if model:
                skipped_model.add(model.strip())
            continue

        if server.get("ping") == "FAIL":
            no_ping_servers.append(server)
            continue
        
        if server.get("auth") == "FAIL":
            no_auth_servers.append(server)
            continue
        if server.get("legit_accounts") == "FAIL":
            no_legit_servers.append(server)
            continue

        ok_servers.append(server)


    if skipped_model:
        with open("unsupported_models.txt", "w", encoding="utf-8-sig") as f:
            for model in sorted(skipped_model):
                f.write(f"{model}\n")

    fail_auth_count = len(no_auth_servers)
    fail_legit_count = len(no_legit_servers)

    with open(report_json, "w", encoding="utf-8") as f:
        json.dump(ok_servers, f, indent=2, ensure_ascii=False)

    with open(report_csv, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=["ci", "cmdb_status", "manufacturer", "model", "serial_number", "ip_mgmt", "operating_system", "admgroupcode", "admoscode", "operated_in_di", "part_of_cgs", "status", "ping", "auth", "accounts", "legit_accounts", "illegal_accounts", "errors"])
        writer.writeheader()
        writer.writerows(ok_servers)
    if SEGMENT == "sigma":
        with open("all_sigma.csv", "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=["ci", "cmdb_status", "manufacturer", "model", "serial_number", "ip_mgmt", "operating_system", "admgroupcode", "admoscode", "operated_in_di", "part_of_cgs", "status", "ping", "auth", "accounts", "legit_accounts", "illegal_accounts", "errors"])
            writer.writeheader()
            writer.writerows(servers) 
        with open(no_ping_file, "w", encoding="utf-8") as f:
            json.dump(no_ping_servers, f, indent=2, ensure_ascii=False)

        with open("bad_legit_users_sigma.csv", "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=["ci", "cmdb_status", "manufacturer", "model", "serial_number", "ip_mgmt", "operating_system", "admgroupcode", "admoscode", "operated_in_di", "part_of_cgs", "status", "ping", "auth", "accounts", "legit_accounts", "illegal_accounts", "errors"])
            writer.writeheader()
            writer.writerows(no_legit_servers)  


        with open("server_report_summary_sigma.txt", "w", encoding="utf-8-sig") as rep:
            rep.write(f"Кол-во серверов с проблемой авторизации: {fail_auth_count}\n")
            rep.write(f"Кол-во серверов где найдены нелегитимные локальные УЗ: {fail_legit_count}\n")


    else:
        with open("all_omega.csv", "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=["ci", "cmdb_status", "manufacturer", "model", "serial_number", "ip_mgmt", "operating_system", "admgroupcode", "admoscode", "operated_in_di", "part_of_cgs", "status", "ping", "auth", "accounts", "legit_accounts", "illegal_accounts", "errors"])
            writer.writeheader()
            writer.writerows(servers) 
        with open(no_ping_file, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=["ci", "cmdb_status", "manufacturer", "model", "serial_number", "ip_mgmt", "operating_system", "admgroupcode", "admoscode", "operated_in_di", "part_of_cgs", "status", "ping", "auth", "accounts", "legit_accounts", "illegal_accounts", "errors"])
            writer.writeheader()
            writer.writerows(no_ping_servers)  

        with open("not_ping_len.txt", "w", encoding="utf-8-sig") as rep:
            rep.write(f"{len(no_ping_servers)}")

        with open("bad_legit_users_omega.csv", "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=["ci", "cmdb_status", "manufacturer", "model", "serial_number", "ip_mgmt", "operating_system", "admgroupcode", "admoscode", "operated_in_di", "part_of_cgs", "status", "ping", "auth", "accounts", "legit_accounts", "illegal_accounts", "errors"])
            writer.writeheader()
            writer.writerows(no_legit_servers)  

        with open("server_report_summary_omega.txt", "w", encoding="utf-8-sig") as rep:
            rep.write(f"Кол-во серверов с проблемой авторизации: {fail_auth_count}\n")
            rep.write(f"Кол-во серверов где найдены нелегитимные локальные УЗ: {fail_legit_count}\n")


   
if __name__ == "__main__":
    main()