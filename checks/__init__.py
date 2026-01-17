from .Centrum import run_checks_centrum


def run_checks(server: dict, username: str, password: str):
    if server.get("manufacturer") == "SberDevices":
        run_checks_centrum(server, username, password)
    # elif server.get("manufacturer") == "Huawei":
    #     run_checks_Huawei(server, username, password)
        
    else:
        server["ping"] = "SKIP"
        server["auth"] = "SKIP"
        server["legit_accounts"] = "SKIP"
        return
    

    