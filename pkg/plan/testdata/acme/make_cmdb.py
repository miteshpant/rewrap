# SPDX-License-Identifier: FSL-1.1-ALv2
# Regenerate: python3 make_cmdb.py . (writes cmdb_ci_server.json and estate.json)
# Builds a dummy ServiceNow CMDB export (cmdb_ci_server, Table API JSON with
# display values) for "Acme", with the mess real CMDBs have, plus a plan of
# which machines actually exist (the "estate") so it can be scanned.
import json, random, sys
random.seed(42)
out = sys.argv[1]
dom = "corp.acme.example"
apps = [
 ("Payments API","Priya Shah","Payments Platform","Highly Confidential","pay-api",6),
 ("Card Vault","Priya Shah","Payments Platform","Highly Confidential","vault",3),
 ("Customer Portal","Marco Rossi","Digital Channels","Confidential","portal",8),
 ("Mobile Backend","Marco Rossi","Digital Channels","Confidential","mob",6),
 ("HR System","Tom Becker","People Systems","Confidential","hr",4),
 ("Payroll","Ana Ruiz","People Systems","Highly Confidential","payroll",3),
 ("Data Lake","Wei Zhang","Data Platform","Internal","dl",12),
 ("Reporting","Wei Zhang","Data Platform","Internal","rpt",5),
 ("Corporate Email","Sam Okafor","Messaging","Internal","mail",4),
 ("VPN","Kofi Mensah","Network","Internal","vpn",3),
 ("Identity (AD)","Kofi Mensah","Identity","Highly Confidential","dc",6),
 ("Backup Service","Lee Chen","Storage Ops","Confidential","bkp",8),
 ("File Shares","Lee Chen","Storage Ops","Confidential","fs",10),
 ("CRM","Julia Novak","Sales Systems","Confidential","crm",5),
 ("Billing","Julia Novak","Finance Systems","Highly Confidential","bill",6),
 ("ERP","Olu Adeyemi","Finance Systems","Confidential","erp",10),
 ("Logistics","Hana Sato","Operations","Internal","log",7),
 ("Warehouse Scanners","Hana Sato","Operations","Internal","wh",9),
 ("Intranet","Grace Kim","Workplace","Internal","intra",4),
 ("CI/CD","Dev Patel","Engineering Productivity","Internal","ci",8),
 ("Monitoring","Dev Patel","SRE","Internal","mon",6),
 ("Partner API","Ivan Petrov","Integrations","Confidential","partner",5),
 ("Legacy Fax Gateway","","Telephony","Internal","fax",2),       # no owner recorded
 ("Analytics Sandbox","Wei Zhang","Data Platform","Internal","sbx",6),
 ("Kiosk Fleet","Grace Kim","Workplace","Internal","kiosk",10),
]
ref = lambda v, t: {"display_value": v, "link": f"https://acme.service-now.com/api/now/table/{t}/{random.getrandbits(64):016x}"} if v else {"display_value": "", "link": ""}
records, estate = [], []
n = 0
for app, owner, team, cls, prefix, count in apps:
    for i in range(1, count + 1):
        n += 1
        short = f"{prefix}-{i:02d}"
        fqdn = f"{short}.{dom}"
        status = "Installed"
        if random.random() < 0.06: status = "Retired"           # decommissioned, still in the CMDB
        own = owner
        if owner and random.random() < 0.1: own = owner.lower()  # inconsistent case
        if owner and random.random() < 0.05: own = ""            # owner missing on some CIs
        appv = app if random.random() > 0.03 else ""               # application missing on a few CIs
        rec = {
            "sys_id": f"{random.getrandbits(128):032x}",
            "name": short if random.random() < 0.7 else fqdn.upper() if random.random() < 0.2 else fqdn,
            "fqdn": fqdn if random.random() < 0.8 else "",
            "ip_address": f"10.{(n//200)+10}.{(n//50)%250}.{n%250+1}",
            "u_application": ref(appv, "cmdb_ci_appl"),
            "owned_by": ref(own, "sys_user"),
            "support_group": ref(team, "sys_user_group"),
            "u_data_classification": cls,
            "install_status": status,
            "os": random.choice(["Linux Red Hat", "Ubuntu", "Windows 2019 Standard", "Windows 2022 Datacenter"]),
            "sys_class_name": "cmdb_ci_linux_server",
        }
        records.append(rec)
        if status != "Retired":
            # How the machine names itself to an agent: short or full name.
            estate.append({"host": short if random.random() < 0.5 else fqdn, "app": app, "owner": owner, "has_app": bool(appv)})
# Shadow IT: machines that exist but are not in the CMDB.
for h in ["jenkins-old." + dom, "test-vm-42", "marketing-share." + dom]:
    estate.append({"host": h, "app": None, "owner": None, "has_app": False})
json.dump({"result": records}, open(f"{out}/cmdb_ci_server.json", "w"), indent=1)
json.dump(estate, open(f"{out}/estate.json", "w"), indent=1)
print(f"{len(records)} CIs, {len(apps)} applications, {sum(r['install_status']=='Retired' for r in records)} retired, "
      f"{sum(not r['owned_by']['display_value'] for r in records)} without owner, {sum(not r['u_application']['display_value'] for r in records)} without application; "
      f"estate: {len(estate)} machines incl. 3 not in the CMDB")
