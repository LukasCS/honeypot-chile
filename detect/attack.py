"""Names of the MITRE ATT&CK techniques the rules are tagged with (Enterprise matrix)."""

TECHNIQUES = {
    "T1078.001": "Valid Accounts: Default Accounts",
    "T1082": "System Information Discovery",
    "T1105": "Ingress Tool Transfer",
    "T1222.002": "File and Directory Permissions Modification: Linux and Mac",
    "T1496": "Resource Hijacking",
    "T1098.004": "Account Manipulation: SSH Authorized Keys",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1070.003": "Indicator Removal: Clear Command History",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1190": "Exploit Public-Facing Application",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.004": "Brute Force: Credential Stuffing",
    "T1595.002": "Active Scanning: Vulnerability Scanning",
}


def url(technique):
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"
