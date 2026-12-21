"""Registry of production child repositories that consume cyber-java-parent.

Security notes:
- Repository metadata is static and contains no credentials.
- Local runs rely on the developer's already-configured git credentials; no
  token is embedded anywhere in this module.

Fields:
- `repo`      : GitHub slug, used only for reporting/PR text.
- `local_dir` : directory name under LOCAL_REPOS_ROOT (default C:/git). The
                agent never clones; it works on these existing clones.
- `branch`    : branch the clone is synchronised to before any analysis.
                `master` everywhere except the two documented exceptions.
- `pom_path`  : directory (relative to the clone root) holding the root pom.
"""

CHILD_REPOS = [
    {
        "id": 1,
        "name": "vse-core",
        "repo": "HON-HCE/vse-core",
        "local_dir": "vse-core",
        "branch": "master",
        "pom_path": "src/app",
        "notes": "Multi-module project; root pom is under src/app.",
    },
    {
        "id": 2,
        "name": "vse-watchdog",
        "repo": "HON-HCE/vse-watchdog",
        "local_dir": "vse-watchdog",
        "branch": "master",
        "pom_path": "src/app",
        "notes": "Multi-module project; root pom is under src/app.",
    },
    {
        "id": 3,
        "name": "Java-Common",
        "repo": "HON-HCE/Java-Common",
        "local_dir": "java-common",
        "branch": "master",
        "pom_path": "src/app",
        "notes": "Root pom is under src/app.",
    },
    {
        "id": 4,
        "name": "SSH-Client-Custom",
        "repo": "HON-HCE/SSH-Client-Custom",
        "local_dir": "ssh-client-custom",
        "branch": "master",
        "pom_path": "src/app",
        "notes": "Root pom is under src/app.",
    },
    {
        "id": 5,
        "name": "SSHD-Custom",
        "repo": "HON-HCE/SSHD-Custom",
        "local_dir": "sshd-custom",
        "branch": "master",
        "pom_path": "src/app",
        "notes": "Root pom is under src/app.",
    },
    {
        "id": 6,
        "name": "hfcs_enterprise-hfcs_crypto_manager",
        "repo": "HON-HCE/hfcs_enterprise-hfcs_crypto_manager",
        "local_dir": "hfcs_enterprise-hfcs_crypto_manager",
        "branch": "2307.7",
        "pom_path": "src/app",
        "notes": "Root pom is under src/app.",
    },
    {
        "id": 7,
        "name": "commserver",
        "repo": "HON-HCE/commserver",
        "local_dir": "commserver",
        "branch": "master",
        "pom_path": ".",
        "notes": "WAR project; JDK 21 consumer.",
    },
    {
        "id": 8,
        "name": "GARD-Connector",
        "repo": "HON-HCE/GARD-Connector",
        "local_dir": "gard-connector",
        "branch": "master",
        "pom_path": ".",
        "notes": "Standard Maven root pom.",
    },
    {
        "id": 9,
        "name": "Hyper-Tunnel",
        "repo": "HON-HCE/Hyper-Tunnel",
        "local_dir": "hyper-tunnel",
        "branch": "master",
        "pom_path": "service",
        "notes": "Root pom is under service.",
    },
    {
        "id": 10,
        "name": "Java-Common-UI",
        "repo": "HON-HCE/Java-Common-UI",
        "local_dir": "java-common-ui",
        "branch": "develop",
        "pom_path": ".",
        "notes": "Use develop branch; master has no code.",
    },
    {
        "id": 11,
        "name": "Parsing-Rule-Validator",
        "repo": "HON-HCE/Parsing-Rule-Validator",
        "local_dir": "parsing-rule-validator",
        "branch": "master",
        "pom_path": ".",
        "notes": "Standard Maven root pom.",
    },
    {
        "id": 12,
        "name": "Recording-Manager-Service",
        "repo": "HON-HCE/Recording-Manager-Service",
        "local_dir": "recording-manager-service",
        "branch": "master",
        "pom_path": ".",
        "notes": "Standard Maven root pom.",
    },
    {
        "id": 13,
        "name": "Remote-Access-Bridge",
        "repo": "HON-HCE/Remote-Access-Bridge",
        "local_dir": "remote-access-bridge",
        "branch": "master",
        "pom_path": "src/app",
        "notes": "Root pom is under src/app.",
    },
    {
        "id": 14,
        "name": "Remote-Access-Gateway",
        "repo": "HON-HCE/Remote-Access-Gateway",
        "local_dir": "remote-access-gateway",
        "branch": "master",
        "pom_path": "src/app/core",
        "notes": "Root pom is under src/app/core.",
    },
    {
        "id": 15,
        "name": "Remote-Access-Service",
        "repo": "HON-HCE/Remote-Access-Service",
        "local_dir": "remote-access-service",
        "branch": "master",
        "pom_path": ".",
        "notes": "Standard Maven root pom.",
    },
    {
        "id": 16,
        "name": "Secure-Connect",
        "repo": "HON-HCE/Secure-Connect",
        "local_dir": "secure-connect",
        "branch": "master",
        "pom_path": "core",
        "notes": "Root pom is under core.",
    },
    {
        "id": 17,
        "name": "TCP-Layer",
        "repo": "HON-HCE/TCP-Layer",
        "local_dir": "tcp-layer",
        "branch": "master",
        "pom_path": ".",
        "notes": "Standard Maven root pom.",
    },
    {
        "id": 18,
        "name": "VSP",
        "repo": "HON-HCE/VSP",
        "local_dir": "vsp",
        "branch": "master",
        "pom_path": ".",
        "notes": "Standard Maven root pom.",
    },
]
