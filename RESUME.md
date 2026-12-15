Honeypot Chile - SSH, Telnet and web honeypot with Sigma detection rules mapped to MITRE ATT&CK | Python, paramiko, Sigma, pySigma, Elasticsearch, Docker

- Built a honeypot with three listening doors and 18 Sigma rules (3 correlation rules) covering 14 ATT&CK techniques; against 9 simulated attackers it raised 24 alerts and each attacker set off exactly its expected rules (9 of 9), with 0 false alerts.
- Wrote a Sigma rule engine that evaluates the 18 rules on 161 recorded events in under 7 ms, converted the rules with pySigma to ES|QL and Elasticsearch queries, and ran them in Elasticsearch 9.5.7: the SIEM found the same attackers as the engine for 16 of 16 rules.
- Hardened the honeypot container (read-only, all capabilities dropped, non-root, no route out) and verified it with 27 of 27 automated checks on Linux and Windows, including a map page that replays the run in a browser.

Skills: security operations, detection engineering, Sigma, MITRE ATT&CK, Elasticsearch ES|QL, SIEM, honeypots, Python, Docker, threat simulation
