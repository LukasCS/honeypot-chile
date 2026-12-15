Honeypot Chile - SSH, Telnet and web honeypot with Sigma detection rules mapped to MITRE ATT&CK | Python, paramiko, Sigma, pySigma, Docker

- Built a honeypot with three listening doors and 18 Sigma rules (3 correlation rules) covering 14 ATT&CK techniques; against 9 simulated attackers it raised 24 alerts and each attacker set off exactly its expected rules (9 of 9).
- Wrote a Sigma rule engine that evaluates the 18 rules on the 161 recorded events in 6.6 ms or less (median of 50 evaluations, two runs), and checked every rule with pySigma 2.4.0 (0 errors) and converted the 16 alerting rules to ES|QL and Elasticsearch queries.
- Hardened the honeypot container (read-only, all capabilities dropped, non-root, no route out) and verified it with 27 of 27 automated checks, including a map page that replays the run in a browser.

Skills: security operations, detection engineering, Sigma, MITRE ATT&CK, honeypots, Python, Docker, threat simulation
