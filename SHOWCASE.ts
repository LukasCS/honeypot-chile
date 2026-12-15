// One entry for content/projects.ts in LukasCS/showcase. The live address exists only after the
// repository is pushed and its Pages workflow has run. Copy shots/1-map-a-third-of-the-way.png and
// shots/4-rules-and-attack-techniques.png to the site as honeypot-chile-1 and honeypot-chile-2.
  {
    slug: 'honeypot-chile',
    row: 70,
    skill: 'Security operations',
    name: 'Honeypot Chile',
    tagline: 'An SSH, Telnet and web honeypot with Sigma rules mapped to MITRE ATT&CK and a replay map.',
    summary: [
      'Three doors that only listen: an SSH server with a fake shell, a router Telnet login and a router web login page. Nothing a visitor types is executed, and every attempt is one JSON line.',
      '18 Sigma rules, 3 of them counting events per address over time, turn those lines into alerts tagged with ATT&CK techniques. A map page plays the recorded run: where each attacker came from, what it typed and which rule fired.',
      'Every attacker so far was simulated: nine containers on a network with no route to the internet, with invented places on the map.',
    ],
    kinds: ['tool', 'learning'],
    stack: ['Python', 'paramiko', 'Sigma', 'pySigma', 'Docker'],
    live: { url: 'https://lukascs.github.io/honeypot-chile/', label: 'Play the recorded run', embed: true },
    checks: [
      'In a cloud container: 9 of 9 simulated attackers set off exactly their expected rules, 24 alerts from 16 of 16 alerting rules, 0 alerts from other addresses.',
      'pySigma 2.4.0 read all 18 rules with 0 errors; 35 unit tests; 27 of 27 checks in see_it_run.py, including the page in Chromium.',
    ],
    shots: [
      { file: 'honeypot-chile-1', alt: 'The map a third of the way through the run: an arc from the invented place of one attacker to the honeypot in Iquique, with its alerts and commands listed beside it.' },
      { file: 'honeypot-chile-2', alt: 'Each simulated attacker with the Sigma rules it set off, and the ATT&CK techniques the rules cover.' },
    ],
  },
