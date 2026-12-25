# Security

Please report vulnerabilities privately through GitHub: **Security → Report a
vulnerability** in this repository. Do not open a public issue for them.

Useful to include: the commit, the configuration that matters, and the smallest
request or packet capture that shows the problem. Remove other people's
addresses from captures.

In scope: anything that lets a client crash or exhaust the service, forge or
replay a guard authorization or a clearance, reach a site behind WAF mode
without one, read another visitor's observations, or lower
its own score by sending more data.

Bypasses that rely on behaving like a real browser on a real connection are a
limit of the method, not a vulnerability. Ideas for closing them are welcome as
ordinary issues.
